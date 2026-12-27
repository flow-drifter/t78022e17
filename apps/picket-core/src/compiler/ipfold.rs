//! The IP pass in bounded steps: the bundle's IP rules are given a page per step to an external
//! sorter ([`load_step`]), then folded into runs in address order a page per step ([`fold_step`]).
//!
//! - **Staging** reads each member feed's IP rules by stored kind and entry id
//!   ([`super::source::View::ip_page`]); past [`super::build::MAX_IP_RULES`] the build is refused.
//!   The sorter orders them by family, first and last address and entry id ([`stage_rec`]), in files
//!   that go with the pass.
//! - **Compiling** goes one range group at a time (every rule with one first and last address,
//!   read together): `$badfilter` only relates rules with one identity, so a group compiles as
//!   the whole bundle would ([`super::compile::compile_ips_ordered`]).
//! - **Folding** is [`Sweep`], a resumable form of picket-bundle's
//!   [`fold_runs`](picket_bundle::runs::fold_runs) with the same runs and the same rich sets in the
//!   same order: the boundary points are every first address and every last address + 1, visited
//!   in order; a point is taken only once every rule starting at or before it is read (the
//!   *horizon*: the first address of the next unread rule), and a step stops after a fixed amount
//!   of work ([`SWEEP_WORK`]) and goes on from there next step.
//! - **Shards** are complete once the sweep is past their last address: each is diffed against
//!   its stored runs (its set checksum first), and a changed shard's runs are kept with the
//!   build's keys ([`BuildKeys::stage_ip_runs`]) for the rest of the build and the commit, so no
//!   step holds every run.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;

use anyhow::{Result, anyhow};
use picket_bundle::Value;
use picket_bundle::checksum::SetChecksum;
use picket_bundle::ips::{IpShardId, Run};
use picket_bundle::rich::RichBuilder;
use picket_bundle::runs::{IpRuleInput, diff_runs, split_into};
use picket_rules::Flags;
use picket_rules::exclusion::next_left;
use picket_rules::ip::IpRange;

use super::BuildCx;
use super::build::{Ctx, MAX_IN_ONE_NET, MAX_IP_RULES, MAX_IPV6_RULES, Mode};
use super::compile::CompileCounts;
use super::keyset::{BuildKeys, KeySet, on_files};
use super::source::{OrderKey, Row, View};
use crate::store::codec::{Reader, put_bytes, put_var, unzigzag, zigzag};
use crate::store::sort::{Sorted, Sorter, SorterMerge};

/// IP rule rows one staging step reads.
pub const LOAD_ROWS: usize = 50_000;
/// Staged rules one fold step reads (plus the rest of the last range group).
pub const FOLD_ROWS: usize = 50_000;
/// Work one fold step's sweep does: a boundary point costs one plus the rules active at it.
pub const SWEEP_WORK: usize = 500_000;
/// Completed shards one fold step diffs and stores.
pub const SHARDS_PER_STEP: usize = 16;

/// One compiled IP rule awaiting the sweep, with its place in bundle order. Its range is the part the
/// sweep is at or comes to next: a wide block can have a part between any two exempt addresses of its
/// feed, so each is cut only once the one before it is swept.
pub struct Input {
    order: OrderKey,
    rule: IpRuleInput,
    /// The last address of the whole rule.
    last: u128,
    /// The addresses the feed's own exceptions exempt from it.
    exempt: Arc<[IpRange]>,
}

impl Input {
    /// `rule` with its first part outside `exempt`; `None` when there is none.
    pub fn new(order: OrderKey, mut rule: IpRuleInput, exempt: Arc<[IpRange]>) -> Option<Input> {
        let last = rule.range.last;
        rule.range = next_left(&exempt, rule.range)?;
        Some(Input {
            order,
            rule,
            last,
            exempt,
        })
    }

    /// The rule at the part after this one.
    fn next(mut self) -> Option<Input> {
        let first = self.rule.range.last.checked_add(1).filter(|&f| f <= self.last)?;
        self.rule.range.first = first;
        self.rule.range.last = self.last;
        Input::new(self.order, self.rule, self.exempt)
    }
}

/// The resumable sweep of one address family: the same runs, rich sets and set order as
/// [`picket_bundle::runs::fold_runs`] over the family's rules (module docs).
pub struct Sweep {
    /// Rules read but not started yet, by first address.
    buf: VecDeque<Input>,
    /// Rules covering the last point visited, in bundle order (fold_runs takes them in input
    /// order, which is bundle order).
    active: Vec<Input>,
    /// Horizon that clipped an active run: must be visited even if the next page adds no rule
    /// there.
    resume: Option<u128>,
    /// The last run, still open to extension.
    pending: Option<Run>,
}

impl Default for Sweep {
    fn default() -> Self {
        Self::new()
    }
}

impl Sweep {
    pub fn new() -> Self {
        Self {
            buf: VecDeque::new(),
            active: Vec::new(),
            resume: None,
            pending: None,
        }
    }

    /// Adds a rule. Rules are read by first address (equal ones in any order), so one goes near the
    /// end; the next part of a rule being swept goes near the front.
    pub fn push(&mut self, i: Input) {
        let first = i.rule.range.first;
        let at = self.buf.partition_point(|r| r.rule.range.first <= first);
        self.buf.insert(at, i);
    }

    pub fn buffered(&self) -> usize {
        self.buf.len()
    }

    /// The next boundary point after the last one visited, short of `horizon`.
    fn next_point(&self, horizon: Option<u128>) -> Option<u128> {
        let nf = self.buf.front().map(|r| r.rule.range.first);
        let ne = self
            .active
            .iter()
            .filter_map(|r| r.rule.range.last.checked_add(1))
            .min();
        [nf, ne, self.resume, horizon].into_iter().flatten().min()
    }

    /// End of the active segment starting at `p`, recording `horizon` as a resume boundary when it
    /// clips the segment short of every known point.
    fn segment_end(&mut self, p: u128, horizon: Option<u128>) -> u128 {
        let next_known = self.next_point(None);
        if let Some(h) = horizon.filter(|&h| next_known.is_none_or(|k| h < k)) {
            self.resume = Some(h);
            h.saturating_sub(1)
        } else if let Some(k) = next_known {
            k.saturating_sub(1)
        } else {
            self.active.iter().map(|r| r.rule.range.last).max().unwrap_or(p)
        }
    }

    /// Visits the points below `horizon` (`None`: no rule is left to read) until `work` runs out;
    /// finished runs go to `emit`. Returns `true` when every point below the horizon is visited.
    pub fn run(
        &mut self,
        horizon: Option<u128>,
        work: &mut usize,
        rich: &mut RichBuilder,
        emit: &mut dyn FnMut(Run),
    ) -> bool {
        loop {
            let Some(p) = self.next_point(None) else {
                return true;
            };
            if horizon.is_some_and(|h| p >= h) {
                return true;
            }
            if *work == 0 {
                return false;
            }
            *work = work.saturating_sub(1 + self.active.len());
            self.resume = self.resume.filter(|&r| p < r);
            while self.buf.front().is_some_and(|r| r.rule.range.first <= p) {
                if let Some(r) = self.buf.pop_front() {
                    let at = self.active.partition_point(|a| a.order < r.order);
                    self.active.insert(at, r);
                }
            }
            // Every part's end is a point, so the next part of its rule starts after `p`.
            let ended: Vec<Input> = self.active.extract_if(.., |r| r.rule.range.last < p).collect();
            ended
                .into_iter()
                .filter_map(Input::next)
                .for_each(|i| self.push(i));
            if self.active.is_empty() {
                continue;
            }
            let end = self.segment_end(p, horizon);
            let mut flags = Flags::NONE;
            let mut rich_rules = Vec::new();
            for r in &self.active {
                flags |= r.rule.flags.and(Flags::ALL_LEVELS);
                if let Some(rr) = &r.rule.rich {
                    rich_rules.push(rr.clone());
                }
            }
            let value = if rich_rules.is_empty() {
                Value::flags_only(flags)
            } else {
                let set = rich.set(&rich_rules);
                Value::new(flags | Flags::HAS_RICH, set)
            };
            if value.flags().is_empty() {
                continue;
            }
            match &mut self.pending {
                Some(l) if l.value == value && l.last.checked_add(1) == Some(p) => l.last = end,
                _ => {
                    if let Some(old) = self.pending.replace(Run {
                        first: p,
                        last: end,
                        value,
                    }) {
                        emit(old);
                    }
                }
            }
        }
    }

    /// The lowest address a run not emitted yet can start at (`None`: none can).
    pub fn low(&self, horizon: Option<u128>) -> Option<u128> {
        match &self.pending {
            Some(r) => Some(r.first),
            None => self.next_point(horizon),
        }
    }

    /// Emits the open run (the family's end).
    pub fn flush(&mut self, emit: &mut dyn FnMut(Run)) {
        if let Some(r) = self.pending.take() {
            emit(r);
        }
    }
}

/// The staging of the bundle's IP rules while it runs.
pub enum IpLoad {
    /// Reading them, a page per step.
    Reading(Box<LoadAt>),
    /// Merging the sorter's runs while there are too many to read at once.
    Merging(Box<SorterMerge>),
}

impl Default for IpLoad {
    fn default() -> Self {
        IpLoad::Reading(Box::default())
    }
}

/// Where the reading stands: member (among those taking `ip` rules) and the place in its IP rules.
#[derive(Default)]
pub struct LoadAt {
    feed: usize,
    cursor: Option<crate::entries::Cursor>,
    /// The rules read, those of them for IPv6, and those for IPv4 that start or end in each network of one first
    /// octet.
    all: Count,
    v6: Count,
    in_net: BTreeMap<u8, Count>,
    /// Takes the rules; none before the first page.
    sorter: Option<Sorter>,
}

/// How many IP rules there are of a kind, and the most that one feed has of them.
#[derive(Default)]
struct Count {
    all: usize,
    /// The feed read last, and how many it has.
    last: (usize, usize),
    most: (usize, usize),
}

impl Count {
    fn add(&mut self, feed: usize) {
        self.all += 1;
        let own = if self.last.0 == feed { self.last.1 + 1 } else { 1 };
        self.last = (feed, own);
        if own > self.most.1 {
            self.most = self.last;
        }
    }
}

impl LoadAt {
    fn count(&mut self, ip: IpRange) {
        self.all.add(self.feed);
        if !ip.v4 {
            return self.v6.add(self.feed);
        }
        // Between its ends a range adds no more than one run to a network.
        let [first, last] = [ip.first, ip.last].map(|a| a.to_be_bytes()[12]);
        self.in_net.entry(first).or_default().add(self.feed);
        if last != first {
            self.in_net.entry(last).or_default().add(self.feed);
        }
    }

    /// What the bundle has too much of, and the feed with the most of it so far with its number.
    fn past_limit(&self) -> Option<(String, (usize, usize))> {
        if self.v6.all > MAX_IPV6_RULES {
            let what = format!("more than {MAX_IPV6_RULES} IP address rules for IPv6");
            return Some((what, self.v6.most));
        }
        if let Some((net, n)) = self.in_net.iter().find(|(_, n)| n.all > MAX_IN_ONE_NET) {
            let what = format!("more than {MAX_IN_ONE_NET} IP address rules in {net}.0.0.0/8");
            return Some((what, n.most));
        }
        let past = self.all.all > MAX_IP_RULES;
        past.then(|| {
            (
                format!("more than {MAX_IP_RULES} IP address rules"),
                self.all.most,
            )
        })
    }
}

/// Stages one page of the bundle's IP rules (see the module docs); `true` when all are in order and
/// [`Ctx::ip_fold`] is ready to read them.
pub async fn load_step(cx: &BuildCx, ctx: &mut Ctx) -> Result<bool> {
    // A step that fails or is cancelled drops what it took, and the files with it.
    let load = ctx.ip_load.take().ok_or_else(|| anyhow!("IP rules missing"))?;
    let limit = cx.compiler.step_rows(LOAD_ROWS);
    let at = match load {
        IpLoad::Reading(at) => *at,
        IpLoad::Merging(mut merge) => {
            let (merge, sorted) = on_files(move || {
                let sorted = merge.step(limit)?.map(Staged::start).transpose()?;
                Ok((merge, sorted))
            })
            .await?;
            return Ok(match sorted {
                Some(staged) => {
                    ctx.ip_fold = Some(IpFold::new(ctx, staged)?);
                    true
                }
                None => {
                    ctx.ip_load = Some(IpLoad::Merging(merge));
                    false
                }
            });
        }
    };
    let (entries, keys) = (cx.entries.clone(), cx.keys.clone());
    let (spec, runs) = (ctx.spec.clone(), ctx.runs.clone());
    let (at, sorter, bad) = cx
        .db
        .read(move |c| load_page(c, &View::new(&entries, &spec, &runs), &keys, at, limit))
        .await?;
    ctx.bad_rows += bad;
    ctx.ip_load = Some(match sorter {
        None => IpLoad::Reading(Box::new(at)),
        Some(sorter) => IpLoad::Merging(Box::new(on_files(move || Ok(sorter.into_merge()?)).await?)),
    });
    Ok(false)
}

/// Gives the sorter one page of IP rules. Returns the place after it, the sorter by itself once no
/// feed is left to read, and how many rows could not be read.
fn load_page(
    c: &rusqlite::Connection,
    view: &View<'_>,
    keys: &super::keyset::Keys,
    mut at: LoadAt,
    limit: usize,
) -> Result<(LoadAt, Option<Sorter>, u64)> {
    let mut sorter = match at.sorter.take() {
        Some(s) => s,
        None => keys.sorter("rules", by_stage_key)?,
    };
    let feeds = view
        .feeds()
        .filter(|(f, _)| {
            view.spec
                .member(f)
                .is_some_and(|m| view.spec.compiled_types(m).contains(&picket_rules::RuleType::Ip))
        })
        .map(|(f, _)| f);
    let feeds: Vec<&str> = feeds.collect();
    let mut bad = 0u64;
    let Some(feed) = feeds.get(at.feed) else {
        return Ok((at, Some(sorter), bad));
    };
    let (rows, next) = view.ip_page(c, feed, at.cursor.as_ref(), limit, &mut bad)?;
    for r in &rows {
        if let Some(ip) = r.rule.ip_range() {
            at.count(ip);
            sorter.push(&stage_rec(ip, r))?;
        }
    }
    if let Some((past, (most, n))) = at.past_limit() {
        let feed = feeds.get(most).unwrap_or(feed);
        return Err(anyhow!(
            "{past}; the build is refused. Feed {feed} has {n} of them"
        ));
    }
    if next.is_none() {
        at.feed += 1;
    }
    at.cursor = next;
    at.sorter = Some(sorter);
    Ok((at, None, bad))
}

/// Bytes of a staged rule's family and range, which start its record.
const RANGE_LEN: usize = 1 + 16 + 16;
/// Bytes of what orders a staged rule: its family, range and entry id.
const STAGE_KEY: usize = RANGE_LEN + 8;

fn by_stage_key(a: &[u8], b: &[u8]) -> std::cmp::Ordering {
    a[..STAGE_KEY].cmp(&b[..STAGE_KEY])
}

/// A rule of `ip` as the sorter takes it. Its first [`STAGE_KEY`] bytes sort by family (IPv4
/// first), first address, last address and entry id.
fn stage_rec(ip: IpRange, r: &Row) -> Vec<u8> {
    let mut b = Vec::with_capacity(160);
    b.push(u8::from(!ip.v4));
    b.extend_from_slice(&ip.first.to_be_bytes());
    b.extend_from_slice(&ip.last.to_be_bytes());
    // The sign bit flipped, so that signed ids sort as bytes.
    b.extend_from_slice(&(r.entry_id ^ i64::MIN).to_be_bytes());
    let o = &r.order;
    put_var(&mut b, u64::from(o.position));
    put_var(&mut b, zigzag(o.line_no));
    put_var(&mut b, zigzag(i64::from(o.flags)));
    for s in [
        o.rule_type,
        o.kind,
        &o.key,
        &o.value_json,
        &r.feed,
        &r.first_seen_at,
    ] {
        put_bytes(&mut b, s.as_bytes());
    }
    b
}

/// The rule [`stage_rec`] wrote.
fn row_of_rec(rec: &[u8]) -> Result<Row> {
    let mut r = Reader::new(rec);
    r.bytes(RANGE_LEN)?;
    let entry_id = i64::from_be_bytes(r.array()?) ^ i64::MIN;
    let position = r.var_u32()?;
    let line_no = unzigzag(r.var()?);
    let flags = unzigzag(r.var()?);
    let mut text = || -> Result<String> { Ok(std::str::from_utf8(r.len_bytes()?)?.to_string()) };
    let (rule_type, kind, key, value_json) = (text()?, text()?, text()?, text()?);
    let (feed, first_seen_at) = (text()?, text()?);
    let (flags, rule) = super::source::stored_rule(&rule_type, &kind, &key, flags, &value_json)
        .ok_or_else(|| anyhow!("a staged IP rule does not parse"))?;
    Ok(Row {
        order: OrderKey {
            position,
            line_no,
            rule_type: rule.rule_type.as_str(),
            kind: rule.kind.as_str(),
            key,
            flags,
            value_json,
        },
        feed,
        rule,
        first_seen_at,
        entry_id,
    })
}

/// The staged rules not read yet, in order: at least one.
struct Staged {
    sorted: Sorted,
    /// The record of the next one.
    next: Vec<u8>,
}

impl Staged {
    /// `None`: there is no rule.
    fn start(mut sorted: Sorted) -> Result<Option<Staged>> {
        let next = sorted.pull()?.map(<[u8]>::to_vec);
        Ok(next.map(|next| Staged { sorted, next }))
    }

    /// Moves to the next rule; `None` at the end. An entry staged twice is one rule, the first.
    fn advance(mut self) -> Result<Option<Staged>> {
        while let Some(rec) = self.sorted.pull()? {
            if by_stage_key(rec, &self.next).is_ne() {
                self.next.clear();
                self.next.extend_from_slice(rec);
                return Ok(Some(self));
            }
        }
        Ok(None)
    }

    /// The family (0: IPv4, 1: IPv6) and first address of the next rule.
    fn next_at(&self) -> Result<(u8, u128)> {
        let mut r = Reader::new(&self.next);
        Ok((r.u8()?, u128::from_be_bytes(r.array()?)))
    }

    /// One page of family `fam`'s rules: whole range groups (every rule with one first and last
    /// address), at least `limit` rules unless the family ends first, each group in bundle order.
    /// Returns the groups and the rules after them.
    fn read_groups(self, fam: u8, limit: usize) -> Result<(Vec<Vec<Row>>, Option<Staged>)> {
        let mut groups: Vec<Vec<Row>> = Vec::new();
        let mut group: Vec<Row> = Vec::new();
        let mut range = self.next[..RANGE_LEN].to_vec();
        let mut n = 0;
        let mut left = Some(self);
        while let Some(s) = left.take_if(|s| s.next[0] == fam) {
            if s.next[..RANGE_LEN] != range[..] {
                groups.push(std::mem::take(&mut group));
                if n >= limit {
                    left = Some(s);
                    break;
                }
                range.copy_from_slice(&s.next[..RANGE_LEN]);
            }
            group.push(row_of_rec(&s.next)?);
            n += 1;
            left = s.advance()?;
        }
        if !group.is_empty() {
            groups.push(group);
        }
        for g in &mut groups {
            g.sort_by(|a, b| a.order.cmp(&b.order));
        }
        Ok((groups, left))
    }
}

/// The fold of the staged rules while it runs (see the module docs).
pub struct IpFold {
    /// The previous head's IP shards and their set checksums.
    prev: BTreeMap<IpShardId, SetChecksum>,
    /// The family being swept (0: IPv4, 1: IPv6, 2: done).
    fam: u8,
    /// The rules not read yet (`None`: every rule is read), and where the next one is.
    staged: Option<Staged>,
    next: Option<(u8, u128)>,
    /// The last sweep visited every point below the horizon: read more first.
    starved: bool,
    sweep: Sweep,
    /// Runs of shards not complete yet; completed shards waiting to be stored.
    shards: BTreeMap<IpShardId, Vec<Run>>,
    complete: VecDeque<(IpShardId, Vec<Run>)>,
    seen: BTreeSet<IpShardId>,
    out: super::assemble::IpOutcome,
    counts: CompileCounts,
}

impl IpFold {
    fn new(ctx: &Ctx, staged: Option<Staged>) -> Result<IpFold> {
        let prev = ctx
            .prev
            .as_ref()
            .filter(|_| ctx.mode != Mode::Fresh)
            .map(|p| {
                p.head
                    .ip_shards
                    .iter()
                    .map(|s| (s.ip_shard, s.checksum))
                    .collect()
            })
            .unwrap_or_default();
        Ok(IpFold {
            prev,
            fam: 0,
            next: staged.as_ref().map(Staged::next_at).transpose()?,
            staged,
            starved: true,
            sweep: Sweep::new(),
            shards: BTreeMap::new(),
            complete: VecDeque::new(),
            seen: BTreeSet::new(),
            out: super::assemble::IpOutcome {
                recomputed: true,
                ..Default::default()
            },
            counts: CompileCounts {
                suppressors: ctx.counts.suppressors,
                ..CompileCounts::default()
            },
        })
    }

    /// The horizon of the family being swept: the first address of its next unread rule.
    fn horizon(&self) -> Option<u128> {
        self.next.filter(|(f, _)| *f == self.fam).map(|(_, a)| a)
    }

    /// True when the family's rules are all read.
    fn fam_read(&self) -> bool {
        self.next.is_none_or(|(f, _)| f != self.fam)
    }
}

/// One fold step; `true` when every shard is folded, diffed and stored ([`Ctx::ips`] then holds
/// the outcome).
pub async fn fold_step(cx: &BuildCx, ctx: &mut Ctx) -> Result<bool> {
    let mut f = ctx.ip_fold.take().ok_or_else(|| anyhow!("IP fold missing"))?;
    let bundle = ctx.spec.id.clone();
    let fresh = ctx.mode == Mode::Fresh;
    let rows_per_step = cx.compiler.step_rows(FOLD_ROWS);
    let work_per_step = cx.compiler.step_rows(SWEEP_WORK);
    let shards_per_step = cx.compiler.step_rows(SHARDS_PER_STEP);
    // Read a page when the sweep needs one.
    if f.fam < 2 && !f.fam_read() && (f.starved || f.sweep.buffered() < rows_per_step.div_ceil(2)) {
        let staged = f
            .staged
            .take()
            .ok_or_else(|| anyhow!("the staged IP rules are missing"))?;
        let fam = f.fam;
        let (groups, staged) = on_files(move || staged.read_groups(fam, rows_per_step)).await?;
        f.next = staged.as_ref().map(Staged::next_at).transpose()?;
        f.staged = staged;
        for rows in groups {
            for rule in super::compile::compile_ips_ordered(&ctx.wide, &rows, &mut f.counts)? {
                f.out.rules += 1;
                f.sweep.push(rule);
            }
        }
        f.starved = false;
    }
    // Sweep.
    if f.fam < 2 {
        let mut rich = ctx.rich.take().ok_or_else(|| anyhow!("rich builder missing"))?;
        let horizon = f.horizon();
        let read_all = f.fam_read();
        let mut emitted: Vec<Run> = Vec::new();
        let mut work = work_per_step;
        let drained = f
            .sweep
            .run(horizon, &mut work, &mut rich, &mut |r| emitted.push(r));
        let fam_done = drained && read_all;
        if fam_done {
            f.sweep.flush(&mut |r| emitted.push(r));
        }
        ctx.rich = Some(rich);
        let v4 = f.fam == 0;
        for r in emitted {
            split_into(&mut f.shards, v4, r);
        }
        f.starved = drained && !read_all;
        // Shards the sweep is past.
        let low = if fam_done { None } else { f.sweep.low(horizon) };
        let done: Vec<IpShardId> = f
            .shards
            .keys()
            .filter(|id| id.is_v4() == v4 && low.is_none_or(|l| id.bounds().1 < l))
            .copied()
            .collect();
        for id in done {
            if let Some(runs) = f.shards.remove(&id) {
                f.seen.insert(id);
                f.complete.push_back((id, runs));
            }
        }
        if fam_done {
            f.fam += 1;
            f.sweep = Sweep::new();
            f.starved = true;
        }
    }
    // Diff and store completed shards, a few per step.
    let mut batch: Vec<(IpShardId, Vec<Run>)> = Vec::new();
    while batch.len() < shards_per_step {
        match f.complete.pop_front() {
            Some(x) => batch.push(x),
            None => break,
        }
    }
    if !batch.is_empty() {
        let prev = f.prev.clone();
        let b = bundle.clone();
        let keyset = cx.keys.clone();
        let (changed, ops) = cx
            .db
            .read(move |c| {
                let head = keyset.head(c, &b);
                let mut changed: Vec<(IpShardId, Vec<Run>)> = Vec::new();
                let mut ops: Vec<(IpShardId, u64)> = Vec::new();
                for (id, new) in batch {
                    let cs = super::assemble::runs_checksum(id, &new);
                    match prev.get(&id) {
                        Some(old) if *old == cs && !new.is_empty() => {}
                        None if new.is_empty() => {}
                        Some(_) if !new.is_empty() => {
                            let old_runs = head.ip_runs(id)?;
                            let (dels, ups) = diff_runs(&old_runs, &new);
                            ops.push((id, (dels.len() + ups.len()) as u64));
                            changed.push((id, new));
                        }
                        _ => changed.push((id, new)),
                    }
                }
                Ok::<_, anyhow::Error>((changed, ops))
            })
            .await?;
        for (id, n) in ops {
            f.out.ops.insert(id, n);
        }
        for (id, runs) in &changed {
            f.out.changed.insert(*id, runs.len() as u64);
        }
        if !changed.is_empty() {
            let b = bundle.clone();
            let keyset = cx.keys.clone();
            // Only the build's work files are written: this holds no writer of `core.db`.
            cx.db
                .read(move |c| keyset.build(c, &b, fresh).stage_ip_runs(&changed))
                .await?;
        }
    }
    if f.fam >= 2 && f.complete.is_empty() && f.shards.is_empty() {
        // Shards of the previous head that hold no run any more go.
        for id in f.prev.keys() {
            if !f.seen.contains(id) {
                f.out.changed.insert(*id, 0);
            }
        }
        ctx.counts.badfiltered += f.counts.badfiltered;
        ctx.counts.entity_refused += f.counts.entity_refused;
        ctx.counts.suppressors = f.counts.suppressors;
        ctx.ips = Some(std::mem::take(&mut f.out));
        return Ok(true);
    }
    ctx.ip_fold = Some(f);
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use picket_bundle::runs::fold_runs;
    use picket_rules::Rule;
    use picket_rules::ip::IpRange;

    #[test]
    fn a_bundle_has_a_size() {
        let of = |feeds: &[usize]| {
            let mut n = Count::default();
            for (feed, rules) in feeds.iter().enumerate() {
                (0..*rules).for_each(|_| n.add(feed));
            }
            n
        };
        let mut at = LoadAt {
            all: of(&[4_000_000, 5_000_000, 1_000_000]),
            v6: of(&[0, 1_000_000, 1_000_000]),
            in_net: [(9, of(&[7])), (10, of(&[0, 900_000, 1_100_000]))].into(),
            ..Default::default()
        };
        assert_eq!(at.past_limit(), None);
        at.all.add(2);
        let past = |at: &LoadAt| at.past_limit().unwrap();
        assert_eq!(
            past(&at),
            ("more than 10000000 IP address rules".into(), (1, 5_000_000))
        );
        at.in_net.get_mut(&10).unwrap().add(3);
        let says = "more than 2000000 IP address rules in 10.0.0.0/8".into();
        assert_eq!(past(&at), (says, (2, 1_100_000)));
        at.v6.add(2);
        let says = "more than 2000000 IP address rules for IPv6".into();
        assert_eq!(past(&at), (says, (2, 1_000_001)));

        let mut counted = LoadAt::default();
        for ip in ["10.1.2.3", "10.0.0.0/8", "10.0.0.0/7", "2001:db8::1"] {
            counted.count(IpRange::parse(ip).unwrap());
        }
        let nets: Vec<_> = counted.in_net.iter().map(|(net, n)| (*net, n.all)).collect();
        assert_eq!(
            (counted.all.all, counted.v6.all, nets),
            (4, 1, vec![(10, 3), (11, 1)])
        );
    }

    fn rng(seed: u64) -> impl FnMut() -> u64 {
        let mut x = seed | 1;
        move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        }
    }

    fn order(i: usize) -> OrderKey {
        OrderKey {
            position: 0,
            line_no: i as i64,
            rule_type: "ip",
            kind: "ip_range",
            key: String::new(),
            flags: 0,
            value_json: String::new(),
        }
    }

    fn input(at: usize, rule: IpRuleInput) -> Input {
        Input::new(order(at), rule, Arc::default()).unwrap()
    }

    /// `range` without `exempt`, one range taken out after the other.
    fn cut(range: IpRange, exempt: &[IpRange]) -> Vec<IpRange> {
        let mut left = vec![range];
        for e in exempt.iter().filter(|e| e.v4 == range.v4) {
            left = left
                .into_iter()
                .flat_map(|r| {
                    let before = (r.first < e.first).then(|| IpRange {
                        last: r.last.min(e.first - 1),
                        ..r
                    });
                    let after = (r.last > e.last).then(|| IpRange {
                        first: r.first.max(e.last + 1),
                        ..r
                    });
                    before.into_iter().chain(after)
                })
                .collect();
        }
        left
    }

    /// Exempt ranges as a feed's index gives them, sorted with gaps between them: some addresses near
    /// the bases of [`the_sweep_equals_fold_runs`]'s rules, and wide ones.
    fn random_exempt(next: &mut impl FnMut() -> u64) -> Arc<[IpRange]> {
        let mut out = Vec::new();
        for v4 in [true, false] {
            let mut at = 0u128;
            for _ in 0..next() % 60 {
                let first = at + 2 + u128::from(next() % 3) * u128::from(next() % (1 << 23));
                let last = first + u128::from(next() % 3) * u128::from(next() % 500);
                at = last;
                out.push(IpRange { v4, first, last });
            }
        }
        out.into()
    }

    /// A sorter on files in memory that holds `budget` bytes (64 KiB at least) before it writes a run.
    fn sorter(budget: usize) -> (Sorter, crate::store::fs::MemFs) {
        use crate::store::fs::{Fs, MemFs};
        let mem = MemFs::new();
        let dir = std::path::Path::new("/staging");
        mem.create_dir_all(dir).unwrap();
        let fs: crate::store::fs::FsRef = Arc::new(mem.clone());
        (Sorter::new(&fs, dir, "t", budget, by_stage_key), mem)
    }

    fn staged(rows: &[Row]) -> (Option<Staged>, crate::store::fs::MemFs) {
        let (mut s, mem) = sorter(1);
        for r in rows {
            s.push(&stage_rec(r.rule.ip_range().unwrap(), r)).unwrap();
        }
        assert!(rows.len() < 5_000 || s.spilled_runs() > 1);
        (Staged::start(s.finish().unwrap()).unwrap(), mem)
    }

    /// Rules of many feeds, each feed's in address order, in both families: ranges that nest, the
    /// same range in several feeds, ids and lines of any order, and some entries staged twice.
    fn rows_of_feeds(seed: u64) -> Vec<Row> {
        let mut next = rng(seed);
        let mut out = Vec::new();
        for f in 0..40u32 {
            let mut feed: Vec<Row> = (0..200)
                .map(|i| {
                    let (net, len) = (next() % 700, 24 + next() % 9);
                    let key = match next() % 3 {
                        // Every feed has these two.
                        _ if i < 2 => format!("10.{i}.0.0/16"),
                        0 => format!("2001:db8:{net:x}::/{}", len + 24),
                        _ => format!("10.{}.{}.0/{len}", net % 7, net % 100),
                    };
                    let flags = [Flags::B_EXACT, Flags::A_EXACT][(next() % 2) as usize].bits();
                    let rule = Rule::from_stored("ip", "ip_range", &key, flags, "{}").unwrap();
                    Row {
                        order: OrderKey {
                            position: f,
                            line_no: (next() % 1_000) as i64 - 10,
                            rule_type: rule.rule_type.as_str(),
                            kind: rule.kind.as_str(),
                            key,
                            flags,
                            value_json: "{}".into(),
                        },
                        feed: format!("feed-{f}"),
                        rule,
                        first_seen_at: format!("2030-01-01T00:00:{:02}Z", next() % 60),
                        entry_id: (next() >> 20) as i64 - 1_000,
                    }
                })
                .collect();
            feed.sort_by_key(|r| {
                let ip = r.rule.ip_range().unwrap();
                (!ip.v4, ip.first, ip.last)
            });
            let again = feed[feed.len() - 1].clone();
            feed.push(Row {
                first_seen_at: "again".into(),
                ..again
            });
            out.extend(feed);
        }
        out
    }

    /// The staged rules come in groups as a table keyed by family, range and entry id gives them,
    /// whatever the page size, and the runs are gone once they are read.
    #[test]
    fn staged_rules_come_in_the_order_of_a_table() {
        for seed in 1..4u64 {
            let rows = rows_of_feeds(seed);
            let db = rusqlite::Connection::open_in_memory().unwrap();
            db.execute_batch(
                r#"CREATE TABLE rules (fam INTEGER, "first" BLOB, "last" BLOB, entry_id INTEGER, i INTEGER,
                     PRIMARY KEY (fam, "first", "last", entry_id)) WITHOUT ROWID; BEGIN;"#,
            )
            .unwrap();
            for (i, r) in rows.iter().enumerate() {
                let ip = r.rule.ip_range().unwrap();
                db.prepare_cached("INSERT OR IGNORE INTO rules VALUES (?1, ?2, ?3, ?4, ?5)")
                    .unwrap()
                    .execute(rusqlite::params![
                        !ip.v4,
                        ip.first.to_be_bytes(),
                        ip.last.to_be_bytes(),
                        r.entry_id,
                        i
                    ])
                    .unwrap();
            }
            let mut want: Vec<(IpRange, Vec<Row>)> = Vec::new();
            for i in db
                .prepare(r#"SELECT i FROM rules ORDER BY fam, "first", "last", entry_id"#)
                .unwrap()
                .query_map([], |r| r.get::<_, usize>(0))
                .unwrap()
            {
                let row = rows[i.unwrap()].clone();
                let ip = row.rule.ip_range().unwrap();
                match want.last_mut().filter(|(range, _)| *range == ip) {
                    Some((_, g)) => g.push(row),
                    None => want.push((ip, vec![row])),
                }
            }
            for (_, g) in &mut want {
                g.sort_by(|a, b| a.order.cmp(&b.order));
            }
            // One run holds a few feeds, so equal ranges of feeds far apart come from several runs. The
            // smallest pages below end inside such a group.
            assert!(
                want.iter().any(|(_, g)| {
                    g.len() > 7 && g[g.len() - 1].order.position - g[0].order.position > 20
                })
            );
            let text = |rows: &[Row]| format!("{rows:?}");
            for limit in [1, 7, 1_000, usize::MAX] {
                let (mut left, mem) = staged(&rows);
                let mut at = 0;
                for fam in [0u8, 1] {
                    while let Some(s) = left.take_if(|s| s.next[0] == fam) {
                        let (groups, rest) = s.read_groups(fam, limit).unwrap();
                        let n: usize = groups.iter().map(Vec::len).sum();
                        let before_last = n - groups.last().unwrap().len();
                        assert!(before_last < limit, "{n} rules for a page of {limit}");
                        for g in groups {
                            assert_eq!(text(&g), text(&want[at].1), "seed {seed}, group {at}");
                            at += 1;
                        }
                        let next = rest.as_ref().map(|s| s.next_at().unwrap());
                        let want_next = want.get(at).map(|(ip, _)| (u8::from(!ip.v4), ip.first));
                        assert_eq!(next, want_next);
                        assert!(n >= limit || next.is_none_or(|(f, _)| f != fam));
                        left = rest;
                    }
                }
                assert_eq!(at, want.len());
                assert!(left.is_none() && mem.files().is_empty());
            }
        }
        assert!(staged(&[]).0.is_none(), "no rule is the end");
    }

    /// A next rule that can't be read is an error, not the end of the rules: a build that took it for
    /// the end would leave out every rule from there on.
    #[test]
    fn a_failed_read_of_the_next_rule_is_not_the_end_of_the_rules() {
        let rows = rows_of_feeds(1);
        // Runs of several frames: the damage is past the first one, which the merge reads as it starts.
        let (mut s, mem) = sorter(256 << 10);
        for r in &rows {
            s.push(&stage_rec(r.rule.ip_range().unwrap(), r)).unwrap();
        }
        let run = mem.files()[0].clone();
        let mut bytes = mem.read(&run).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0xff;
        mem.overwrite(&run, &bytes);
        let mut read = Staged::start(s.finish().unwrap());
        assert!(matches!(read, Ok(Some(_))));
        for fam in [0u8, 1] {
            if let Ok(Some(s)) = read {
                read = s.read_groups(fam, usize::MAX).map(|(_, left)| left);
            }
        }
        assert!(read.is_err(), "the failed read ended the rules");
    }

    /// The sweep, fed in pages with small work budgets, gives fold_runs' runs and rich sets, also of
    /// rules with exempt addresses cut out.
    #[test]
    fn the_sweep_equals_fold_runs() {
        for seed in 1..40u64 {
            let mut next = rng(seed);
            let n = (next() % 400) as usize + 1;
            let mut rules: Vec<IpRuleInput> = Vec::new();
            for i in 0..n {
                let v4 = !next().is_multiple_of(4);
                let span: u128 = if v4 { 1 << 32 } else { u128::MAX };
                let base = if next().is_multiple_of(3) {
                    (next() as u128) % span
                } else {
                    ((next() % 4) as u128) << 24
                };
                let len = match next() % 5 {
                    0 => 0,
                    1 => (next() % 300) as u128,
                    2 => (1u128 << 24) + (next() % 1000) as u128,
                    3 => (next() as u128) % (1u128 << 30),
                    _ => (next() % 20) as u128,
                };
                let first = base.min(span - 1);
                let last = first.saturating_add(len).min(span - 1);
                let flags =
                    [Flags::B_EXACT, Flags::A_EXACT, Flags::IMP_B_EXACT, Flags::NONE][(next() % 4) as usize];
                let rich = next().is_multiple_of(6).then(|| picket_rules::rule::RichRule {
                    flags: Flags::B_EXACT,
                    hosts_ip: Some(std::net::IpAddr::from([10, 0, 0, (i % 3) as u8])),
                    ..Default::default()
                });
                rules.push(IpRuleInput {
                    range: IpRange { v4, first, last },
                    flags,
                    rich,
                });
            }
            // Two feeds' exceptions, and a feed without any.
            let feeds = [Arc::default(), random_exempt(&mut next), random_exempt(&mut next)];
            let left: Vec<IpRuleInput> = rules
                .iter()
                .enumerate()
                .flat_map(|(i, r)| {
                    cut(r.range, &feeds[i % 3])
                        .into_iter()
                        .map(|range| IpRuleInput { range, ..r.clone() })
                })
                .collect();
            let mut want_rich = RichBuilder::new();
            let want = fold_runs(&left, &mut want_rich);
            // The sweep: each family sorted by first (stable: input order among equals).
            let mut got_rich = RichBuilder::new();
            let mut got: BTreeMap<IpShardId, Vec<Run>> = BTreeMap::new();
            for v4 in [true, false] {
                let mut fam: Vec<(usize, &IpRuleInput)> = rules
                    .iter()
                    .enumerate()
                    .filter(|(_, r)| r.range.v4 == v4)
                    .collect();
                fam.sort_by_key(|(_, r)| r.range.first);
                let mut s = Sweep::new();
                let page = (next() % 37) as usize + 1;
                let mut i = 0;
                loop {
                    let end = (i + page).min(fam.len());
                    // Whole groups of equal first addresses.
                    let mut end = end;
                    while end < fam.len() && end > 0 && fam[end].1.range.first == fam[end - 1].1.range.first {
                        end += 1;
                    }
                    for (k, r) in &fam[i..end] {
                        if let Some(i) = Input::new(order(*k), (*r).clone(), feeds[k % 3].clone()) {
                            s.push(i);
                        }
                    }
                    i = end;
                    let horizon = fam.get(i).map(|(_, r)| r.range.first);
                    loop {
                        let mut work = (next() % 50) as usize + 1;
                        let mut out = Vec::new();
                        let drained = s.run(horizon, &mut work, &mut got_rich, &mut |r| out.push(r));
                        for r in out {
                            split_into(&mut got, v4, r);
                        }
                        if drained {
                            break;
                        }
                    }
                    if horizon.is_none() {
                        let mut out = Vec::new();
                        s.flush(&mut |r| out.push(r));
                        for r in out {
                            split_into(&mut got, v4, r);
                        }
                        break;
                    }
                }
            }
            assert_eq!(got, want, "seed {seed}");
            assert_eq!(
                got_rich.to_bytes().unwrap(),
                want_rich.to_bytes().unwrap(),
                "seed {seed}: the same rich sets in the same order"
            );
        }
    }

    fn drain_horizon(
        s: &mut Sweep,
        horizon: Option<u128>,
        work_budget: usize,
        v4: bool,
        rich: &mut RichBuilder,
        out: &mut BTreeMap<IpShardId, Vec<Run>>,
    ) {
        loop {
            let mut work = work_budget;
            let mut emitted = Vec::new();
            let drained = s.run(horizon, &mut work, rich, &mut |r| emitted.push(r));
            for r in emitted {
                split_into(out, v4, r);
            }
            if drained {
                break;
            }
        }
    }

    fn flush_into(s: &mut Sweep, v4: bool, out: &mut BTreeMap<IpShardId, Vec<Run>>) {
        let mut flushed = Vec::new();
        s.flush(&mut |r| flushed.push(r));
        for r in flushed {
            split_into(out, v4, r);
        }
    }

    fn random_addr(next: &mut impl FnMut() -> u64, v4: bool) -> u128 {
        let lo = u128::from(next());
        let hi = u128::from(next());
        if v4 {
            lo & u128::from(u32::MAX)
        } else {
            (hi << 64) | lo
        }
    }

    /// Samples an address biased toward family bounds (`0`, `max_addr`), `/8` shard boundaries,
    /// and optionally an existing staged start address (to exercise repeated horizons).
    fn sample_addr(next: &mut impl FnMut() -> u64, v4: bool, max_addr: u128, existing: &[u128]) -> u128 {
        match next() % 5 {
            0 => 0,
            1 => max_addr,
            2 if !existing.is_empty() => existing[(next() as usize) % existing.len()],
            3 => ((next() % 4) as u128) << 24,
            _ => random_addr(next, v4),
        }
    }

    fn random_rule(next: &mut impl FnMut() -> u64, idx: usize) -> IpRuleInput {
        let v4 = !next().is_multiple_of(3);
        let max_addr: u128 = if v4 { u128::from(u32::MAX) } else { u128::MAX };
        let first = sample_addr(next, v4, max_addr, &[]);
        let len = match next() % 5 {
            0 => 0,
            1 => (next() % 200) as u128,
            2 => (1u128 << 24) + (next() % 500) as u128,
            3 => max_addr,
            _ => (next() % 32) as u128,
        };
        let last = first.saturating_add(len).min(max_addr);
        let flags = [Flags::B_EXACT, Flags::A_EXACT, Flags::IMP_B_EXACT, Flags::NONE][(next() % 4) as usize];
        let rich = next().is_multiple_of(5).then(|| picket_rules::rule::RichRule {
            flags: Flags::B_EXACT,
            hosts_ip: Some(std::net::IpAddr::from([10, 0, 0, (idx % 4) as u8])),
            ..Default::default()
        });
        IpRuleInput {
            range: IpRange { v4, first, last },
            flags,
            rich,
        }
    }

    fn random_rules_with_extremes(seed: u64, next: &mut impl FnMut() -> u64) -> Vec<IpRuleInput> {
        let n = (next() % 180) as usize + 5;
        let mut rules = Vec::with_capacity(n + 2);
        // Include full-space ranges on every third seed to stress horizon clipping up to max.
        if seed.is_multiple_of(3) {
            rules.push(IpRuleInput {
                range: IpRange {
                    v4: true,
                    first: 0,
                    last: u128::from(u32::MAX),
                },
                flags: Flags::B_EXACT,
                rich: None,
            });
            rules.push(IpRuleInput {
                range: IpRange {
                    v4: false,
                    first: 0,
                    last: u128::MAX,
                },
                flags: Flags::B_EXACT,
                rich: None,
            });
        }
        for i in 0..n {
            rules.push(random_rule(next, i));
        }
        rules
    }

    type StagedItem<'a> = (u128, Option<(usize, &'a IpRuleInput)>);

    /// Builds one family's staged stream mixing real rules (`Some`) with empty compiled groups
    /// (`None`), sorted stably by `first` address.
    fn staged_family_with_empties<'a>(
        rules: &'a [IpRuleInput],
        v4: bool,
        next: &mut impl FnMut() -> u64,
    ) -> Vec<StagedItem<'a>> {
        let max_addr: u128 = if v4 { u128::from(u32::MAX) } else { u128::MAX };
        let mut stream: Vec<StagedItem<'a>> = rules
            .iter()
            .enumerate()
            .filter(|(_, r)| r.range.v4 == v4)
            .map(|(k, r)| (r.range.first, Some((k, r))))
            .collect();
        let mut starts: Vec<u128> = stream.iter().map(|(first, _)| *first).collect();
        let empties = (next() % 40) as usize + 5;
        for _ in 0..empties {
            let addr = sample_addr(next, v4, max_addr, &starts);
            starts.push(addr);
            stream.push((addr, None));
        }
        stream.sort_by_key(|(first, _)| *first);
        stream
    }

    /// Mirrors `fold_step`'s per-family sweep and `low()`-driven shard completion.
    struct StagedSweep {
        v4: bool,
        seed: u64,
        sweep: Sweep,
        open: BTreeMap<IpShardId, Vec<Run>>,
        done: BTreeSet<IpShardId>,
    }

    impl StagedSweep {
        fn new(v4: bool, seed: u64) -> Self {
            Self {
                v4,
                seed,
                sweep: Sweep::new(),
                open: BTreeMap::new(),
                done: BTreeSet::new(),
            }
        }

        fn finalize_completed(&mut self, low: Option<u128>, out: &mut BTreeMap<IpShardId, Vec<Run>>) {
            let finished: Vec<IpShardId> = self
                .open
                .keys()
                .filter(|id| id.is_v4() == self.v4 && low.is_none_or(|l| id.bounds().1 < l))
                .copied()
                .collect();
            for id in finished {
                assert!(
                    self.done.insert(id),
                    "seed {}: shard {id} finalized more than once",
                    self.seed
                );
                if let Some(runs) = self.open.remove(&id) {
                    out.insert(id, runs);
                }
            }
        }

        fn drain_page(
            &mut self,
            horizon: Option<u128>,
            next: &mut impl FnMut() -> u64,
            rich: &mut RichBuilder,
            out: &mut BTreeMap<IpShardId, Vec<Run>>,
        ) {
            loop {
                let mut work = (next() % 5) as usize + 1;
                let mut emitted = Vec::new();
                let drained = self.sweep.run(horizon, &mut work, rich, &mut |r| emitted.push(r));
                for r in emitted {
                    split_into(&mut self.open, self.v4, r);
                }
                let fam_done = drained && horizon.is_none();
                let low = if fam_done {
                    flush_into(&mut self.sweep, self.v4, &mut self.open);
                    None
                } else {
                    self.sweep.low(horizon)
                };
                self.finalize_completed(low, out);
                if drained {
                    break;
                }
            }
        }

        fn sweep_stream(
            mut self,
            stream: &[StagedItem<'_>],
            next: &mut impl FnMut() -> u64,
            rich: &mut RichBuilder,
            out: &mut BTreeMap<IpShardId, Vec<Run>>,
        ) {
            let mut i = 0usize;
            loop {
                let page = (next() % 7) as usize + 1;
                let end = (i + page).min(stream.len());
                for (k, r) in stream[i..end].iter().filter_map(|(_, item)| *item) {
                    self.sweep.push(input(k, r.clone()));
                }
                i = end;
                let horizon = stream.get(i).map(|(first, _)| *first);
                self.drain_page(horizon, next, rich, out);
                if horizon.is_none() {
                    assert!(self.open.is_empty(), "seed {}: unclosed shards", self.seed);
                    break;
                }
            }
        }
    }

    /// A live range clipped at a page horizon must resume at that horizon even when the next
    /// staged group compiles to zero rules (including `::/0` up to `u128::MAX`, multi-shard IPv4
    /// ranges, repeated horizons, rich rules, and tiny work budgets).
    #[test]
    fn sweep_preserves_range_across_empty_compiled_pages() {
        let range = |s: &str| IpRange::parse(s).unwrap();

        // 1. IPv4 /8 clipped by an empty group, followed by end of family.
        {
            let r1 = IpRuleInput {
                range: range("10.0.0.0/8"),
                flags: Flags::B_EXACT,
                rich: None,
            };
            let mut want_rich = RichBuilder::new();
            let want = fold_runs(std::slice::from_ref(&r1), &mut want_rich);

            let mut got_rich = RichBuilder::new();
            let mut got = BTreeMap::new();
            let mut s = Sweep::new();
            s.push(input(0, r1));
            let h = range("10.1.0.1/32").first;
            drain_horizon(&mut s, Some(h), 1, true, &mut got_rich, &mut got);
            // Next page had a group at `h` that compiled empty; no more rows remain.
            drain_horizon(&mut s, None, 1, true, &mut got_rich, &mut got);
            flush_into(&mut s, true, &mut got);
            assert_eq!(got, want, "IPv4 /8 across single empty page");
        }

        // 2. IPv4 /7 crossing /8 shards, multiple consecutive empty pages, repeated horizon,
        //    later surviving rule, and work=0 interruption on the resumed point.
        {
            let rules = vec![
                IpRuleInput {
                    range: range("10.0.0.0/7"),
                    flags: Flags::B_EXACT,
                    rich: None,
                },
                IpRuleInput {
                    range: range("11.1.0.0/16"),
                    flags: Flags::A_EXACT,
                    rich: None,
                },
            ];
            let mut want_rich = RichBuilder::new();
            let want = fold_runs(&rules, &mut want_rich);

            let mut got_rich = RichBuilder::new();
            let mut got = BTreeMap::new();
            let mut s = Sweep::new();
            s.push(input(0, rules[0].clone()));
            let h1 = range("10.128.0.1/32").first;
            let h2 = range("11.0.0.0/32").first;
            let h3 = range("11.1.0.0/16").first;
            drain_horizon(&mut s, Some(h1), 1, true, &mut got_rich, &mut got);
            // Empty page whose next row shares the same `first` address `h1`.
            drain_horizon(&mut s, Some(h1), 1, true, &mut got_rich, &mut got);
            // Second empty page advancing horizon to `h2`; hit work=0 right at `h1` first.
            let mut zero_work = 0;
            let mut emitted = Vec::new();
            assert!(
                !s.run(Some(h2), &mut zero_work, &mut got_rich, &mut |r| emitted.push(r)),
                "zero work at resumed point must yield drained=false without losing resume"
            );
            assert!(emitted.is_empty());
            drain_horizon(&mut s, Some(h2), 1, true, &mut got_rich, &mut got);
            // Third empty page advancing horizon to `h3`.
            drain_horizon(&mut s, Some(h3), 1, true, &mut got_rich, &mut got);
            // Surviving rule at `h3`.
            s.push(input(1, rules[1].clone()));
            drain_horizon(&mut s, None, 1, true, &mut got_rich, &mut got);
            flush_into(&mut s, true, &mut got);
            assert_eq!(got, want, "IPv4 /7 across multiple empty pages");
        }

        // 3. IPv6 ::/0 (last == u128::MAX) clipped at mid-range empty page and at u128::MAX.
        {
            let r1 = IpRuleInput {
                range: range("::/0"),
                flags: Flags::B_EXACT,
                rich: None,
            };
            let mut want_rich = RichBuilder::new();
            let want = fold_runs(std::slice::from_ref(&r1), &mut want_rich);

            let mut got_rich = RichBuilder::new();
            let mut got = BTreeMap::new();
            let mut s = Sweep::new();
            s.push(input(0, r1));
            let h1 = range("2001:db8::1/128").first;
            drain_horizon(&mut s, Some(h1), 1, false, &mut got_rich, &mut got);
            drain_horizon(&mut s, Some(u128::MAX), 1, false, &mut got_rich, &mut got);
            drain_horizon(&mut s, None, 1, false, &mut got_rich, &mut got);
            flush_into(&mut s, false, &mut got);
            assert_eq!(got, want, "IPv6 ::/0 across empty pages up to u128::MAX");
        }

        // 4. Rich rule spanning empty compiled pages must preserve runs and rich.json byte parity.
        {
            let rules = vec![
                IpRuleInput {
                    range: range("10.0.0.0/8"),
                    flags: Flags::NONE,
                    rich: Some(picket_rules::rule::RichRule {
                        flags: Flags::B_EXACT,
                        hosts_ip: Some(std::net::IpAddr::from([192, 0, 2, 1])),
                        ..Default::default()
                    }),
                },
                IpRuleInput {
                    range: range("10.2.0.0/16"),
                    flags: Flags::NONE,
                    rich: Some(picket_rules::rule::RichRule {
                        flags: Flags::A_EXACT,
                        hosts_ip: Some(std::net::IpAddr::from([192, 0, 2, 2])),
                        ..Default::default()
                    }),
                },
            ];
            let mut want_rich = RichBuilder::new();
            let want = fold_runs(&rules, &mut want_rich);

            let mut got_rich = RichBuilder::new();
            let mut got = BTreeMap::new();
            let mut s = Sweep::new();
            s.push(input(0, rules[0].clone()));
            let h_empty = range("10.1.0.1/32").first;
            let h_next = range("10.2.0.0/16").first;
            drain_horizon(&mut s, Some(h_empty), 1, true, &mut got_rich, &mut got);
            drain_horizon(&mut s, Some(h_next), 1, true, &mut got_rich, &mut got);
            s.push(input(1, rules[1].clone()));
            drain_horizon(&mut s, None, 1, true, &mut got_rich, &mut got);
            flush_into(&mut s, true, &mut got);
            assert_eq!(got, want, "rich IP runs across empty page");
            assert_eq!(
                got_rich.to_bytes().unwrap(),
                want_rich.to_bytes().unwrap(),
                "rich.json bytes must match full fold"
            );
        }

        // 5. `low()` accounts for `resume` when no run is pending yet (e.g. an active rule with
        //    empty flags spanning `u128::MAX` clipped at a horizon).
        {
            let mut rich = RichBuilder::new();
            let mut s = Sweep::new();
            s.push(input(
                0,
                IpRuleInput {
                    range: range("::/0"),
                    flags: Flags::NONE,
                    rich: None,
                },
            ));
            let h = range("2001:db8::1/128").first;
            let mut work = 1;
            let mut emitted = Vec::new();
            assert!(s.run(Some(h), &mut work, &mut rich, &mut |r| emitted.push(r)));
            assert!(emitted.is_empty());
            assert_eq!(s.low(None), Some(h));
        }
    }

    /// Randomized parity against `fold_runs` with empty compiled groups (horizons that emit zero
    /// rules), repeated horizons, extreme endpoints (`0`, `u32::MAX`, `u128::MAX`), small work
    /// budgets, and shard-completion `low()` checks.
    #[test]
    fn the_sweep_equals_fold_runs_with_empty_compiled_groups() {
        for seed in 1..60u64 {
            let mut next = rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15));
            let rules = random_rules_with_extremes(seed, &mut next);

            let mut want_rich = RichBuilder::new();
            let want = fold_runs(&rules, &mut want_rich);

            let mut got_rich = RichBuilder::new();
            let mut got: BTreeMap<IpShardId, Vec<Run>> = BTreeMap::new();
            for v4 in [true, false] {
                let stream = staged_family_with_empties(&rules, v4, &mut next);
                StagedSweep::new(v4, seed).sweep_stream(&stream, &mut next, &mut got_rich, &mut got);
            }
            assert_eq!(got, want, "seed {seed}");
            assert_eq!(
                got_rich.to_bytes().unwrap(),
                want_rich.to_bytes().unwrap(),
                "seed {seed}: the same rich sets in the same order"
            );
        }
    }
}
