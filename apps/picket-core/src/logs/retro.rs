//! Retro-match (core.md §6 "Retro-match"; §7 `category_answered` for feeds).
//!
//! When a feed run adds `dns` or `ip` entries, core matches them against the queries still in
//! the retention window that were allowed, or rewritten with records: `dns` entries against the
//! query name and every target name in the answer, `ip` entries against every answer address,
//! read from the answer `answer_id` names, else `response`, else the preview, using the distinct
//! names and IPs each hourly partition stores when it closes (`answered_names`,
//! `answered_ips`). An open hour is matched when it closes.
//!
//! - **Runs:** each applied run is recorded in `retro_runs` with the time it was applied (an entry
//!   counts only for answers before it), numbered in that order. Progress goes by that number,
//!   not by run ids, which two feeds' runs can finish out of order.
//! - **Progress** (README §2 Restarts): each partition's progress is a `core.db` row
//!   (`retro_progress`), committed in the same transaction as the alert effects and the metric
//!   increments ([`crate::metrics::outbox`]) of the step that made it; the partition's own writes
//!   (answered rows) come first and are idempotent. So a stop at any point repeats work without
//!   effects and never loses effects (build-and-test.md §5). It works on every log schema, since
//!   partitions are never migrated (storage.md §5).
//! - **Closing an hour** (its end plus [`CLOSE_GRACE`]): its answered records' names and
//!   addresses go into `answered_names`/`answered_ips` in pages of [`STEP_RECORDS`] by rowid; the
//!   hour's run progress starts at the newest run seen before the hour began. The partition gets
//!   the indexes an open one goes without ([`index_closed`]).
//! - **Late records** (stored after their hour closed): their names and addresses are added to
//!   the hour's tables, and they are matched against the additions already matched there (and the
//!   run in progress) that came after their event time.
//! - **A run** is matched against a closed hour in bounded steps, resumable at each: first the
//!   hour's distinct answered names, then its addresses, at most [`STEP_VALUES`] per step (fewer
//!   when its work would pass [`STEP_WORK`], see below), each tested against the run's additions
//!   compiled once ([`RunMatcher`]: its distinct keys and address rules in memory when they fit,
//!   else index probes; its block patterns, capped at [`RUN_PATTERNS`] with every one past the
//!   cap counted, tested condition-free through replay's one pattern budget); the values they hit
//!   are kept (`retro_values`). Only then, if any, the hour's answered records before the run are
//!   read in pages and their values checked against those hits, with each entry's conditions
//!   evaluated for the record.
//! - **Bounded matching:** a step looks each value up once and compiles a run's entries at it
//!   once, aggregates its matches as it finds them (per feed run and per alert key, never one per
//!   match), and counts its work against [`STEP_WORK`]: every index probe and row a value's
//!   lookup reads, every pattern it tests (hit or miss) and every (record, entry) evaluation. A
//!   step of the value phases stops after the value that brings its work to the cap, a late or
//!   record step after the record that does, its cursor there; the next step resumes after it.
//!   What it keeps of its lookups is bounded too ([`STEP_BYTES`]): it is dropped when a value needs
//!   the room, and a record that alone needs more is skipped and counted at once. A record whose
//!   matching keeps failing is skipped and counted after [`super::analysis::MAX_ATTEMPTS`] steps
//!   (`analysis_skipped{work="retro"}`), as is an alert key whose raise keeps failing: a bad item
//!   never stalls the others.
//! - **Counting:** an added entry counts for a record only if it would block the answer: a block
//!   rule (not an exception, `$badfilter`, rewrite or host mapping) of a feed and rule type that
//!   a bundle in the record's profile's `block` list takes (that list as in the record's config
//!   version), whose `$client`, `$ctag` or `$dnstype`, if any, matches the record, and which no
//!   exception or `$badfilter` rule of the same feed lifts there. An exception lifts what the
//!   compiler lets it, up to its limits on the exceptions of one block and of one feed
//!   ([`ReplayCaches::local_at`]). Nor does one count that the bundle, as its feeds are now, leaves out
//!   ([`ReplayCaches::leaves_out`]). A value the edge checks at several stages is checked with each
//!   stage's record type, and an entry counts once per value. Each match counts in `retro_hits{feed}` at the time of the run, and
//!   raises `category_answered` (keyed on the feed, the record's device on its edge and the
//!   registrable domain) for profiles whose
//!   `traffic_alerts.feed_categories` include the feed's category: a step's matches are grouped
//!   by alert key and each key is raised once with their count. An answer that only
//!   shows that the upstream blocked the name raises none ([`blocked_upstream`]), nor does a listed
//!   `0.0.0.0` or `::`: the device reached nothing. A feed the profile only trials
//!   never counts, nor does a record kept only for a trial (`trial_only`), nor one no block bundle
//!   was asked about: a forward zone's or local name, or one a temporary allow or an allow bundle
//!   let through ([`super::trial::eligible`]).
//!
//! Work on one partition holds that partition's retro lock, so a close, a run's match and a late
//! record never race.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, hash_map};
use std::net::IpAddr;
use std::ops::ControlFlow;
use std::sync::Arc;
use std::time::Duration;

use jiff::{SignedDuration, Timestamp};
use picket_api::edge_config::{BlockResponse, BlockResponseType};
use picket_api::logs::Stage;
use picket_rules::badfilter::cancels;
use picket_rules::exclusion::is_local_exception;
use picket_rules::ip::canonical_ip;
use picket_rules::matcher::Role;
use picket_rules::rule::PatternSpec;
use picket_rules::{BundleMatcher, Kind, Rule, RuleType};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::analysis::feed_category;
use super::attribution::{Env, stage_str};
use super::evidence::EvidenceRule;
use super::partition::{CLOSED_INDEXES, LogStore, Partition, closed_index, hour_key};
use super::record::Rec;
use super::replay::{BundleNow, ClientCtx, ReplayCaches, Value, names_client, row_bytes};
use crate::alerts::{self as alerts_mod, Changes, RaiseSpec, names};
use crate::compiler::guard::Identity;
use crate::compiler::source::{Row, cuts};
use crate::compiler::spec::{Spec, rule_type};
use crate::config::model::{BundleDef, BundlePurpose, Model};
use crate::entries::{Added as AddedBy, Entries, Entry, EntrySource};
use crate::metrics::outbox::{self, Item};
use crate::state::AppState;

/// How long after an hour ends it closes (records still in flight land first; later ones take
/// the late path).
pub const CLOSE_GRACE: SignedDuration = SignedDuration::from_mins(2);
/// Records one close, late or record step reads.
pub(super) const STEP_RECORDS: usize = 5_000;
/// Distinct answered values one step tests against a run's additions.
pub(super) const STEP_VALUES: usize = 20_000;
/// A run's added `dns` keys held in memory to test names against; past it each name's suffixes
/// are looked up in the entry source (bounded per step by [`STEP_VALUES`]).
pub const RUN_KEYS: usize = 100_000;
/// A run's added address rules held in memory (their network addresses); past it, lookups.
const RUN_IPS: usize = 50_000;
/// A run's added patterns tested (the compiler warns past 10k per feed, bundles.md §2); past it
/// the rest are left out and counted (`analysis_skipped{work="retro_patterns"}`).
pub const RUN_PATTERNS: usize = 20_000;
/// Hit values of one run kept for its record phase in one partition; past it every answered
/// record's values are tested in full.
const MAX_HIT_VALUES: usize = 50_000;
/// Work one retro step does at most (README §2 Bounded; core.md §3 bounded steps): each lookup
/// a value makes in the entry source and each entry it reads, each added pattern it
/// tests, hit or miss (at most [`RUN_PATTERNS`] per value), and each (record, entry) evaluation
/// counts one (a value's lookup at least one). A step that reaches it stops after the value (the
/// value phases) or the record (late records, the record phase) it is on, its cursor there; the
/// next step goes on from there.
pub const STEP_WORK: usize = 100_000;
/// Bytes one retro step keeps of the entries, exceptions and matches it finds ([`StepMatch`]). It
/// forgets what it found for earlier values when a value needs the room; a record that still needs
/// more is skipped and counted (`analysis_skipped{work="retro"}`). A step whose counted matches
/// take as much stops after the record it is on.
const STEP_BYTES: usize = 64 * 1024 * 1024;
/// Applied runs late records are matched against, at most (newest first).
const LATE_RUNS: usize = 2_000;

/// One added entry that may match.
#[derive(Clone, Debug)]
pub struct Added {
    pub run: i64,
    pub feed: String,
    pub entry: i64,
    pub rule: Rule,
    pub raw: String,
    pub line: Option<i64>,
    /// The entry's stored value, the last part of its place in bundle order.
    pub value_json: String,
}

impl Added {
    /// Bytes it takes, approximately: its rule's text and conditions are part of the line.
    fn bytes(&self) -> usize {
        size_of::<Added>()
            .saturating_add(self.feed.len())
            .saturating_add(self.raw.len().saturating_mul(4))
            .saturating_add(self.value_json.len())
    }

    /// Its row in a bundle of its feed alone.
    fn row(&self) -> Row {
        let mut row = Row::alone(self.feed.clone(), self.rule.clone(), self.entry);
        row.order.line_no = self.line.unwrap_or(0);
        row.order.value_json.clone_from(&self.value_json);
        row
    }

    /// Bytes a list with this entry takes. The [`RunMatcher`] holds the patterns.
    fn listed_bytes(&self) -> usize {
        let own = match self.rule.key_kind() {
            Kind::Pattern | Kind::Regex => 0,
            _ => self.bytes(),
        };
        own.saturating_add(LISTED)
    }
}

/// Bytes a list and the index beside it take per entry.
const LISTED: usize = 128;
/// Bytes a matcher takes for each `$denyallow` entity its rules name: its part of the public suffix
/// list.
const ENTITY_BYTES: usize = 768 * 1024;

/// A run core has seen, with when it saw it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeenRun {
    pub id: i64,
    pub feed: String,
    pub at: Timestamp,
}

/// One `category_answered` key's matches in a step: the first match (shown in the alert: its
/// device's record, the rule, and the value with the stage it was checked at), the feed's
/// category, the name the feed marks bad, the device ([`super::evidence::group_of`] on the
/// record's edge), the matches' count and up to 16 matched addresses of servers ([`names_a_server`]).
struct Group {
    rec: Arc<Rec>,
    run: SeenRun,
    entry: Arc<Added>,
    stage: Stage,
    value: String,
    cat: &'static str,
    bad_name: String,
    device: String,
    n: u32,
    ips: BTreeSet<String>,
}

/// Whether `r`'s answer led the device nowhere ([`picket_wire::log::leads_nowhere`]) or was a refusal, as
/// when its upstream blocks the name, or the upstream says that it does.
fn blocked_upstream(r: &Rec, model: &Model) -> bool {
    let block_page = crate::config::shared::block_page_ips(model);
    if r.answer_wire
        .as_deref()
        .is_some_and(|w| super::record::upstream_blocked(w, &block_page))
    {
        return true;
    }
    let v = r.answer_values();
    if v.addrs.is_empty() && v.targets.is_empty() && r.rcode != "NOERROR" {
        return r.rcode == "REFUSED";
    }
    let addrs = v.addrs.iter().filter_map(|(a, _)| match a {
        Value::Ip(ip) => Some(*ip),
        Value::Name(_) => None,
    });
    picket_wire::log::leads_nowhere(r.qtype_num(), addrs, !v.targets.is_empty())
}

fn unspecified(v: &Value) -> bool {
    matches!(v, Value::Ip(ip) if picket_api::is_unspecified(*ip))
}

/// Whether `ip` in an answer tells which server it leads to, so that other answers with it are related.
/// A loopback address doesn't, nor does the one a profile's blocked replies give (`reply`): the replies
/// for unrelated names share it.
fn names_a_server(ip: IpAddr, reply: &BlockResponse) -> bool {
    let own = reply.kind == BlockResponseType::CustomIp
        && (reply.ipv4.map(IpAddr::V4) == Some(ip) || reply.ipv6.map(|a| canonical_ip(a.into())) == Some(ip));
    !own && !ip.is_loopback()
}

/// A step's matches, aggregated as they are found (core.md §6 retro-match: each match counts in
/// `retro_hits{feed}` at the time of its run; `category_answered` is raised once per key with the
/// matches' count), so a step holds one entry per feed run and per alert key, never one per
/// match.
#[derive(Default)]
pub struct Tally {
    /// `retro_hits` per (feed, run time in Unix ms).
    per_run: BTreeMap<(String, i64), u64>,
    groups: BTreeMap<String, Group>,
    /// Matches counted.
    pub hits: usize,
}

impl Tally {
    /// Counts one match of an entry `run` added.
    fn hit(&mut self, run: &SeenRun) {
        self.hits += 1;
        *self
            .per_run
            .entry((run.feed.clone(), run.at.as_millisecond()))
            .or_insert(0) += 1;
    }

    /// Groups one match of `entry` (added by `run`) at `value` of record `rec`, checked at
    /// `stage`, under its `category_answered` key when the record's profile alerts on the feed's
    /// category (current model).
    fn add(
        &mut self,
        model: &Model,
        run: &SeenRun,
        entry: &Arc<Added>,
        rec: &Arc<Rec>,
        stage: Stage,
        value: &Value,
    ) {
        let Some(profile) = rec.profile.as_deref().and_then(|p| model.profiles.get(p)) else {
            return;
        };
        let Some(cat) = feed_category(model, &run.feed) else {
            return;
        };
        if !profile.traffic_alerts.feed_categories.iter().any(|c| c == cat) {
            return;
        }
        // The name the feed marks bad: the matched name (the query name or a target in its
        // answer, which can look like an address); for an address, the query name.
        let (ip, bad_name) = match value {
            Value::Ip(ip) => (Some(*ip), rec.qname.clone()),
            Value::Name(_) => (None, value.text()),
        };
        // Keyed on the device as `category_blocked` is: each device's answers are an alert of
        // their own, with its own record's context and evidence.
        let device = super::evidence::group_of(rec);
        let key = alerts_mod::category_answered_key(
            alerts_mod::AnsweredBy::Feed(&run.feed),
            Some((&rec.edge, &device)),
            &bad_name,
        );
        fn rec_order(r: &Rec) -> (Option<Timestamp>, &str, &str, &str, i64) {
            (
                crate::util::parse_ts(&r.ts),
                r.ts.as_str(),
                r.edge.as_str(),
                r.boot.as_str(),
                r.seq,
            )
        }
        let g = match self.groups.entry(key) {
            std::collections::btree_map::Entry::Vacant(v) => v.insert(Group {
                rec: rec.clone(),
                run: run.clone(),
                entry: entry.clone(),
                stage,
                value: value.text(),
                cat,
                bad_name,
                device,
                n: 0,
                ips: BTreeSet::new(),
            }),
            std::collections::btree_map::Entry::Occupied(o) => {
                let g = o.into_mut();
                if rec_order(rec) < rec_order(&g.rec) {
                    g.rec = rec.clone();
                    g.run = run.clone();
                    g.entry = entry.clone();
                    g.stage = stage;
                    g.value = value.text();
                    g.bad_name = bad_name;
                }
                g
            }
        };
        g.n = g.n.saturating_add(1);
        if let Some(ip) = ip.map(canonical_ip)
            && g.ips.len() < 16
            && names_a_server(ip, &profile.edge.block_response)
        {
            g.ips.insert(ip.to_string());
        }
    }
}

/// Records run `run`, just stored in `feed_runs` by the caller's transaction, as seen at `now`, if
/// it was applied. In that transaction, so a run is recorded once and in the order runs were
/// applied: ids are reserved when a run starts, and a small save can overtake a large download.
/// A `replay` run is not recorded, since its source listed its entries when it was read. A
/// `rebuild` run is stored elsewhere and must not be either: the entries it gave back are not new
/// (docs/decisions/0003-feed-storage.md, Rebuild).
pub fn record_run(c: &Connection, run: i64, now: &str) -> rusqlite::Result<()> {
    c.execute(
        "INSERT INTO retro_runs(run_id, feed_id, at)
         SELECT id, feed_id, ?2 FROM feed_runs WHERE id = ?1 AND status = 'accepted' AND kind IS NOT 'replay'",
        params![run, now],
    )?;
    Ok(())
}

/// The runs after number `after` (`retro_runs.seq`) with their numbers, oldest first, at most
/// `limit`.
pub fn runs_after(c: &Connection, after: i64, limit: usize) -> rusqlite::Result<Vec<(i64, SeenRun)>> {
    let mut st = c.prepare_cached(
        "SELECT seq, run_id, feed_id, at FROM retro_runs WHERE seq > ?1 ORDER BY seq LIMIT ?2",
    )?;
    let rows = st.query_map(params![after, limit], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, i64>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
        ))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (seq, id, feed, at) = row?;
        if let Some(at) = crate::util::parse_ts(&at) {
            out.push((seq, SeenRun { id, feed, at }));
        }
    }
    Ok(out)
}

/// The number (`retro_runs.seq`) of the newest run seen before `t`.
pub fn newest_run_before(c: &Connection, t: &Timestamp) -> rusqlite::Result<i64> {
    c.query_row(
        "SELECT coalesce(max(seq), 0) FROM retro_runs WHERE at < ?1",
        [crate::util::ts(t)],
        |r| r.get(0),
    )
}

/// True when a stored rule counts as a block for retro-match (see the module docs).
pub fn blocks(rule: &Rule) -> bool {
    !rule.is_exception()
        && !rule.is_badfilter()
        && !rule.is_rewrite()
        && !matches!(rule.key_kind(), Kind::HostMapping)
        && !matches!(rule.rule_type, picket_rules::RuleType::Browser)
}

/// An entry a run added, as retro-match tests it; `None` when it does not make a rule.
fn added_from(e: Entry) -> Option<Added> {
    let rule = e.rule()?;
    Some(Added {
        entry: e.id,
        feed: e.feed,
        run: e.first_run,
        raw: e.raw.unwrap_or_default(),
        line: e.line_no,
        value_json: e.value_json,
        rule,
    })
}

/// The suffix keys of a name's labels, most specific first (whole labels, as keys are stored:
/// reversed; a suffix that includes a label holding a `.` byte matches no key).
fn suffix_keys(labels: &[Vec<u8>]) -> Vec<String> {
    let first_ok = labels
        .iter()
        .rposition(|l| l.contains(&b'.'))
        .map_or(0, |j| j + 1);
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

/// An address as the 16 bytes an entry's first and last address hold, and its prefix networks.
fn ip_networks(ip: std::net::IpAddr) -> ([u8; 16], Vec<[u8; 16]>) {
    let canon = picket_rules::ip::canonical_ip(ip);
    let (bits, v): (u32, u128) = match canon {
        std::net::IpAddr::V4(a) => (32, u128::from(u32::from(a))),
        std::net::IpAddr::V6(a) => (128, u128::from(a)),
    };
    let v4 = canon.is_ipv4();
    let full = if v4 {
        (v | 0xffff_0000_0000).to_be_bytes()
    } else {
        v.to_be_bytes()
    };
    let nets = (0..=bits)
        .map(|plen| {
            let host = bits - plen;
            let mask: u128 = if host >= 128 { 0 } else { !((1u128 << host) - 1) };
            if v4 {
                ((v & mask) | 0xffff_0000_0000).to_be_bytes()
            } else {
                (v & mask).to_be_bytes()
            }
        })
        .collect();
    (full, nets)
}

/// The key a value has in `answered_names`/`answered_ips` and `retro_values`.
fn value_key(v: &Value) -> String {
    match v {
        Value::Name(_) => v.text(),
        Value::Ip(ip) => picket_rules::ip::canonical_ip(*ip).to_string(),
    }
}

/// True when pattern `spec` matches value text `text`, condition-free (conditions are evaluated
/// for each record later), through replay's one compiled-pattern budget (core.md §6).
fn pattern_hits(caches: &ReplayCaches, spec: &PatternSpec, text: &str) -> bool {
    caches.pattern_hits(spec, text)
}

/// The text a pattern runs on for `value` (rules.md §3).
fn value_text(value: &Value) -> String {
    match value {
        Value::Name(l) => picket_api::names::adguard_text(l.iter().map(Vec::as_slice)),
        Value::Ip(ip) => picket_rules::ip::go_ip_string(picket_rules::ip::canonical_ip(*ip)),
    }
}

/// Runs' additions, compiled once to test answered values against (see the module docs): one
/// run for its phases on a partition, or the window's runs for late records.
pub struct RunMatcher {
    /// The runs, by id.
    pub runs: HashMap<i64, SeenRun>,
    /// The runs as the entry source reads them (each feed at the run), a feed's runs together.
    pairs: Vec<(String, i64)>,
    /// One of the runs added a `dns` or `ip` entry.
    adds: bool,
    /// The added `dns` keys, when one run's are at most [`RUN_KEYS`]; else each name's suffixes
    /// are looked up in the entry source.
    keys: Option<HashSet<String>>,
    /// The network addresses (first addresses) of one run's added address rules, when at most
    /// [`RUN_IPS`]; else lookups.
    ip_firsts: Option<HashSet<[u8; 16]>>,
    /// The added block patterns (at most [`RUN_PATTERNS`] in all).
    patterns: Vec<(Arc<Added>, PatternSpec)>,
    /// Patterns past [`RUN_PATTERNS`], left out.
    pub patterns_left_out: usize,
}

impl RunMatcher {
    /// One run's additions, with its keys and address rules in memory when they fit.
    pub fn load(c: &Connection, entries: &Entries, run: &SeenRun) -> crate::entries::Result<RunMatcher> {
        let mut m = Self::load_many(c, entries, std::slice::from_ref(run))?;
        if !m.adds {
            return Ok(m);
        }
        let src = entries.open(c);
        // Distinct keys and network addresses, read until one more than the limit: a set that
        // passed the limit may be missing some and is never used as complete (lookups instead).
        let mut keys: HashSet<String> = HashSet::new();
        src.added_by(&run.feed, run.id, AddedBy::Keys, false, &mut |e| {
            keys.insert(e.key);
            if keys.len() > RUN_KEYS {
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            }
        })?;
        m.keys = (keys.len() <= RUN_KEYS).then_some(keys);
        let mut ips: HashSet<[u8; 16]> = HashSet::new();
        src.added_by(&run.feed, run.id, AddedBy::Addresses, false, &mut |e| {
            if let Some((first, _)) = e.ip {
                ips.insert(first);
            }
            if ips.len() > RUN_IPS {
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            }
        })?;
        m.ip_firsts = (ips.len() <= RUN_IPS).then_some(ips);
        Ok(m)
    }

    /// Several runs' additions: their patterns in memory, keys and address rules looked up.
    pub fn load_many(
        c: &Connection,
        entries: &Entries,
        runs: &[SeenRun],
    ) -> crate::entries::Result<RunMatcher> {
        let mut m = RunMatcher {
            runs: HashMap::new(),
            pairs: Vec::new(),
            adds: false,
            keys: None,
            ip_firsts: None,
            patterns: Vec::new(),
            patterns_left_out: 0,
        };
        let src = entries.open(c);
        for run in runs {
            let mut adds = false;
            src.added_by(&run.feed, run.id, AddedBy::Any, false, &mut |_| {
                adds = true;
                ControlFlow::Break(())
            })?;
            if !adds {
                continue;
            }
            m.adds = true;
            m.runs.insert(run.id, run.clone());
            // Block patterns only ([`blocks`]), those with the lowest entry ids while there is
            // room, so the cap applies to the patterns kept and every one past it is counted.
            let room = RUN_PATTERNS.saturating_sub(m.patterns.len());
            let mut kept: BTreeMap<i64, (Added, PatternSpec)> = BTreeMap::new();
            let mut left_out = 0usize;
            src.added_by(&run.feed, run.id, AddedBy::Patterns, true, &mut |e| {
                if let Some(a) = added_from(e)
                    && blocks(&a.rule)
                    && let Some(spec) = a.rule.pattern_spec()
                {
                    kept.insert(a.entry, (a, spec));
                    if kept.len() > room {
                        kept.pop_last();
                        left_out += 1;
                    }
                }
                ControlFlow::Continue(())
            })?;
            m.patterns
                .extend(kept.into_values().map(|(a, spec)| (Arc::new(a), spec)));
            m.patterns_left_out = m.patterns_left_out.saturating_add(left_out);
        }
        m.pairs = m.runs.values().map(|r| (r.feed.clone(), r.id)).collect();
        m.pairs.sort();
        Ok(m)
    }

    /// The block entries the runs added that can match `value` (their conditions aside), or `None`
    /// when a list of them takes more than `room` bytes; adds the lookup's work to `work`
    /// ([`STEP_WORK`]).
    pub fn entries_for(
        &self,
        c: &Connection,
        caches: &ReplayCaches,
        value: &Value,
        room: usize,
        work: &mut usize,
    ) -> crate::entries::Result<Option<Vec<Arc<Added>>>> {
        let mut out = Vec::new();
        let mut bytes = 0usize;
        self.visit(c, caches, value, work, &mut |a| {
            bytes = bytes.saturating_add(a.listed_bytes());
            out.push(a);
            bytes <= room
        })?;
        Ok((bytes <= room).then_some(out))
    }

    /// True when some block entry the runs added can match `value` (stops at the first); adds
    /// the lookup's work to `work` ([`STEP_WORK`]).
    pub fn hits_any(
        &self,
        c: &Connection,
        caches: &ReplayCaches,
        value: &Value,
        work: &mut usize,
    ) -> crate::entries::Result<bool> {
        let mut any = false;
        self.visit(c, caches, value, work, &mut |_| {
            any = true;
            false
        })?;
        Ok(any)
    }

    /// Calls `f` with each block entry the runs added that can match `value`, once each, until
    /// it returns false. Adds to `work` one per lookup, per entry read and per pattern tested,
    /// hit or miss ([`STEP_WORK`]).
    fn visit(
        &self,
        c: &Connection,
        caches: &ReplayCaches,
        value: &Value,
        work: &mut usize,
        f: &mut dyn FnMut(Arc<Added>) -> bool,
    ) -> crate::entries::Result<()> {
        if !self.adds {
            return Ok(());
        }
        let mut seen: HashSet<i64> = HashSet::new();
        // Returns false once `f` asks to stop.
        let mut keep = |a: Arc<Added>| -> bool {
            if self.runs.contains_key(&a.run) && blocks(&a.rule) && seen.insert(a.entry) {
                return f(a);
            }
            true
        };
        let src = caches.entries.open(c);
        let pairs: Vec<(&str, i64)> = self.pairs.iter().map(|(f, r)| (f.as_str(), *r)).collect();
        // An entry is read at each of its feed's runs it is live at: the run that added it takes it.
        let added_at = |i: usize, e: &Entry| pairs.get(i).is_some_and(|(_, run)| *run == e.first_run);
        match value {
            Value::Name(labels) => {
                for key in suffix_keys(labels) {
                    if self.keys.as_ref().is_some_and(|ks| !ks.contains(&key)) {
                        continue;
                    }
                    *work = work.saturating_add(1);
                    let mut stop = false;
                    src.at_key(&pairs, &key, true, &mut |i, e| {
                        *work = work.saturating_add(1);
                        if added_at(i, &e)
                            && let Some(a) = added_from(e)
                            && !keep(Arc::new(a))
                        {
                            stop = true;
                            return ControlFlow::Break(());
                        }
                        ControlFlow::Continue(())
                    })?;
                    if stop {
                        return Ok(());
                    }
                }
            }
            Value::Ip(ip) => {
                let (full, nets) = ip_networks(*ip);
                for net in nets {
                    if self.ip_firsts.as_ref().is_some_and(|s| !s.contains(&net)) {
                        continue;
                    }
                    *work = work.saturating_add(1);
                    let mut stop = false;
                    src.ip_at(&pairs, &net, true, &mut |i, e| {
                        *work = work.saturating_add(1);
                        if e.ip.is_some_and(|(_, last)| last < full) {
                            return ControlFlow::Continue(());
                        }
                        if added_at(i, &e)
                            && let Some(a) = added_from(e)
                            && !keep(Arc::new(a))
                        {
                            stop = true;
                            return ControlFlow::Break(());
                        }
                        ControlFlow::Continue(())
                    })?;
                    if stop {
                        return Ok(());
                    }
                }
            }
        }
        if !self.patterns.is_empty() {
            let text = value_text(value);
            for (a, spec) in &self.patterns {
                *work = work.saturating_add(1);
                if pattern_hits(caches, spec, &text) && !keep(a.clone()) {
                    return Ok(());
                }
            }
        }
        Ok(())
    }
}

/// A run and the rule types a bundle takes of its feed.
type RunTypes = (i64, Vec<RuleType>);

/// A run's blocks at one value, with what its feed lifts of them there.
struct RunBlocks {
    /// The blocks' entry ids, and whether each turns on who the client was; the first rules of
    /// `matcher`, in this order.
    blocks: Vec<(i64, bool)>,
    /// Its regexes come from replay's one pattern budget.
    matcher: BundleMatcher,
}

/// The matching of one step (see the module docs): the runs' additions looked up once per value
/// and compiled once per run and value, every match aggregated into a [`Tally`] as it is found, the
/// work counted against [`STEP_WORK`] and what is kept against [`STEP_BYTES`].
struct StepMatch<'a> {
    env: &'a Env<'a>,
    m: &'a RunMatcher,
    /// Per canonical value, the entries that can match it (their conditions aside).
    memo: HashMap<Value, Arc<[Arc<Added>]>>,
    /// Per run, rule types and canonical value, the run's blocks there.
    blocks: HashMap<(RunTypes, Value), Arc<RunBlocks>>,
    /// The block bundles asked for what they leave out.
    bundles: HashMap<String, BundleNow>,
    /// Whether a bundle leaves out an entry.
    left_out: HashMap<(String, i64), bool>,
    tally: Tally,
    /// Work done ([`STEP_WORK`]).
    work: usize,
    /// Bytes `memo` and `blocks` take, approximately.
    kept: usize,
    /// Bytes the entries of the matches in `tally` take at most.
    tallied: usize,
    /// Bytes `kept` and the record's matches may take ([`STEP_BYTES`]).
    max_bytes: usize,
}

impl<'a> StepMatch<'a> {
    fn new(env: &'a Env<'a>, m: &'a RunMatcher) -> Self {
        StepMatch {
            env,
            m,
            memo: HashMap::new(),
            blocks: HashMap::new(),
            bundles: HashMap::new(),
            left_out: HashMap::new(),
            tally: Tally::default(),
            work: 0,
            kept: 0,
            tallied: 0,
            max_bytes: STEP_BYTES,
        }
    }

    /// The entries that can match `v`, looked up once while they are kept (the lookup's probes, rows
    /// and pattern tests count as work, at least one). `None`: no room beside `held` bytes.
    fn entries(&mut self, v: &Value, held: usize) -> anyhow::Result<Option<Arc<[Arc<Added>]>>> {
        let vk = v.canonical();
        if let Some(e) = self.memo.get(&vk) {
            return Ok(Some(e.clone()));
        }
        let mut work = 0usize;
        let own = vk.heap_bytes().saturating_add(LISTED);
        let room = self.room(held).saturating_sub(own);
        let found = self
            .m
            .entries_for(self.env.c, self.env.caches, &vk, room, &mut work)?;
        self.work = self.work.saturating_add(work.max(1));
        let Some(found) = found else { return Ok(None) };
        let bytes = found.iter().map(|a| a.listed_bytes()).sum::<usize>();
        self.kept = self.kept.saturating_add(own).saturating_add(bytes);
        let found: Arc<[Arc<Added>]> = found.into();
        self.memo.insert(vk, found.clone());
        Ok(Some(found))
    }

    fn room(&self, held: usize) -> usize {
        self.max_bytes.saturating_sub(self.kept).saturating_sub(held)
    }

    /// The blocks of `run` among `entries`, those that can match `value`, in a bundle that takes
    /// `types` of its feed, with the exceptions and
    /// `$badfilter` rules of its feed that can lift one there, compiled once while they are kept.
    /// `None`: no room beside `held` bytes.
    fn blocks_of(
        &mut self,
        of: &RunTypes,
        entries: &[Arc<Added>],
        value: &Value,
        held: usize,
    ) -> anyhow::Result<Option<Arc<RunBlocks>>> {
        let key = (of.clone(), value.canonical());
        let (run, types) = (of.0, of.1.as_slice());
        if let Some(b) = self.blocks.get(&key) {
            return Ok(Some(b.clone()));
        }
        let (c, caches) = (self.env.c, self.env.caches);
        let own: Vec<&Arc<Added>> = entries
            .iter()
            .filter(|a| a.run == run && types.contains(&a.rule.rule_type))
            .collect();
        let Some(feed) = own.first().map(|a| a.feed.as_str()) else {
            return Ok(None);
        };
        // The matcher copies each rule and indexes it: about the row again.
        let twice = |n: usize| n.saturating_mul(2);
        let fixed = key.1.heap_bytes().saturating_add(LISTED);
        let bytes = twice(own.iter().map(|a| a.bytes()).sum()).saturating_add(fixed);
        let room = self.room(held);
        if bytes > room {
            return Ok(None);
        }
        let rules: Vec<&Rule> = own.iter().map(|a| &a.rule).collect();
        let left = room.saturating_sub(bytes) / 2;
        let Some(lifts) = caches.lifting(c, (feed, run, types), &key.1, &rules, left, &mut self.work)? else {
            return Ok(None);
        };
        let entities: HashSet<&String> = rules
            .iter()
            .copied()
            .chain(lifts.iter().map(|r| &r.rule))
            .flat_map(|r| &r.spec.denyallow_entities)
            .collect();
        let bytes = bytes
            .saturating_add(twice(lifts.iter().map(row_bytes).sum()))
            .saturating_add(entities.len().saturating_mul(ENTITY_BYTES));
        if bytes > room {
            return Ok(None);
        }
        let blocks = names_clients(&rules, &lifts);
        let blocks = own.iter().map(|a| a.entry).zip(blocks).collect();
        let mut rows: Vec<Row> = Vec::with_capacity(own.len().saturating_add(lifts.len()));
        rows.extend(own.iter().map(|a| a.row()));
        let excepted = lifts.iter().any(|r| is_local_exception(&r.rule));
        let local = excepted
            .then(|| caches.local_at(c, feed, run, types))
            .transpose()?;
        rows.extend(lifts);
        let mut matcher = caches.matcher(BundlePurpose::Block, &rows, &vec![0; rows.len()]);
        if let Some(local) = local {
            matcher = matcher.with_cuts(cuts(&local, &rows));
        }
        let b = Arc::new(RunBlocks { blocks, matcher });
        self.kept = self.kept.saturating_add(bytes);
        self.blocks.insert(key, b.clone());
        Ok(Some(b))
    }

    /// The entries that count for record `r` (of time `t`) at value `value`, checked with record type
    /// `vt` (see the module docs). `None`: no room beside `held` bytes.
    fn matches(
        &mut self,
        r: &Rec,
        t: Timestamp,
        value: &Value,
        vt: u16,
        held: usize,
    ) -> anyhow::Result<Option<Vec<Arc<Added>>>> {
        let Some(entries) = self.entries(value, held)? else {
            return Ok(None);
        };
        if entries.is_empty() {
            return Ok(Some(Vec::new()));
        }
        let bundles = self.block_bundles(r)?;
        let mut out = Vec::new();
        // The entries that block the value for this record.
        let mut blocking: HashMap<RunTypes, HashSet<i64>> = HashMap::new();
        for a in entries.iter() {
            if self.m.runs.get(&a.run).is_none_or(|run| run.at <= t) {
                continue;
            }
            self.work = self.work.saturating_add(1);
            let taken = bundles
                .iter()
                .flat_map(|b| types_taken(b, a).map(move |types| (*b, types)));
            for (bundle, types) in taken {
                let blocking = match blocking.entry((a.run, types)) {
                    hash_map::Entry::Occupied(b) => b.into_mut(),
                    hash_map::Entry::Vacant(new) => {
                        let Some(b) = self.blocks_of(new.key(), &entries, value, held)? else {
                            return Ok(None);
                        };
                        new.insert(b.blocking(&ClientCtx::of(r), value, vt))
                    }
                };
                if blocking.contains(&a.entry) && !self.left_out(bundle, a)? {
                    out.push(a.clone());
                    break;
                }
            }
        }
        Ok(Some(out))
    }

    /// Whether block bundle `def` leaves out `a`, a rule of one of its feeds.
    fn left_out(&mut self, def: &BundleDef, a: &Added) -> anyhow::Result<bool> {
        let of = (def.id.clone(), a.entry);
        if let Some(known) = self.left_out.get(&of) {
            return Ok(*known);
        }
        let env = self.env;
        let now = || BundleNow::new(&env.caches.entries, Spec::of(def, env.model));
        let bundle = self.bundles.entry(def.id.clone()).or_insert_with(now);
        let rule = Identity::from_row(&a.row());
        let left_out = env.caches.leaves_out(env.c, bundle, &a.feed, &rule)?;
        self.left_out.insert(of, left_out);
        Ok(left_out)
    }

    /// The block bundles of record `r`'s profile, as in the record's config version.
    fn block_bundles(&self, r: &Rec) -> anyhow::Result<Vec<&'a BundleDef>> {
        let env = self.env;
        let Some(versions) = super::replay::parse_versions(&r.versions_json) else {
            return Ok(Vec::new());
        };
        let Some(cfg) = env.caches.config(env.c, &r.edge, &versions.config)? else {
            return Ok(Vec::new());
        };
        let profile = r.profile.as_ref().and_then(|p| cfg.profiles.get(p));
        Ok(profile
            .into_iter()
            .flat_map(|p| &p.block)
            .filter_map(|b| env.model.bundles.get(b))
            .filter(|def| def.purpose == BundlePurpose::Block)
            .collect())
    }

    /// Matches answered record `r` against the runs (each run's additions after the record's
    /// event time), testing only `want`ed values. Its matches go into the tally only once the
    /// whole record is matched, so a record that fails leaves nothing behind, nor does one that
    /// needs more than [`STEP_BYTES`]: false for that.
    fn record(&mut self, r: &Arc<Rec>, want: &dyn Fn(&Value) -> bool) -> anyhow::Result<bool> {
        let Some(t) = r.time() else { return Ok(true) };
        if !self.m.runs.values().any(|run| run.at > t) {
            return Ok(true);
        }
        let mut found: Vec<(Arc<Added>, Stage, Arc<Value>)> = Vec::new();
        // An entry counts once per value, at the first stage it matches, however many stages the
        // value is checked at.
        let mut counted: HashMap<Value, HashSet<i64>> = HashMap::new();
        // Bytes `found` and `counted` take.
        let mut held = 0usize;
        for (stage, v, vt) in r.checked_values(true) {
            if !want(&v) {
                continue;
            }
            let mut matches = self.matches(r, t, &v, vt, held)?;
            if matches.is_none() && self.kept > 0 {
                self.memo.clear();
                self.blocks.clear();
                self.kept = 0;
                matches = self.matches(r, t, &v, vt, held)?;
            }
            let Some(matches) = matches else {
                return Ok(false);
            };
            held = held.saturating_add(v.heap_bytes().saturating_add(LISTED).saturating_mul(2));
            let v = Arc::new(v);
            let counted = counted.entry(v.canonical()).or_default();
            for a in matches {
                if counted.insert(a.entry) {
                    held = held.saturating_add(a.listed_bytes());
                    found.push((a, stage, v.clone()));
                }
            }
        }
        let blocked = !found.is_empty() && blocked_upstream(r, self.env.model);
        for (a, stage, v) in found {
            if let Some(run) = self.m.runs.get(&a.run) {
                self.tallied = self.tallied.saturating_add(a.listed_bytes());
                self.tally.hit(run);
                if !blocked && !unspecified(&v) {
                    self.tally.add(self.env.model, run, &a, r, stage, &v);
                }
            }
        }
        Ok(true)
    }
}

/// The rule types `bundle` takes of `entry`'s feed, when it takes `entry`.
fn types_taken(bundle: &BundleDef, entry: &Added) -> impl Iterator<Item = Vec<RuleType>> {
    bundle
        .feeds
        .iter()
        .filter(|f| f.feed == entry.feed)
        .map(|f| {
            let taken = |t: &RuleType| {
                let types = f.rule_types.as_ref();
                types.is_none_or(|ts| ts.iter().any(|x| rule_type(*x) == *t))
            };
            let types = [RuleType::Dns, RuleType::Ip];
            types.into_iter().filter(taken).collect::<Vec<_>>()
        })
        .filter(|types| types.contains(&entry.rule.rule_type))
}

/// Whether each of `blocks` turns on who the client was, itself or through a `$badfilter` rule of
/// `lifts` on it or on an exception.
fn names_clients(blocks: &[&Rule], lifts: &[Row]) -> Vec<bool> {
    let named: Vec<&Rule> = lifts
        .iter()
        .map(|r| &r.rule)
        .filter(|r| r.is_badfilter() && names_client(r))
        .collect();
    let cancelled = |r: &Rule| named.iter().any(|b| cancels(b, r));
    let shared = lifts.iter().any(|r| cancelled(&r.rule));
    blocks
        .iter()
        .map(|r| shared || names_client(r) || cancelled(r))
        .collect()
}

impl RunBlocks {
    /// The entries whose block of `value` stands for `client` and record type `vt`. One that turns on
    /// who the client was, when the record doesn't keep it, isn't among them.
    fn blocking(&self, client: &ClientCtx, value: &Value, vt: u16) -> HashSet<i64> {
        let matches = client.eval_with(&self.matcher, value, vt).matches;
        matches
            .iter()
            .filter(|m| matches!(m.role, Role::Decisive | Role::AlsoMatched))
            .filter_map(|m| self.blocks.get(m.rule))
            .filter(|(_, by_name)| client.identity_known || !by_name)
            .map(|(id, _)| *id)
            .collect()
    }
}

/// Matches `recs` (in rowid order) through `sm`, each record on its own (a bad item never stalls
/// the others): a record whose matching fails fails the step while it has
/// attempts left ([`super::analysis::MAX_ATTEMPTS`], counted across steps), then is skipped and
/// counted (`analysis_skipped{work="retro"}`), as is at once one that needs more than
/// [`STEP_BYTES`]. Stops after the record whose counted matches bring theirs to that, and after the record that brings the work to
/// [`STEP_WORK`]. Returns (the last rowid done, whether it stopped
/// early, records skipped).
fn match_records(
    an: &super::analysis::Analysis,
    hour: Timestamp,
    sm: &mut StepMatch<'_>,
    recs: &[Arc<Rec>],
    want: &dyn Fn(&Rec, &Value) -> bool,
) -> anyhow::Result<(Option<i64>, bool, usize)> {
    let cap = an.retro_work();
    let mut last = None;
    let mut skipped = 0usize;
    for r in recs {
        let one = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            #[cfg(feature = "testkit")]
            if an.poisoned_in("retro", &r.qname) {
                anyhow::bail!("a poisoned record (test)");
            }
            sm.record(r, &|v| want(r, v))
        }));
        let failed = match one {
            Ok(Ok(true)) => None,
            Ok(Ok(false)) => {
                tracing::warn!(hour = %hour, edge = %r.edge, boot = %r.boot, seq = r.seq,
                    "log record skipped by retro-match: too many rules match it");
                skipped += 1;
                None
            }
            Ok(Err(e)) => Some(format!("{e:#}")),
            Err(_) => Some("the retro-match panicked".to_string()),
        };
        if let Some(e) = failed {
            if !an.failed_item_attempt(hour, &format!("r:{}", r.rowid)) {
                anyhow::bail!("retro-match of record {} failed: {e}", r.rowid);
            }
            tracing::warn!(error = %e, hour = %hour, edge = %r.edge, boot = %r.boot, seq = r.seq,
                "log record skipped by retro-match: its matching keeps failing");
            skipped += 1;
        }
        last = Some(r.rowid);
        if sm.work >= cap || sm.tallied >= sm.max_bytes {
            return Ok((last, true, skipped));
        }
    }
    Ok((last, false, skipped))
}

/// Whether retro-match takes `r`: an answered record a block bundle could have blocked, as for a trial
/// ([`super::trial::eligible`]), that isn't kept only for one.
fn counts(r: &Rec) -> bool {
    !r.trial_only && super::trial::eligible(r)
}

/// Distinct (value, profile) rows.
pub type Answered = BTreeSet<(String, String)>;

/// The answered names and addresses of `recs`, by profile.
pub fn answered_rows(recs: &[Rec]) -> (Answered, Answered) {
    let mut names = BTreeSet::new();
    let mut ips = BTreeSet::new();
    for r in recs {
        if !counts(r) {
            continue;
        }
        let p = r.profile.clone().unwrap_or_default();
        for (_, v, _) in r.checked_values(true) {
            match v {
                Value::Name(_) => {
                    names.insert((value_key(&v), p.clone()));
                }
                Value::Ip(_) => {
                    ips.insert((value_key(&v), p.clone()));
                }
            }
        }
    }
    (names, ips)
}

/// Inserts answered rows into a partition (idempotent).
pub fn insert_answered(
    p: &Partition,
    names: &BTreeSet<(String, String)>,
    ips: &BTreeSet<(String, String)>,
) -> rusqlite::Result<()> {
    for (n, prof) in names {
        p.insert("answered_names", &[("qname", n), ("profile", prof)], true)?;
    }
    for (ip, prof) in ips {
        p.insert("answered_ips", &[("ip", ip), ("profile", prof)], true)?;
    }
    Ok(())
}

/// Where a run's match stands inside a partition (`retro_progress.cursor`, JSON).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunCursor {
    /// The highest rowid the run covers by its phases: records stored later were matched against
    /// it as late records.
    pub limit: i64,
    /// The last (value, profile) done in the `names` or `ips` phase.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<(String, String)>,
    /// The last rowid done in the `records` phase.
    #[serde(default)]
    pub rowid: i64,
}

/// A partition's retro progress (`retro_progress`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Progress {
    pub seen: i64,
    pub closed: bool,
    /// The newest run done here, by its number (`retro_runs.seq`).
    pub run: i64,
    pub phase: Option<String>,
    pub cursor: Option<RunCursor>,
}

pub fn progress_get(c: &Connection, hk: &str) -> rusqlite::Result<Progress> {
    Ok(c.query_row(
        "SELECT seen, closed, run, phase, cursor FROM retro_progress WHERE hour = ?1",
        [hk],
        |r| {
            let cursor: Option<String> = r.get(4)?;
            Ok(Progress {
                seen: r.get(0)?,
                closed: r.get::<_, i64>(1)? != 0,
                run: r.get(2)?,
                phase: r.get(3)?,
                cursor: cursor.and_then(|j| serde_json::from_str(&j).ok()),
            })
        },
    )
    .optional()?
    .unwrap_or_default())
}

fn progress_put(c: &Connection, hk: &str, p: &Progress) -> rusqlite::Result<()> {
    let cursor = p.cursor.as_ref().and_then(|c| serde_json::to_string(c).ok());
    c.execute(
        "INSERT INTO retro_progress(hour, seen, closed, run, phase, cursor) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT(hour) DO UPDATE SET seen = excluded.seen, closed = excluded.closed, run = excluded.run,
            phase = excluded.phase, cursor = excluded.cursor",
        params![hk, p.seen, i64::from(p.closed), p.run, p.phase, cursor],
    )?;
    Ok(())
}

/// What one retro step did.
#[derive(Default)]
pub struct StepOutcome {
    /// Matches counted.
    pub hits: usize,
    /// More work is left on this partition.
    pub more: bool,
}

/// The work one step commits to core.db, after its partition writes.
#[derive(Default)]
struct Commit {
    tally: Tally,
    /// Values the run in progress (`values_run`) hits, found this step.
    hit_values: Vec<(String, String)>,
    values_run: i64,
    drop_values: bool,
    skipped: Vec<Item>,
}

pub(super) struct RetroScan;
impl crate::queues::scan::Scan for RetroScan {
    type Cursor = (Timestamp, Arc<Model>);
    type Output = StepOutcome;
    fn step(
        st: &crate::state::SharedState,
        (hour, model): Self::Cursor,
    ) -> crate::scheduler::BoxFuture<'_, anyhow::Result<StepOutcome>> {
        Box::pin(step(st, hour, model))
    }
}

/// Runs one bounded piece of the retro work due on partition `hour` (see the module docs): its
/// close or late records first, then the next run. Holds the partition's retro lock.
pub async fn step(state: &AppState, hour: Timestamp, model: Arc<Model>) -> anyhow::Result<StepOutcome> {
    let an = state.analysis.clone();
    let lock = an.retro_lock(hour);
    let _g = lock.lock().await;
    let now = state.clock.now();
    if picket_api::time::saturating_add(hour, SignedDuration::from_hours(1) + CLOSE_GRACE) > now {
        return Ok(StepOutcome::default());
    }
    // Every step stores more; the next tick looks again.
    if super::room::rests(state).await? {
        return Ok(StepOutcome::default());
    }
    let hk = hour_key(&hour);
    let prog = {
        let hk = hk.clone();
        state
            .db
            .read(move |c| Ok::<_, anyhow::Error>(progress_get(c, &hk)?))
            .await?
    };
    let window = state.settings().retention.short_term.as_duration();
    let oldest = state.clock.window_start(window);
    let (step_records, _) = state.analysis.retro_steps();
    // 1. Records not in the hour's tables yet: the close, or late records.
    let store = state.logs.writer().store().clone();
    let after = prog.seen;
    let recs: Option<Vec<Rec>> = tokio::task::spawn_blocking(move || -> anyhow::Result<Option<Vec<Rec>>> {
        let Some(p) = store.open(&hour, false)? else {
            return Ok(None);
        };
        Ok(Some(super::record::load(
            &p,
            "WHERE e.rowid > ?1 ORDER BY e.rowid LIMIT ?2",
            &[&after, &step_records],
        )?))
    })
    .await??;
    let Some(recs) = recs else {
        return Ok(StepOutcome::default());
    };
    if !recs.is_empty() || !prog.closed {
        let full = recs.len() >= step_records;
        let seen = recs.last().map(|r| r.rowid).unwrap_or(prog.seen);
        let (names, ips) = answered_rows(&recs);
        if !names.is_empty() || !ips.is_empty() {
            state
                .logs
                .writer()
                .with_partition(hour, move |p| {
                    let tx = p.conn.unchecked_transaction()?;
                    insert_answered(p, &names, &ips)?;
                    tx.commit()?;
                    Ok(())
                })
                .await?;
        }
        let mut commit = Commit::default();
        let mut stopped_at: Option<i64> = None;
        if prog.closed && recs.iter().any(counts) {
            // Late records: matched against the runs already matched here (and the one in
            // progress) that came after them.
            let an2 = an.clone();
            let model2 = model.clone();
            let in_progress = prog.phase.is_some();
            let answered: Vec<Arc<Rec>> = recs.into_iter().filter(counts).map(Arc::new).collect();
            let run_limit = prog.run;
            // Only runs seen after the earliest of these answers can follow one of them.
            let since = answered
                .iter()
                .filter_map(|r| r.time())
                .min()
                .map_or(oldest, |t| t.max(oldest));
            let (tally, stopped, skipped) = state
                .db
                .read(move |c| {
                    let env = Env {
                        c,
                        caches: &an2.caches,
                        model: &model2,
                    };
                    let runs = late_runs(c, run_limit, in_progress, &since, &oldest)?;
                    let matcher = RunMatcher::load_many(c, &an2.caches.entries, &runs)?;
                    let mut sm = StepMatch::new(&env, &matcher);
                    let (last, stopped, skipped) =
                        match_records(&an2, hour, &mut sm, &answered, &|_, _| true)?;
                    Ok::<_, anyhow::Error>((sm.tally, stopped.then_some(last).flatten(), skipped))
                })
                .await?;
            commit.tally = tally;
            if skipped > 0 {
                commit
                    .skipped
                    .push(super::analysis::skipped_item("retro", skipped, state.clock.now()));
            }
            stopped_at = stopped;
        }
        let mut next = prog.clone();
        // A step stopped by its work cap resumes after the last record it matched.
        next.seen = stopped_at.unwrap_or(seen);
        let close_now = !prog.closed && !full;
        if close_now {
            // Before the close is committed, so a stop in between builds what is missing next time.
            if !index_closed(state, hour).await? {
                return Ok(StepOutcome::default());
            }
        }
        let hits = commit.tally.hits;
        let committed = commit_step(state, &hk, &prog, next, close_now, hour, commit).await?;
        return Ok(StepOutcome {
            hits: if committed { hits } else { 0 },
            more: true,
        });
    }
    // 2. The next run after the hour's progress.
    run_step(state, hour, &hk, prog, oldest, model).await
}

/// The runs a closed hour's late records are matched against: those already matched there (up to
/// `run_limit`) and, with `in_progress`, the one after them, within the window; the newest
/// [`LATE_RUNS`] of them.
fn late_runs(
    c: &Connection,
    run_limit: i64,
    in_progress: bool,
    since: &Timestamp,
    oldest: &Timestamp,
) -> rusqlite::Result<Vec<SeenRun>> {
    let mut runs: Vec<SeenRun> = Vec::new();
    let mut st = c.prepare_cached(
        "SELECT run_id, feed_id, at FROM retro_runs WHERE seq <= ?1 AND at > ?2
         ORDER BY seq DESC LIMIT ?3",
    )?;
    let rows = st.query_map(params![run_limit, crate::util::ts(since), LATE_RUNS], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
        ))
    })?;
    for row in rows {
        let (id, feed, at) = row?;
        if let Some(at) = crate::util::parse_ts(&at) {
            runs.push(SeenRun { id, feed, at });
        }
    }
    if in_progress
        && let Some((_, next)) = runs_after(c, run_limit, 1)?.into_iter().next()
        && next.at > *oldest
    {
        runs.push(next);
    }
    Ok(runs)
}

/// Builds those of [`CLOSED_INDEXES`] the partition of `hour` lacks; false when there is no
/// partition any more (retention deleted it). On a connection beside the writer's, so batches go
/// on, until one brings a late record of this hour: that makes the writer wait for the index being
/// built. Each is a transaction of its own, with a break as long as it took before the next, to let
/// the writer in between. An error, so that the hour backs off, while the disk hasn't the room.
async fn index_closed(state: &AppState, hour: Timestamp) -> anyhow::Result<bool> {
    let mut took = Duration::ZERO;
    for column in CLOSED_INDEXES {
        tokio::time::sleep(took).await;
        let store = state.logs.writer().store().clone();
        let needed = tokio::task::spawn_blocking(move || index_room(&store, hour, column)).await??;
        if let Some(why) = super::room::lacking(state, needed).await? {
            anyhow::bail!("no room for the index of {column}: {why}");
        }
        let store = state.logs.writer().store().clone();
        let built = tokio::task::spawn_blocking(move || -> anyhow::Result<_> {
            let start = std::time::Instant::now();
            let Some(p) = store.open(&hour, false)? else {
                return Ok(None);
            };
            p.conn.execute_batch(&closed_index(column))?;
            Ok(Some(start.elapsed()))
        })
        .await??;
        let Some(d) = built else {
            return Ok(false);
        };
        took = d;
    }
    Ok(true)
}

/// The most disk space building the index of `column` takes for a while: SQLite sorts the values in a
/// file, then writes the index to the WAL and from there to the partition. A value over a quarter of
/// a page takes a page of its own besides. None for an index that is there.
fn index_room(store: &LogStore, hour: Timestamp, column: &str) -> anyhow::Result<u64> {
    let Some(p) = store.open(&hour, false)? else {
        return Ok(0);
    };
    let there = "SELECT count(*) FROM sqlite_master WHERE name = 'events_' || ?1";
    if p.conn.query_row(there, [column], |r| r.get::<_, i64>(0))? > 0 {
        return Ok(0);
    }
    let sum = format!(
        "SELECT coalesce(sum(50 + n * 4 + (n > 900) * 10000), 0)
         FROM (SELECT coalesce(octet_length({column}), 0) AS n FROM events)"
    );
    Ok(u64::try_from(
        p.conn.query_row(&sum, [], |r| r.get::<_, i64>(0))?,
    )?)
}

/// Commits a step: alert effects, metrics and the new progress in one core.db transaction,
/// guarded by the progress the step read. False when another step got there first.
async fn commit_step(
    state: &AppState,
    hk: &str,
    read: &Progress,
    mut next: Progress,
    close_now: bool,
    hour: Timestamp,
    commit: Commit,
) -> anyhow::Result<bool> {
    #[cfg(feature = "testkit")]
    if commit.tally.hits > 0
        && state
            .analysis
            .failing(super::analysis::FailPoint::RetroBeforeEffects)
    {
        anyhow::bail!("stopped before the retro effects (test)");
    }
    let alerts = state.alerts.clone();
    let an = state.analysis.clone();
    let moved = state.metrics.outbox.clone();
    let clock = state.clock.clone();
    let hk = hk.to_string();
    let read = read.clone();
    let done = state
        .db
        .write(move |c| {
            let tx = c.transaction()?;
            if progress_get(&tx, &hk)? != read {
                return Ok(None);
            }
            if close_now {
                // The hour closed: runs seen before it began can't follow any of its answers.
                next.closed = true;
                next.run = newest_run_before(&tx, &hour)?;
            }
            let mut ch = Changes::default();
            let mut new: Vec<(i64, EvidenceRule)> = Vec::new();
            let (mut items, skipped) =
                apply_hits_in(&an, hour, &alerts, &tx, &commit.tally, &mut ch, &mut new)?;
            if skipped > 0 {
                items.push(super::analysis::skipped_item("retro", skipped, clock.now()));
            }
            items.extend(commit.skipped.iter().cloned());
            let discarded = items
                .iter()
                .filter(|(name, labels, _, _)| {
                    name == "analysis_skipped" && labels.get("work").is_some_and(|w| w == "retro")
                })
                .map(|item| item.3)
                .sum::<f64>();
            if discarded > 0.0 {
                items.push(crate::queues::DropReason::Attempts.metric("retro_match", clock.now(), discarded));
            }
            outbox::queue_in(&tx, &items, &clock, &moved)?;
            for (v, p) in &commit.hit_values {
                tx.prepare_cached(
                    "INSERT OR IGNORE INTO retro_values(hour, run, profile, value) VALUES (?1, ?2, ?3, ?4)",
                )?
                .execute(params![hk, commit.values_run, p, v])?;
            }
            if commit.drop_values {
                tx.execute("DELETE FROM retro_values WHERE hour = ?1", [&hk])?;
            }
            progress_put(&tx, &hk, &next)?;
            tx.commit()?;
            alerts.committed(&ch);
            Ok::<_, anyhow::Error>(Some((ch, new)))
        })
        .await?;
    let Some((ch, new)) = done else { return Ok(false) };
    state.alerts.announce(ch);
    for (id, rule) in new {
        if let Err(e) = super::evidence::start(state, id, rule).await {
            tracing::warn!(error = %format!("{e:#}"), alert = id, "evidence capture failed to start");
        }
    }
    Ok(true)
}

/// Raises the effects of a step's `tally` in `tx`: `retro_hits{feed}` at each run's time, and
/// `category_answered` (keyed on the feed, the device and the registrable domain) once per key
/// with its matches' count. Each key is raised on its own (a savepoint): one that keeps failing is
/// skipped and counted after [`super::analysis::MAX_ATTEMPTS`] steps
/// (`analysis_skipped{work="retro"}`), while it has attempts left the step fails and is retried,
/// so a bad key never stalls the rest. Returns the metric increments and how many keys were
/// skipped.
fn apply_hits_in(
    an: &super::analysis::Analysis,
    hour: Timestamp,
    alerts: &crate::alerts::Alerts,
    tx: &rusqlite::Transaction<'_>,
    tally: &Tally,
    ch: &mut Changes,
    new: &mut Vec<(i64, EvidenceRule)>,
) -> anyhow::Result<(Vec<Item>, usize)> {
    let items: Vec<Item> = tally
        .per_run
        .iter()
        .map(|((feed, at), n)| {
            (
                "retro_hits".to_string(),
                crate::metrics::labels("", &[("feed", feed)]),
                *at,
                *n as f64,
            )
        })
        .collect();
    let mut skipped = 0usize;
    for (key, g) in &tally.groups {
        let domain = crate::psl::grouping_key(&g.bad_name);
        let device = super::evidence::device_of(&g.rec);
        let title_device =
            crate::unifi::topology::device_display_name(tx, &g.rec)?.unwrap_or_else(|| device.clone());
        let mut details = json!({
            "source": "feed", "feed": g.run.feed, "category": g.cat, "domain": domain,
            "name": g.rec.qname, "stage": stage_str(g.stage), "value": g.value,
            "rule": g.entry.raw, "line": g.entry.line,
            "run": g.run.id, "added_at": crate::util::ts(&g.run.at), "answered_at": g.rec.ts,
            "profile": g.rec.profile, "device": device, "source_addr": g.rec.client_ip,
            "edge": g.rec.edge, "record": super::record::record_id(&g.rec.ts, &g.rec.edge, &g.rec.boot, g.rec.seq),
            "matches": g.n,
        });
        super::analysis::record_details(&g.rec, &mut details);
        let spec = RaiseSpec::new(
            "category_answered",
            alerts_mod::category_answered_severity(g.cat == "security"),
            key.clone(),
            format!(
                "{} got an answer for {}, which feed {} now blocks",
                crate::util::sanitize_for_message(&title_device, 128),
                crate::util::sanitize_for_message(&domain, 256),
                names::feed(&g.run.feed)
            ),
            details,
        )
        .feed(&g.run.feed)
        .quota(&g.device)
        .seen_on_edge(&g.rec.edge)
        .occurrences(g.n);
        // Its evidence: the device's records on its edge for names under the domain, in the
        // query or the answer, and those whose answer holds a matched address.
        let rule = EvidenceRule {
            domain,
            device: Some(g.device.clone()),
            edge: Some(g.rec.edge.clone()),
            answers: true,
            ips: g.ips.iter().cloned().collect(),
            ..Default::default()
        };
        let mut one_ch = Changes::default();
        let mut one_new = Vec::new();
        let applied = super::analysis::isolated(
            tx,
            || an.failed_item_attempt(hour, &format!("k:{key}")),
            || {
                #[cfg(feature = "testkit")]
                if an.poisoned_in("retro_effects", &g.rec.qname) {
                    anyhow::bail!("a poisoned alert key (test)");
                }
                let now = alerts.now_ts();
                super::analysis::raise_record_security(
                    alerts,
                    tx,
                    &spec,
                    rule,
                    &g.rec,
                    &now,
                    &mut one_ch,
                    &mut one_new,
                )?;
                Ok(())
            },
        )?;
        if applied.is_some() {
            ch.extend(one_ch);
            new.extend(one_new);
        } else {
            // The feed, not the key: the key holds the domain, and client query data stays out
            // of diagnostics (#369).
            tracing::warn!(feed = %g.run.feed, hour = %hour, "category_answered skipped: raising it keeps failing");
            skipped += 1;
        }
    }
    Ok((items, skipped))
}

/// One step of matching the next run after `prog.run` against closed partition `hour`.
async fn run_step(
    state: &AppState,
    hour: Timestamp,
    hk: &str,
    prog: Progress,
    oldest: Timestamp,
    model: Arc<Model>,
) -> anyhow::Result<StepOutcome> {
    let after_run = prog.run;
    let run = state
        .db
        .read(move |c| Ok::<_, anyhow::Error>(runs_after(c, after_run, 1)?.into_iter().next()))
        .await?;
    let Some((run_seq, run)) = run else {
        return Ok(StepOutcome::default());
    };
    let finish = |mut next: Progress| {
        next.run = run_seq;
        next.phase = None;
        next.cursor = None;
        next
    };
    // A run older than the window, or seen before the hour began, follows none of its answers.
    if run.at <= oldest || run.at <= hour {
        let next = finish(prog.clone());
        let commit = Commit {
            drop_values: prog.phase.is_some(),
            ..Default::default()
        };
        commit_step(state, hk, &prog, next, false, hour, commit).await?;
        return Ok(StepOutcome { hits: 0, more: true });
    }
    let matcher = run_matcher(state, &run).await?;
    let an = state.analysis.clone();
    let (step_records, step_values) = state.analysis.retro_steps();
    let store = state.logs.writer().store().clone();
    let phase = prog.phase.clone().unwrap_or_else(|| "names".to_string());
    let cursor = prog.cursor.clone().unwrap_or(RunCursor {
        limit: prog.seen,
        after: None,
        rowid: 0,
    });
    let mut next = prog.clone();
    let mut commit = Commit::default();
    if !matcher.adds {
        let next = finish(prog.clone());
        commit.drop_values = prog.phase.is_some();
        commit_step(state, hk, &prog, next, false, hour, commit).await?;
        return Ok(StepOutcome { hits: 0, more: true });
    }
    if matcher.patterns_left_out > 0 && prog.phase.is_none() {
        commit.skipped.push(super::analysis::skipped_item(
            "retro_patterns",
            matcher.patterns_left_out,
            state.clock.now(),
        ));
    }
    match phase.as_str() {
        "names" | "ips" => {
            let table = if phase == "names" {
                "answered_names"
            } else {
                "answered_ips"
            };
            let col = if phase == "names" { "qname" } else { "ip" };
            let after = cursor.after.clone();
            let cap = an.retro_work();
            // A value that misses costs a probe of every pattern, so no more values are read than
            // the cap can take that way.
            let limit = (cap / matcher.patterns.len().max(1)).clamp(1, step_values.max(1));
            let page: Vec<(String, String)> = tokio::task::spawn_blocking(move || -> anyhow::Result<Vec<(String, String)>> {
                let Some(p) = store.open(&hour, false)? else { return Ok(Vec::new()) };
                if !p.has_table(table) {
                    return Ok(Vec::new());
                }
                let (a, b) = after.unwrap_or_default();
                let mut st = p.conn.prepare(&format!(
                    "SELECT {col}, profile FROM {table} WHERE ({col}, profile) > (?1, ?2) ORDER BY {col}, profile LIMIT ?3"
                ))?;
                let v = st
                    .query_map(params![a, b, limit], |r| Ok((r.get(0)?, r.get(1)?)))?
                    .collect::<rusqlite::Result<Vec<(String, String)>>>()?;
                Ok(v)
            })
            .await??;
            let page_full = page.len() >= limit;
            commit.values_run = run.id;
            let m = matcher.clone();
            let is_names = phase == "names";
            // The page's values in order, each looked up once (a value repeated for another
            // profile reuses its result), until the work reaches the cap: the step stops after
            // that value and the next resumes after it (README §2 Bounded).
            let (hits, last, stopped) = state
                .db
                .read(move |c| {
                    let mut out = Vec::new();
                    let mut work = 0usize;
                    let mut last: Option<(String, String)> = None;
                    let mut prev: Option<(String, bool)> = None;
                    let n = page.len();
                    for (i, (v, prof)) in page.into_iter().enumerate() {
                        let value = if is_names {
                            Value::name_from_log(&v)
                        } else {
                            v.parse().ok().map(Value::Ip)
                        };
                        if let Some(value) = value {
                            let hit = match &prev {
                                Some((pv, hit)) if *pv == v => *hit,
                                _ => {
                                    let mut w = 0usize;
                                    let hit = m.hits_any(c, &an.caches, &value, &mut w)?;
                                    work = work.saturating_add(w.max(1));
                                    prev = Some((v.clone(), hit));
                                    hit
                                }
                            };
                            if hit {
                                out.push((value_key(&value), prof.clone()));
                            }
                        }
                        last = Some((v, prof));
                        if work >= cap {
                            return Ok::<_, anyhow::Error>((out, last, i + 1 < n));
                        }
                    }
                    Ok::<_, anyhow::Error>((out, last, false))
                })
                .await?;
            commit.hit_values = hits;
            let full = page_full || stopped;
            next.phase = Some(phase.clone());
            next.cursor = Some(RunCursor {
                limit: cursor.limit,
                after: last.or(cursor.after.clone()),
                rowid: 0,
            });
            if !full {
                if is_names {
                    next.phase = Some("ips".into());
                    next.cursor = Some(RunCursor {
                        limit: cursor.limit,
                        after: None,
                        rowid: 0,
                    });
                } else {
                    // The values are found: the records phase, unless none was hit.
                    let hk2 = hk.to_string();
                    let run_id = run.id;
                    let stored: i64 = state
                        .db
                        .read(move |c| {
                            Ok::<_, anyhow::Error>(c.query_row(
                                "SELECT count(*) FROM retro_values WHERE hour = ?1 AND run = ?2",
                                params![hk2, run_id],
                                |r| r.get(0),
                            )?)
                        })
                        .await?;
                    if stored == 0 && commit.hit_values.is_empty() {
                        next = finish(next);
                    } else {
                        next.phase = Some("records".into());
                        next.cursor = Some(RunCursor {
                            limit: cursor.limit,
                            after: None,
                            rowid: 0,
                        });
                    }
                }
            }
            commit_step(state, hk, &prog, next, false, hour, commit).await?;
            Ok(StepOutcome { hits: 0, more: true })
        }
        _ => {
            // The records phase: the hour's answered records before the run, by rowid, up to the
            // phases' limit; only values among the hits are tested.
            let hk2 = hk.to_string();
            let run_id = run.id;
            let values: Vec<(String, String)> = state
                .db
                .read(move |c| {
                    let mut st = c.prepare(
                        "SELECT value, profile FROM retro_values WHERE hour = ?1 AND run = ?2 LIMIT ?3",
                    )?;
                    let v = st
                        .query_map(params![hk2, run_id, MAX_HIT_VALUES + 1], |r| {
                            Ok((r.get(0)?, r.get(1)?))
                        })?
                        .collect::<rusqlite::Result<Vec<(String, String)>>>()?;
                    Ok::<_, anyhow::Error>(v)
                })
                .await?;
            let all = values.len() > MAX_HIT_VALUES;
            let mut wanted: HashMap<String, HashSet<String>> = HashMap::new();
            if !all {
                for (v, p) in values {
                    wanted.entry(p).or_default().insert(v);
                }
            }
            let (from, limit, at) = (cursor.rowid, cursor.limit, crate::util::ts(&run.at));
            let recs: Vec<Rec> = tokio::task::spawn_blocking(move || -> anyhow::Result<Vec<Rec>> {
                let Some(p) = store.open(&hour, false)? else {
                    return Ok(Vec::new());
                };
                Ok(super::record::load(
                    &p,
                    "WHERE e.rowid > ?1 AND e.rowid <= ?2 AND e.decision IN ('allow', 'rewrite') AND e.ts < ?3
                     ORDER BY e.rowid LIMIT ?4",
                    &[&from, &limit, &at, &step_records],
                )?)
            })
            .await??;
            let full = recs.len() >= step_records;
            let last = recs.last().map(|r| r.rowid);
            let m = matcher.clone();
            let model2 = model.clone();
            let (tally, stopped, skipped) = state
                .db
                .read(move |c| {
                    let env = Env {
                        c,
                        caches: &an.caches,
                        model: &model2,
                    };
                    let recs: Vec<Arc<Rec>> = recs
                        .into_iter()
                        .filter(|r| {
                            counts(r) && (all || wanted.contains_key(&r.profile.clone().unwrap_or_default()))
                        })
                        .map(Arc::new)
                        .collect();
                    let want = |r: &Rec, v: &Value| {
                        all || wanted
                            .get(r.profile.as_deref().unwrap_or(""))
                            .is_some_and(|w| w.contains(&value_key(v)))
                    };
                    let mut sm = StepMatch::new(&env, &m);
                    let (done, stopped, skipped) = match_records(&an, hour, &mut sm, &recs, &want)?;
                    Ok::<_, anyhow::Error>((sm.tally, stopped.then_some(done).flatten(), skipped))
                })
                .await?;
            commit.tally = tally;
            if skipped > 0 {
                commit
                    .skipped
                    .push(super::analysis::skipped_item("retro", skipped, state.clock.now()));
            }
            if full || stopped.is_some() {
                // More records, or the step's work cap stopped it after `stopped`.
                next.phase = Some("records".into());
                next.cursor = Some(RunCursor {
                    limit: cursor.limit,
                    after: None,
                    rowid: stopped.or(last).unwrap_or(from),
                });
            } else {
                next = finish(next);
                commit.drop_values = true;
            }
            let hits = commit.tally.hits;
            let ok = commit_step(state, hk, &prog, next, false, hour, commit).await?;
            Ok(StepOutcome {
                hits: if ok { hits } else { 0 },
                more: true,
            })
        }
    }
}

/// The compiled matcher of run `run`, kept while its partitions are stepped through.
async fn run_matcher(state: &AppState, run: &SeenRun) -> anyhow::Result<Arc<RunMatcher>> {
    let an = state.analysis.clone();
    if let Ok(g) = an.retro_run.lock()
        && let Some(m) = g.as_ref()
        && m.runs.len() == 1
        && m.runs.get(&run.id) == Some(run)
    {
        return Ok(m.clone());
    }
    // The run's row is visible from its commit, and its feed's view is swapped right after that in
    // the same writer job (`store::publish`): behind that job, the view has the run's entries.
    state.db.write(|_| Ok::<_, anyhow::Error>(())).await?;
    let r = run.clone();
    let entries = an.caches.entries.clone();
    let m = Arc::new(
        state
            .db
            .read(move |c| Ok::<_, anyhow::Error>(RunMatcher::load(c, &entries, &r)?))
            .await?,
    );
    if let Ok(mut g) = an.retro_run.lock() {
        *g = Some(m.clone());
    }
    Ok(m)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suffixes_skip_labels_with_dots() {
        let labels = vec![
            b"a".to_vec(),
            b"b.c".to_vec(),
            b"example".to_vec(),
            b"com".to_vec(),
        ];
        assert_eq!(
            suffix_keys(&labels),
            vec!["com.example".to_string(), "com".to_string()]
        );
    }

    /// The room an index is given covers the sorted values, the WAL and the partition.
    #[test]
    fn an_index_fits_the_room_it_is_given() {
        let hour = Timestamp::UNIX_EPOCH;
        for name in [1, 30, 250, 600, 900, 901, 990, 1100] {
            let d = tempfile::tempdir().unwrap();
            let store = LogStore::new(d.path());
            let p = store.open(&hour, true).unwrap().unwrap();
            let tx = p.conn.unchecked_transaction().unwrap();
            for i in 0..2_000 {
                let qname = format!("{i:0>name$}");
                p.insert(
                    "events",
                    &[
                        ("edge_id", &"e"),
                        ("boot", &"b"),
                        ("seq", &i),
                        ("ts", &"t"),
                        ("qname", &qname),
                    ],
                    false,
                )
                .unwrap();
            }
            tx.commit().unwrap();
            let pages = || {
                p.conn
                    .query_row("PRAGMA page_count", [], |r| r.get::<_, u64>(0))
                    .unwrap()
            };
            let room = index_room(&store, hour, "qname").unwrap();
            let before = pages();
            p.conn.execute_batch(&closed_index("qname")).unwrap();
            let index = (pages() - before) * 4096;
            assert_eq!(index_room(&store, hour, "qname").unwrap(), 0, "it is there");
            let sorted = 2_000 * name as u64;
            assert!(room / 4 >= sorted, "{name}: {room}");
            assert!(room >= sorted + 2 * index, "{name}: {room} for {index}");
        }
    }

    #[test]
    fn cursors_round_trip() {
        let c = RunCursor {
            limit: 9,
            after: Some(("a.example".into(), "p1".into())),
            rowid: 0,
        };
        let j = serde_json::to_string(&c).unwrap();
        assert_eq!(serde_json::from_str::<RunCursor>(&j).unwrap(), c);
    }

    #[test]
    fn address_networks_cover_every_prefix() {
        let (full, nets) = ip_networks("192.0.2.7".parse().unwrap());
        assert_eq!(nets.len(), 33);
        assert_eq!(nets[32], full);
        assert_eq!(&nets[24][12..], &[192, 0, 2, 0]);
    }

    fn seed_retro_same_text_fixtures() -> (Connection, Entries) {
        use crate::feeds::testkit;
        use crate::store::record::tests::run;
        use picket_rules::classify::{Item, Line, classify_adblock_line};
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
        let name_rule = match classify_adblock_line("||3.4^", false) {
            Line::Items(items) => match items.as_slice() {
                [Item::Rule(r)] => r.clone(),
                other => panic!("unexpected: {other:?}"),
            },
            Line::Skipped => panic!("skipped"),
        };
        testkit::seed(
            &c,
            entries.registry(),
            "f-ip",
            Some(1),
            vec![testkit::rule(1, &cidr, "1.2.3.0/24", run(1))],
        )
        .unwrap();
        testkit::seed(
            &c,
            entries.registry(),
            "f-dns",
            Some(2),
            vec![testkit::rule(2, &name_rule, "||3.4^", run(2))],
        )
        .unwrap();
        (c, entries)
    }

    #[test]
    fn step_match_memo_name_first_does_not_poison_address() {
        let (c, entries) = seed_retro_same_text_fixtures();
        let caches = ReplayCaches::new(entries.clone());
        let model = Model::default();
        let env = Env {
            c: &c,
            caches: &caches,
            model: &model,
        };
        let name = Value::name_from_log("1.2.3.4").unwrap();
        let ip = Value::Ip("1.2.3.4".parse().unwrap());
        let ip_run = SeenRun {
            id: 1,
            feed: "f-ip".into(),
            at: Timestamp::from_second(1_800_000_000).unwrap(),
        };
        let matcher = RunMatcher::load(&c, &entries, &ip_run).unwrap();
        let mut sm = StepMatch::new(&env, &matcher);
        assert!(sm.entries(&name, 0).unwrap().unwrap().is_empty());
        let ip_hits = sm.entries(&ip, 0).unwrap().unwrap();
        assert_eq!(
            ip_hits.len(),
            1,
            "address lookup must not reuse empty name memo under the same text"
        );
        assert_eq!(ip_hits[0].raw, "1.2.3.0/24");
    }

    #[test]
    fn step_match_memo_address_first_does_not_poison_name() {
        let (c, entries) = seed_retro_same_text_fixtures();
        let caches = ReplayCaches::new(entries.clone());
        let model = Model::default();
        let env = Env {
            c: &c,
            caches: &caches,
            model: &model,
        };
        let name = Value::name_from_log("1.2.3.4").unwrap();
        let ip = Value::Ip("1.2.3.4".parse().unwrap());
        let dns_run = SeenRun {
            id: 2,
            feed: "f-dns".into(),
            at: Timestamp::from_second(1_800_000_000).unwrap(),
        };
        let matcher = RunMatcher::load(&c, &entries, &dns_run).unwrap();
        let mut sm = StepMatch::new(&env, &matcher);
        assert!(sm.entries(&ip, 0).unwrap().unwrap().is_empty());
        let name_hits = sm.entries(&name, 0).unwrap().unwrap();
        assert_eq!(
            name_hits.len(),
            1,
            "name lookup must not reuse empty address memo under the same text"
        );
        assert_eq!(name_hits[0].raw, "||3.4^");
    }

    /// What retro-match finds of a feed whose run 1 added `lines`, for records of profile `p1`.
    struct OneFeed {
        c: Connection,
        caches: ReplayCaches,
        model: Model,
        run: SeenRun,
    }

    impl OneFeed {
        fn new(lines: &[String]) -> OneFeed {
            Self::of(lines.iter().map(|l| (adblock_rule(l), l.clone())).collect())
        }

        fn of(rules: Vec<(Rule, String)>) -> OneFeed {
            use crate::feeds::testkit;
            use crate::store::record::tests::run;
            let c = crate::store::control::tests::db();
            let entries = testkit::memory(&c).unwrap();
            let recs = (1u64..)
                .zip(&rules)
                .map(|(id, (rule, line))| testkit::rule(id, rule, line, run(1)))
                .collect();
            testkit::seed(&c, entries.registry(), "f", Some(1), recs).unwrap();
            c.execute(
                "INSERT INTO edge_configs(config_id, edge_id, published_at, body_json) VALUES ('ab', 'e1', '', ?1)",
                [r#"{"profiles": {"p1": {"block": ["b1"]}}}"#],
            )
            .unwrap();
            let mut model = Model::default();
            let bundle = json!({"id": "b1", "name": "b1", "feeds": [{"feed": "f"}]});
            model
                .bundles
                .insert("b1".into(), serde_json::from_value(bundle).unwrap());
            OneFeed {
                c,
                caches: ReplayCaches::new(entries),
                model,
                run: SeenRun {
                    id: 1,
                    feed: "f".into(),
                    at: Timestamp::from_second(1_800_000_000).unwrap(),
                },
            }
        }

        fn matcher(&self) -> RunMatcher {
            RunMatcher::load(&self.c, &self.caches.entries, &self.run).unwrap()
        }

        fn env(&self) -> Env<'_> {
            Env {
                c: &self.c,
                caches: &self.caches,
                model: &self.model,
            }
        }
    }

    fn adblock_rule(text: &str) -> Rule {
        match picket_rules::classify::classify_adblock_line(text, false) {
            picket_rules::classify::Line::Items(items) => match items.as_slice() {
                [picket_rules::classify::Item::Rule(r)] => r.clone(),
                other => panic!("expected rule, got {other:?}"),
            },
            other => panic!("expected rule, got {other:?}"),
        }
    }

    /// The rule of `line` with each of `n` other patterns, parsed once.
    fn copies(line: &str, n: usize, pattern: impl Fn(usize) -> String) -> Vec<(Rule, String)> {
        let rule = adblock_rule(line);
        (0..n)
            .map(|i| {
                let mut r = rule.clone();
                r.key = pattern(i);
                if let Some(p) = &mut r.spec.pattern {
                    p.clone_from(&r.key);
                }
                (r, line.to_string())
            })
            .collect()
    }

    /// A record of an answered query for `qname`, before every run.
    fn answered(qname: &str) -> Arc<Rec> {
        Arc::new(Rec {
            edge: "e1".into(),
            ts: "2026-12-01T10:00:00.000000Z".into(),
            versions_json: r#"{"config": "ab", "bundles": {}}"#.into(),
            profile: Some("p1".into()),
            qname: qname.into(),
            qtype: "A".into(),
            decision: "allow".into(),
            ..Default::default()
        })
    }

    /// The blocks retro-match counts are those the compiled feed keeps past the limit of exceptions on
    /// one block.
    #[test]
    fn a_block_past_its_exceptions_counts_as_compiled() {
        use picket_rules::exclusion::MAX_EXCLUSIONS;
        let mut lines = vec!["||wide.example^".to_string()];
        lines.extend((0..=MAX_EXCLUSIONS).map(|i| format!("@@||n{i:04}.wide.example^")));
        let rules: Vec<Rule> = lines.iter().map(|l| adblock_rule(l)).collect();
        let feeds = vec!["f"; rules.len()];
        let mut opts = picket_bundle::compile::CompileOptions::new(
            picket_rules::BundlePurpose::Block,
            Some(crate::psl::rules_list()),
        );
        opts.feeds = Some(&feeds);
        let cuts = picket_bundle::compile::compile_rules(&rules, &opts).cuts;
        let compiled =
            picket_rules::BundleMatcher::by_feed(picket_rules::BundlePurpose::Block, rules, &feeds)
                .with_cuts(cuts);

        let feed = OneFeed::new(&lines);
        let (env, matcher) = (feed.env(), feed.matcher());
        for (name, blocked) in [
            ("n0000.wide.example", false),
            ("n1023.wide.example", false),
            ("n1024.wide.example", true),
            ("www.wide.example", true),
        ] {
            let edge = compiled
                .match_dotted(name, &picket_rules::QueryCtx::default())
                .outcome;
            assert_eq!(edge == picket_rules::Outcome::Block, blocked, "{name}: {edge:?}");
            let mut sm = StepMatch::new(&env, &matcher);
            assert!(sm.record(&answered(name), &|_| true).unwrap());
            assert_eq!(sm.tally.hits, usize::from(blocked), "{name}");
        }
    }

    /// None of the exceptions of a feed with too many applies.
    #[test]
    fn a_feed_past_its_exceptions_counts_every_block() {
        use crate::compiler::source::MAX_LOCAL_EXCEPTIONS;
        for (n, hits) in [(MAX_LOCAL_EXCEPTIONS, 0), (MAX_LOCAL_EXCEPTIONS + 1, 1)] {
            let mut lines = vec!["||wide.example^".to_string()];
            lines.push("@@||ok.wide.example^".into());
            lines.extend((1..n).map(|i| format!("@@||n{i}.other.example^")));
            let feed = OneFeed::new(&lines);
            let (env, matcher) = (feed.env(), feed.matcher());
            let mut sm = StepMatch::new(&env, &matcher);
            assert!(sm.record(&answered("ok.wide.example"), &|_| true).unwrap());
            assert_eq!(sm.tally.hits, hits, "{n} exceptions");
        }
    }

    /// `n` blocks that all match `wide.example`, each with an exception of the same text but the last.
    fn wide(n: usize) -> Vec<String> {
        let block = |i: usize| format!("/x{i}|wide\\.example$/");
        let exceptions = (1..n).map(|i| format!("@@{}", block(i - 1)));
        (0..n).map(block).chain(exceptions).collect()
    }

    /// A name's blocks share the exceptions that match it: what is kept grows with their number, not
    /// with each pair of them.
    #[test]
    fn blocks_of_one_name_share_its_exceptions() {
        let kept = |n: usize| {
            let feed = OneFeed::new(&wide(n));
            let (env, matcher) = (feed.env(), feed.matcher());
            let mut sm = StepMatch::new(&env, &matcher);
            assert!(sm.record(&answered("www.wide.example"), &|_| true).unwrap());
            assert_eq!(sm.tally.hits, 1, "the block without an exception");
            let rules: usize = sm.blocks.values().map(|b| b.matcher.rules().len()).sum();
            assert_eq!(rules, 2 * n - 1);
            sm.kept
        };
        let (few, many) = (kept(50), kept(400));
        assert!(many < few * 9, "{few} bytes for 50 blocks, {many} for 400");
    }

    /// A record whose values don't fit together is matched whole, a value at a time. One with a value
    /// that doesn't fit by itself is skipped and counted, and nothing of it is.
    #[test]
    fn a_step_keeps_no_more_than_its_bytes() {
        let feed = OneFeed::new(&wide(40));
        let (env, matcher) = (feed.env(), feed.matcher());
        let rec = |rowid: i64, qname: &str, cname: &[&str]| {
            let mut r = Rec::clone(&answered(qname));
            r.rowid = rowid;
            r.cname = cname.iter().map(|n| n.to_string()).collect();
            Arc::new(r)
        };
        let recs = [
            rec(1, "a.wide.example", &["b.wide.example", "c.wide.example"]),
            rec(2, "other.example", &[]),
            rec(3, "a.wide.example", &["other.example"]),
        ];
        let an = super::super::analysis::Analysis::default();
        let run = |max_bytes: usize| {
            let mut sm = StepMatch::new(&env, &matcher);
            sm.max_bytes = max_bytes;
            let done = match_records(&an, feed.run.at, &mut sm, &recs, &|_, _| true).unwrap();
            assert!(sm.kept <= max_bytes);
            (done, sm.tally.hits, sm.kept)
        };
        let (done, hits, all) = run(usize::MAX);
        assert_eq!((done, hits), ((Some(3), false, 0), 4));
        let (done, hits, _) = run(all / 2);
        assert_eq!((done, hits), ((Some(3), false, 0), 4), "a value at a time");
        let (done, hits, _) = run(all / 5);
        assert_eq!((done, hits), ((Some(3), false, 2), 0), "the wide names don't fit");
    }

    /// Each name's matcher has its own part of the public suffix list per `$denyallow` entity, which
    /// counts too.
    #[test]
    fn entities_count_among_the_bytes_kept() {
        let feed = OneFeed::new(&["||wide.example^$denyallow=one.*|two.*".to_string()]);
        let (env, matcher) = (feed.env(), feed.matcher());
        let list = picket_rules::entity::EntityExpansion::expand("one", crate::psl::rules_list());
        let bytes = list.len() * std::mem::size_of::<picket_rules::psl::SuffixRule>();
        let matched = |max_bytes: usize| {
            let mut sm = StepMatch::new(&env, &matcher);
            sm.max_bytes = max_bytes;
            let whole = ["a.wide.example", "b.wide.example"]
                .map(|n| sm.record(&answered(n), &|_| true).unwrap())
                .iter()
                .all(|m| *m);
            (whole, sm.tally.hits, sm.kept)
        };
        let (whole, hits, kept) = matched(usize::MAX);
        assert_eq!((whole, hits), (true, 2));
        assert!(kept >= 4 * bytes, "{kept} bytes kept, a list takes {bytes}");
        let (whole, hits, _) = matched(bytes);
        assert_eq!((whole, hits), (false, 0), "one name doesn't fit");
    }

    /// The limit on a feed's exceptions counts those of the rule types a bundle takes.
    #[test]
    fn exceptions_count_for_the_types_a_bundle_takes() {
        use crate::compiler::source::MAX_LOCAL_EXCEPTIONS;
        let mut lines = vec!["||wide.example^".to_string(), "@@||ok.wide.example^".into()];
        lines.extend(
            (0..MAX_LOCAL_EXCEPTIONS).map(|i| format!("@@||10.{}.{}.{}^", i >> 16, i >> 8 & 255, i & 255)),
        );
        assert_eq!(adblock_rule(&lines[2]).rule_type, RuleType::Ip);
        let mut feed = OneFeed::new(&lines);
        for (types, hits) in [(None, 1), (Some(vec![crate::config::model::RuleType::Dns]), 0)] {
            for f in &mut feed.model.bundles.get_mut("b1").unwrap().feeds {
                f.rule_types.clone_from(&types);
            }
            let (env, matcher) = (feed.env(), feed.matcher());
            let mut sm = StepMatch::new(&env, &matcher);
            assert!(sm.record(&answered("ok.wide.example"), &|_| true).unwrap());
            assert_eq!(sm.tally.hits, hits, "{types:?}");
        }
    }

    /// A `$badfilter` rule that cancels none of a name's blocks takes no room beside them.
    #[test]
    fn a_badfilter_on_another_rule_takes_no_room() {
        let entities: Vec<String> = (0..200).map(|i| format!("t{i}.*")).collect();
        let feed = OneFeed::new(&[
            "||wide.example^".to_string(),
            format!(
                "||wide.example^$important,badfilter,denyallow={}",
                entities.join("|")
            ),
        ]);
        let (env, matcher) = (feed.env(), feed.matcher());
        let mut sm = StepMatch::new(&env, &matcher);
        assert!(sm.record(&answered("a.wide.example"), &|_| true).unwrap());
        assert_eq!(sm.tally.hits, 1);
    }

    /// A pattern that the bundle leaves out blocks nothing, so it counts nothing.
    #[test]
    fn a_pattern_the_bundle_leaves_out_counts_nothing() {
        use picket_rules::admission::MAX_ALIKE;
        let lines: Vec<String> = (0..=MAX_ALIKE)
            .map(|i| format!("||adserver{i:04}*.example^"))
            .collect();
        let feed = OneFeed::new(&lines);
        let (env, matcher) = (feed.env(), feed.matcher());
        for (i, hits) in [(0, 1), (MAX_ALIKE - 1, 1), (MAX_ALIKE, 0)] {
            let mut sm = StepMatch::new(&env, &matcher);
            let name = format!("adserver{i:04}-x.example");
            assert!(sm.record(&answered(&name), &|_| true).unwrap());
            assert_eq!(sm.tally.hits, hits, "{name}");
        }
    }

    /// So it is when the feed dropped the pattern and lists it again: the entry is another then.
    #[test]
    fn a_pattern_listed_again_is_still_left_out() {
        use crate::feeds::testkit;
        use crate::store::record::tests::run;
        use picket_rules::admission::MAX_ALIKE;
        let line = |i: usize| format!("||adserver{i:04}*.example^");
        let lines: Vec<String> = (0..=MAX_ALIKE).map(line).collect();
        let feed = OneFeed::new(&lines);
        let mut recs: Vec<_> = (1u64..)
            .zip(&lines)
            .map(|(id, l)| testkit::rule(id, &adblock_rule(l), l, run(1)))
            .collect();
        let last = recs.last_mut().unwrap();
        last.removed = Some(run(2));
        let mut again = testkit::rule(5_000, &adblock_rule(&lines[MAX_ALIKE]), &lines[MAX_ALIKE], run(3));
        again.line_no = last.line_no;
        recs.push(again);
        testkit::seed(&feed.c, feed.caches.entries.registry(), "f", Some(3), recs).unwrap();
        let (env, matcher) = (feed.env(), feed.matcher());
        let mut sm = StepMatch::new(&env, &matcher);
        let name = format!("adserver{MAX_ALIKE:04}-x.example");
        assert!(sm.record(&answered(&name), &|_| true).unwrap());
        assert_eq!(sm.tally.hits, 0);
    }

    /// The matches a step has counted hold their entries until it commits, so it stops when they take
    /// its bytes, and the next goes on after its last record.
    #[test]
    fn a_step_stops_when_its_counted_matches_take_its_bytes() {
        let lines: Vec<String> = (10..22).map(|i| format!("||n{i}.example^")).collect();
        let feed = OneFeed::new(&lines);
        let (env, matcher) = (feed.env(), feed.matcher());
        let recs: Vec<Arc<Rec>> = (0i64..12)
            .map(|i| {
                let mut r = Rec::clone(&answered(&format!("n{}.example", i + 10)));
                r.rowid = i;
                Arc::new(r)
            })
            .collect();
        let an = super::super::analysis::Analysis::default();
        let step = |recs: &[Arc<Rec>], max_bytes: usize| {
            let mut sm = StepMatch::new(&env, &matcher);
            sm.max_bytes = max_bytes;
            let done = match_records(&an, feed.run.at, &mut sm, recs, &|_, _| true).unwrap();
            (done, sm.tally.hits, sm.tallied)
        };
        let (done, hits, all) = step(&recs, usize::MAX);
        assert_eq!((done, hits), ((Some(11), false, 0), 12));
        let max = all * 3 / 4;
        let (done, hits, _) = step(&recs, max);
        assert_eq!((done, hits), ((Some(8), true, 0), 9));
        let (done, hits, _) = step(&recs[9..], max);
        assert_eq!((done, hits), ((Some(11), false, 0), 3));
    }

    /// A `$badfilter` rule that also rewrites still cancels an exception or a block of its text.
    #[test]
    fn a_rewriting_badfilter_cancels_a_pattern() {
        let block = "/x0|wide\\.example$/".to_string();
        let rewriting = "$badfilter,dnsrewrite=192.0.2.1";
        for (more, hits) in [
            (vec![], 1),
            (vec![format!("@@{block}")], 0),
            (vec![format!("@@{block}"), format!("@@{block}{rewriting}")], 1),
            (vec![format!("{block}{rewriting}")], 0),
        ] {
            let lines: Vec<String> = std::iter::once(block.clone()).chain(more).collect();
            let feed = OneFeed::new(&lines);
            let (env, matcher) = (feed.env(), feed.matcher());
            let mut sm = StepMatch::new(&env, &matcher);
            assert!(sm.record(&answered("wide.example"), &|_| true).unwrap());
            assert_eq!(sm.tally.hits, hits, "{lines:?}");
        }
    }

    /// A feed's pattern exceptions and `$badfilter` rules lift its blocks however many patterns it has.
    #[test]
    fn a_feed_of_many_patterns_keeps_its_exceptions() {
        use super::super::replay::MAX_PATTERNS_PER_RUN;
        let mut lines: Vec<String> = [
            "||x.example^",
            "@@||api-v*.x.example^|",
            "||ads*.y.example^",
            "||ads*.y.example^$badfilter",
        ]
        .map(String::from)
        .into();
        lines.extend((0..=MAX_PATTERNS_PER_RUN).map(|i| format!("||q{i}*.other.example^")));
        let feed = OneFeed::new(&lines);
        let (env, matcher) = (feed.env(), feed.matcher());
        for (name, hits) in [
            ("api-v2.x.example", 0),
            ("www.x.example", 1),
            ("ads1.y.example", 0),
        ] {
            let mut sm = StepMatch::new(&env, &matcher);
            assert!(sm.record(&answered(name), &|_| true).unwrap());
            assert_eq!(sm.tally.hits, hits, "{name}");
        }
    }

    /// With too many pattern exceptions none applies, though they don't fit in memory either.
    #[test]
    fn a_feed_past_its_pattern_exceptions_counts_every_block() {
        use crate::compiler::source::MAX_LOCAL_EXCEPTIONS;
        let parsed = |l: &str| (adblock_rule(l), l.to_string());
        let mut rules = vec![parsed("||x.example^"), parsed("@@||api-v*.x.example^|")];
        rules.extend(copies("@@||q*.other.example^|", MAX_LOCAL_EXCEPTIONS, |i| {
            format!("||q{i}*.other.example^|")
        }));
        // Nor need the rules on them fit.
        let long = "x".repeat(60_000);
        rules.extend(copies("@@||q*.other.example^|$badfilter", 300, |i| {
            format!("||q{i}*{long}.other.example^|")
        }));
        let feed = OneFeed::of(rules);
        let (env, matcher) = (feed.env(), feed.matcher());
        let mut sm = StepMatch::new(&env, &matcher);
        assert!(sm.record(&answered("api-v2.x.example"), &|_| true).unwrap());
        assert_eq!(sm.tally.hits, 1);
    }

    /// Where a feed's pattern exceptions take more memory than is kept of them, a record its blocks
    /// match is skipped, not counted as blocked.
    #[test]
    fn a_record_is_skipped_when_the_pattern_exceptions_are_too_large() {
        let long = "x".repeat(60_000);
        let mut rules = vec![(adblock_rule("||x.example^"), String::new())];
        rules.extend(copies("@@||q*.x.example^|", 300, |i| {
            format!("||q{i}*{long}.x.example^|")
        }));
        let feed = OneFeed::of(rules);
        let (env, matcher) = (feed.env(), feed.matcher());
        let mut sm = StepMatch::new(&env, &matcher);
        assert!(!sm.record(&answered("www.x.example"), &|_| true).unwrap());
        assert_eq!(sm.tally.hits, 0);
        assert!(sm.record(&answered("www.other.example"), &|_| true).unwrap());
    }

    #[test]
    fn tally_keeps_the_earliest_records_match_whole_when_out_of_order() {
        let mut model = Model::default();
        let mut profile = crate::config::model::ProfileDef {
            id: "p1".into(),
            name: "p1".into(),
            ..Default::default()
        };
        profile.traffic_alerts.feed_categories = vec!["security".into()];
        model.profiles.insert("p1".into(), profile);
        model.feeds.insert(
            "f-sec".into(),
            crate::config::model::FeedDef {
                id: "f-sec".into(),
                name: "sec".into(),
                category: crate::config::model::Category::Security,
                ..Default::default()
            },
        );

        let run_early = SeenRun {
            id: 1,
            feed: "f-sec".into(),
            at: Timestamp::from_second(1_800_000_100).unwrap(),
        };
        let run_late = SeenRun {
            id: 2,
            feed: "f-sec".into(),
            at: Timestamp::from_second(1_800_000_200).unwrap(),
        };
        let parse_rule = |text: &str| match picket_rules::classify::classify_adblock_line(text, false) {
            picket_rules::classify::Line::Items(items) => match items.as_slice() {
                [picket_rules::classify::Item::Rule(r)] => r.clone(),
                other => panic!("expected rule, got {other:?}"),
            },
            other => panic!("expected rule, got {other:?}"),
        };
        let entry_early = Arc::new(Added {
            run: 1,
            feed: "f-sec".into(),
            entry: 10,
            rule: parse_rule("||a.shared.example^"),
            raw: "||a.shared.example^".into(),
            line: Some(1),
            value_json: String::new(),
        });
        let entry_late = Arc::new(Added {
            run: 2,
            feed: "f-sec".into(),
            entry: 20,
            rule: parse_rule("||b.shared.example^"),
            raw: "||b.shared.example^".into(),
            line: Some(2),
            value_json: String::new(),
        });
        let make_rec = |seq: i64, ts: &str, qname: &str| {
            Arc::new(Rec {
                edge: "e1".into(),
                boot: "b1".into(),
                seq,
                ts: ts.into(),
                client_ip: "192.0.2.10".into(),
                profile: Some("p1".into()),
                qname: qname.into(),
                ..Default::default()
            })
        };
        let rec_late = make_rec(2, "2026-12-01T10:05:00.000000Z", "b.shared.example");
        let rec_early = make_rec(1, "2026-12-01T10:01:00.000000Z", "a.shared.example");

        let name = |text: &str| Value::name_from_log(text).unwrap();
        let mut tally = Tally::default();
        // Later record arrives first, earlier second.
        for (run, entry, rec, stage, value) in [
            (
                &run_late,
                &entry_late,
                &rec_late,
                Stage::Query,
                "b.shared.example",
            ),
            (
                &run_early,
                &entry_early,
                &rec_early,
                Stage::Svcb,
                "a.shared.example",
            ),
            // Another match of the same record: the first stays.
            (
                &run_late,
                &entry_late,
                &rec_early,
                Stage::Cname,
                "b.shared.example",
            ),
        ] {
            tally.add(&model, run, entry, rec, stage, &name(value));
        }

        assert_eq!(tally.groups.len(), 1);
        let g = tally.groups.values().next().unwrap();
        assert_eq!(g.n, 3);
        assert_eq!(g.rec.seq, 1);
        assert_eq!(g.rec.ts, "2026-12-01T10:01:00.000000Z");
        assert_eq!(g.run.id, 1);
        assert_eq!(g.entry.entry, 10);
        assert_eq!((g.stage, g.value.as_str()), (Stage::Svcb, "a.shared.example"));
        assert_eq!(g.bad_name, "a.shared.example");
    }
}
