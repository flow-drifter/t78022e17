//! Blocks that a feed's own exception would have prevented, found in logged traffic
//! (`docs/decisions/0320-overblocks-seen-in-traffic.md`).
//!
//! A block bundle's build reports the exceptions it can't apply
//! (`docs/decisions/0310-feed-local-exceptions.md`). This is the other half: for a logged block
//! that replay reproduced, core asks what one change to the deciding feed alone would have done,
//! over the values attribution already replayed. Nothing is read or logged for it on an edge.
//!
//! - [`Cause::UnsupportedException`]: the deciding feed's rules for the value are matched as one
//!   list, so an exception the build left out applies as written, conditions included. Every other
//!   feed, every other bundle and the allow bundles stay as they were.
//! - [`Cause::AnswerPolicy`]: the deciding feed exempts the query name, with no block of its own
//!   standing there, and its rules are left out of the answer checks. The block is expected: an
//!   exception no longer ends the checks of the answer.
//!
//! Each is compared on its own, over the whole recorded sequence: the query name, then every alias,
//! address, hint and service target, those after the value the edge stopped at included, each with
//! its stage's record type. The walk reads the record's versions as published, so a block in a cold
//! part the edge couldn't read at the time still counts. Another block anywhere leaves the
//! comparison [`Finding::Blocked`]. A query blocked before it was resolved has no answer to check,
//! so it is at most a [`Finding::Candidate`]. What can't be told is [`Finding::Inconclusive`]: a
//! decision replay didn't reproduce, an answer core doesn't hold whole, a record made between two
//! versions of one of its bundles, or more work than [`MAX_REBUILDS`].

use std::collections::BTreeMap;
use std::sync::Arc;

use picket_api::logs::{BundleVersion, ColdShardVersion, Decision, Stage, Versions};
use picket_rules::exclusion::{Unsupported, carries, is_local_exception, unsupported_cause};
use picket_rules::matcher::{MatchHow, Outcome, RegexProvider, Role};
use picket_rules::{BundleMatcher, MatchResult};
use rusqlite::OptionalExtension;
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::attribution::{Env, decides, stage_str};
use super::record::{self, Rec, ValueSource};
use super::replay::{self, BundleAt, Candidates, ClientCtx, Value};
use crate::alerts::{Alerts, Changes, RaiseSpec, Severity, names};
use crate::compiler::guard::Identity;
use crate::compiler::source::Row;
use crate::compiler::spec::{self, Spec};
use crate::config::model::{BundlePurpose, Model};

/// Matchers one record's comparisons build, at most: one to find each exception, then two for each
/// value the deciding feed has an exception for, or one for each value it has a rule for.
pub const MAX_REBUILDS: usize = 64;
/// Records a grouped alert names.
pub const MAX_EXAMPLES: usize = 5;
/// Bytes of a rule's text an alert shows.
const SHOWN: usize = 200;

/// What a block is compared against.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
#[schemars(rename = "OverblockCause")]
pub enum Cause {
    /// An exception of the deciding feed that the bundle's build left out.
    UnsupportedException,
    /// The deciding feed exempts the query name, and its rules checked the answer all the same.
    AnswerPolicy,
}

impl Cause {
    pub fn as_str(self) -> &'static str {
        match self {
            Cause::UnsupportedException => "unsupported_exception",
            Cause::AnswerPolicy => "answer_policy",
        }
    }
}

/// What the comparison found.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
#[schemars(rename = "OverblockFinding")]
pub enum Finding {
    /// The whole recorded answer would pass.
    Pass,
    /// The query was blocked before it was resolved and nothing else blocks its name. What the
    /// answer would have been isn't known.
    Candidate,
    /// Another block remains (`remaining`).
    Blocked,
    /// It can't be told (`reason`).
    Inconclusive,
}

/// A feed's rule.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(rename = "OverblockRule")]
pub struct RuleRef {
    /// The rule as written in the feed.
    pub text: String,
    pub line: Option<i64>,
    /// The `feed_entries` row.
    pub entry: i64,
    /// The rule's id in the bundle's build report (`GET bundles/{id}/cancellations`).
    pub id: String,
}

/// The first block a comparison leaves.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(rename = "OverblockRemaining")]
pub struct Remaining {
    pub stage: String,
    pub value: String,
    pub bundle: String,
    pub feed: String,
    /// The blocking rule as written.
    pub rule: String,
}

/// One comparison of a logged block.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(rename = "OverblockComparison")]
pub struct Comparison {
    pub cause: Cause,
    pub result: Finding,
    /// Why it is `inconclusive`: `not_reproduced` (the self-check isn't `ok`), `evidence` (the
    /// answer is missing or not held whole as wire data), `temporary_allow` (a temporary
    /// allow decided one of the answer's values, and the record doesn't say which), `versions`
    /// (one of the record's bundles had parts from two versions) or `budget` (the answer has more values the
    /// feed's rules concern than one comparison rebuilds matchers for).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// The deciding bundle and feed.
    pub bundle: String,
    pub feed: String,
    /// The exception: the one left out, or the one that exempts the query name.
    pub exception: RuleRef,
    /// The feed's block that decided.
    pub block: RuleRef,
    /// For `unsupported_exception`: why no block of the bundle carries the exception, where its
    /// kind tells. Null for one left out for its block's number of exceptions or by a conditional
    /// `$badfilter`, and for `answer_policy`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unsupported: Option<Unsupported>,
    /// The deciding hop: its stage and value.
    pub stage: String,
    pub value: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remaining: Option<Remaining>,
}

/// One record's replay, as attribution made it.
pub struct Replayed<'a> {
    pub env: &'a Env<'a>,
    pub r: &'a Rec,
    pub client: &'a ClientCtx,
    /// The record's versions.
    pub versions: &'a Versions,
    /// The ladder: each bundle with its step.
    pub bundles: &'a [(u8, BundleAt)],
    pub values: &'a [(Stage, Value, u16)],
    /// The results the edge could have, by (bundle, value): what decided.
    pub results: &'a BTreeMap<(usize, usize), (Arc<Candidates>, MatchResult)>,
    /// The results of the versions as published, with the blocks of a cold part the edge couldn't
    /// read: what would still block.
    pub full: &'a BTreeMap<(usize, usize), (Arc<Candidates>, MatchResult)>,
    /// The bundle, value and step replay found decisive.
    pub decisive: Option<(usize, usize, u8)>,
    /// The self-check is `ok`.
    pub reproduced: bool,
    /// The profile checks an answer after an allow bundle allowed the query name.
    pub checks_after_allow: bool,
}

/// The comparisons of one logged block; empty for any other record, for a block that isn't a
/// block bundle's, and where neither cause applies.
pub fn compare(x: &Replayed<'_>) -> anyhow::Result<Vec<Comparison>> {
    let Some((bi, vi, step)) = x.decisive else {
        return Ok(Vec::new());
    };
    if x.r.decision() != Some(Decision::Block) || !matches!(step, 3 | 5) {
        return Ok(Vec::new());
    }
    let (Some((_, at)), Some((stage, value, vt)), Some((cands, res))) =
        (x.bundles.get(bi), x.values.get(vi), x.results.get(&(bi, vi)))
    else {
        return Ok(Vec::new());
    };
    if !at.spec().is_some_and(Spec::isolates_feeds) || !decides(res, step) {
        return Ok(Vec::new());
    }
    // The feed whose block decided. Blocks of two feeds leave one whatever the other does.
    let mut deciding = res.decisive().filter_map(|m| Some((m, cands.rows.get(m.rule)?)));
    let Some((hit, block)) = deciding.next() else {
        return Ok(Vec::new());
    };
    if deciding.any(|(_, row)| row.feed != block.feed) {
        return Ok(Vec::new());
    }
    let walk = Walk {
        x,
        bi,
        feed: &block.feed,
    };
    let mut rebuilds = 0usize;
    let mut found: Vec<(Cause, &Row, Option<Unsupported>)> = Vec::new();
    if let Some(e) = walk.exempting(at, cands, value, *vt, &mut rebuilds) {
        let by_address = hit.how == MatchHow::IpRange;
        let why = (!carries(&e.rule, &block.rule, by_address)).then(|| unsupported_cause(&e.rule));
        found.push((Cause::UnsupportedException, e, why));
    }
    // Whether the feed exempted the query is read from the versions as published: a block of it in
    // a cold part the edge couldn't read still stands there.
    let query = x.values.iter().position(|(s, _, _)| *s == Stage::Query);
    if step == 5
        && let Some(qi) = query
        && let (Some((_, q, qt)), Some((qc, qres))) = (x.values.get(qi), x.full.get(&(bi, qi)))
        && !walk.blocks(qc, qres)
        && let Some(e) = walk.exempting(at, qc, q, *qt, &mut rebuilds)
    {
        found.push((Cause::AnswerPolicy, e, None));
    }
    if found.is_empty() {
        return Ok(Vec::new());
    }
    // Between two versions of a bundle replay can name a rule the edge didn't hold: a block, or
    // an allow that would hide one.
    let between = x
        .bundles
        .iter()
        .any(|(_, b)| between_versions(x.versions.bundles.get(&b.bundle)));
    // The logged block must be the first decision the sequence meets: a record that stops at a
    // value the ladder couldn't have reached says nothing.
    let reproduced = x.reproduced
        && matches!(
            walk.first(x.results, None, &mut rebuilds)?,
            Ok(Some((v, b, _))) if (v, b) == (vi, bi)
        );
    let mut out = Vec::with_capacity(found.len());
    for (cause, exception, unsupported) in found {
        let outcome = if between {
            Err("versions")
        } else if !reproduced {
            Err("not_reproduced")
        } else if let Some(why) = (step == 5).then(|| missing_evidence(x.r)).flatten() {
            Err(why)
        } else {
            walk.remaining(cause, &mut rebuilds)?
        };
        let (result, reason, remaining) = match outcome {
            Err(why) => (Finding::Inconclusive, Some(why.to_string()), None),
            Ok(Some(left)) => (Finding::Blocked, None, Some(left)),
            Ok(None) if step == 3 => (Finding::Candidate, None, None),
            Ok(None) => (Finding::Pass, None, None),
        };
        out.push(Comparison {
            cause,
            result,
            reason,
            bundle: at.bundle.clone(),
            feed: block.feed.clone(),
            exception: rule_ref(x.env, exception)?,
            block: rule_ref(x.env, block)?,
            unsupported,
            stage: stage_str(*stage).to_string(),
            value: value.text(),
            remaining,
        });
    }
    Ok(out)
}

/// Why a response block's answer can't be compared, if it can't: only the answer the record
/// names, held whole, says what the client would have got.
fn missing_evidence(r: &Rec) -> Option<&'static str> {
    if r.temp_allowed {
        Some("temporary_allow")
    } else if r.incomplete() || r.answer_values().source != Some(ValueSource::Answer) {
        Some("evidence")
    } else {
        None
    }
}

/// True when a record's entry for a bundle names parts of more than one version, or a version
/// retained beside it: the record was made while an edge was moving from one to the other. Replay
/// reads the feeds' rules, not the keys the edge held, so there it can count a rule that a parent
/// made redundant in the version its key is read at, while the edge had that parent at the other
/// version.
fn between_versions(entry: Option<&BundleVersion>) -> bool {
    let Some(BundleVersion::Parts(p)) = entry else {
        return false;
    };
    if p.previous.is_some() {
        return true;
    }
    let cold = p.cold_shards.values().flat_map(|c| match c {
        ColdShardVersion::One(h) => std::slice::from_ref(h),
        ColdShardVersion::Moving(both) => both.as_slice(),
    });
    p.shards
        .values()
        .chain(p.ip_shards.values())
        .chain(p.segments.values())
        .chain(&p.transition)
        .chain(cold)
        .any(|h| *h != p.head)
}

fn rule_ref(env: &Env<'_>, row: &Row) -> anyhow::Result<RuleRef> {
    let (text, line) = replay::raw_of(env.c, env.caches, row)?;
    Ok(RuleRef {
        text,
        line,
        entry: row.entry_id,
        id: Identity::from_row(row).short(),
    })
}

/// A comparison's walk: the first block it leaves, or why it can't be told.
type Walked = Result<Option<Remaining>, &'static str>;

/// The first decision a walk meets: its value, its bundle and the rule.
type First = Result<Option<(usize, usize, Option<Box<Row>>)>, &'static str>;

type Results = BTreeMap<(usize, usize), (Arc<Candidates>, MatchResult)>;

/// What a block bundle does with one value of the sequence.
enum Met {
    /// It decides: a block, or at the query a rewrite or a mapped answer.
    Decides(Option<Box<Row>>),
    /// It rewrites a value of the answer. The edge asks no later bundle about the value, and the
    /// answer's check passes over the rewrite.
    Ends,
    Nothing,
}

fn met(cands: &Candidates, res: &MatchResult, step: u8) -> Met {
    if decides(res, step) {
        let rule = res.decisive().next().or(res.matches.first());
        Met::Decides(rule.and_then(|m| cands.rows.get(m.rule).cloned()).map(Box::new))
    } else if matches!(res.outcome, Outcome::Rewrite(_)) {
        Met::Ends
    } else {
        Met::Nothing
    }
}

/// One record's comparisons against a change to feed `feed` of bundle `bi`.
struct Walk<'a> {
    x: &'a Replayed<'a>,
    bi: usize,
    feed: &'a str,
}

impl<'a> Walk<'a> {
    /// The feed's rules among `cands` as one list, the way a list is read on its own: its
    /// exceptions cancel its blocks whatever their kind. Rewrites aren't among them: those act
    /// across the bundle. A `$badfilter` rule that also rewrites is, for what it cancels. With each
    /// rule's index in `cands`.
    fn alone(&self, at: &BundleAt, cands: &Candidates) -> (BundleMatcher, Vec<usize>) {
        let (mut rules, mut index, mut dropped) = (Vec::new(), Vec::new(), Vec::new());
        for (i, row) in cands.rows.iter().enumerate() {
            if row.feed != self.feed || (row.rule.is_rewrite() && !row.rule.is_badfilter()) {
                continue;
            }
            if cands.left_out.contains(&i) {
                dropped.push(rules.len());
            }
            index.push(i);
            rules.push(row.rule.clone());
        }
        let provider: Arc<dyn RegexProvider> = self.x.env.caches.budget.clone();
        let purpose = spec::rules_action(at.purpose().unwrap_or(BundlePurpose::Block));
        let matcher = BundleMatcher::new(purpose, rules)
            .with_public_suffix_list(crate::psl::rules_list())
            .with_regex_provider(provider)
            .with_rules_left_out(dropped);
        (matcher, index)
    }

    /// The feed's exception that wins `value` when its rules act as one list, if one does.
    fn exempting(
        &self,
        at: &BundleAt,
        cands: &'a Candidates,
        value: &Value,
        vt: u16,
        rebuilds: &mut usize,
    ) -> Option<&'a Row> {
        if !self.has_exception(cands) {
            return None;
        }
        *rebuilds = rebuilds.saturating_add(1);
        let (matcher, index) = self.alone(at, cands);
        let res = self.x.client.eval_with(&matcher, value, vt);
        if res.outcome != Outcome::Exception {
            return None;
        }
        let rule = res.decisive().next()?.rule;
        cands.rows.get(*index.get(rule)?)
    }

    /// True when a block of the feed stands in `res`, the bundle's own result for the query name:
    /// the feed then exempted nothing there, whatever let the query through.
    fn blocks(&self, cands: &Candidates, res: &MatchResult) -> bool {
        res.matches.iter().any(|m| {
            !matches!(m.role, Role::Overridden(_))
                && cands
                    .rows
                    .get(m.rule)
                    .is_some_and(|r| r.feed == self.feed && !r.rule.is_exception() && !r.rule.is_badfilter())
        })
    }

    fn has_exception(&self, cands: &Candidates) -> bool {
        cands
            .rows
            .iter()
            .any(|r| r.feed == self.feed && is_local_exception(&r.rule))
    }

    /// The first block the comparison leaves in the recorded sequence. It reads the versions as
    /// published: a block in a cold part the edge couldn't read at the time is still a block of the
    /// record's versions.
    fn remaining(&self, cause: Cause, rebuilds: &mut usize) -> anyhow::Result<Walked> {
        let x = self.x;
        let (vi, b, row) = match self.first(x.full, Some(cause), rebuilds)? {
            Ok(Some(first)) => first,
            Ok(None) => return Ok(Ok(None)),
            Err(why) => return Ok(Err(why)),
        };
        let (Some((stage, value, _)), Some((_, at))) = (x.values.get(vi), x.bundles.get(b)) else {
            return Ok(Ok(None));
        };
        let rule = match &row {
            Some(row) => replay::raw_of(x.env.c, x.env.caches, row)?.0,
            None => String::new(),
        };
        Ok(Ok(Some(Remaining {
            stage: stage_str(*stage).to_string(),
            value: value.text(),
            bundle: at.bundle.clone(),
            feed: row.map(|r| r.feed).unwrap_or_default(),
            rule,
        })))
    }

    /// The first decision `results` hold for the recorded sequence, in the order an edge meets
    /// them, with `change` made to the deciding feed. A value an allow bundle allows is passed
    /// over, and where the profile doesn't check an answer after an allow of the query name, the
    /// sequence ends there. Then the block bundles in order, up to one that decides or rewrites.
    fn first(&self, results: &Results, change: Option<Cause>, rebuilds: &mut usize) -> anyhow::Result<First> {
        let x = self.x;
        for (vi, (stage, value, vt)) in x.values.iter().enumerate() {
            let step = if *stage == Stage::Query { 3 } else { 5 };
            let allowed = x
                .bundles
                .iter()
                .enumerate()
                .any(|(b, (st, _))| *st == 2 && results.get(&(b, vi)).is_some_and(|r| decides(&r.1, 2)));
            if allowed {
                if *stage == Stage::Query && !x.checks_after_allow {
                    return Ok(Ok(None));
                }
                continue;
            }
            for (b, (st, at)) in x.bundles.iter().enumerate() {
                let Some((cands, res)) = results.get(&(b, vi)).filter(|_| *st == 3) else {
                    continue;
                };
                let met = match change.filter(|_| b == self.bi) {
                    Some(cause) => {
                        match self.changed(cause, at, cands, res, (*stage, value, *vt), rebuilds) {
                            Ok(met) => met,
                            Err(why) => return Ok(Err(why)),
                        }
                    }
                    None => met(cands, res, step),
                };
                match met {
                    Met::Decides(row) => return Ok(Ok(Some((vi, b, row)))),
                    Met::Ends => break,
                    Met::Nothing => {}
                }
            }
        }
        Ok(Ok(None))
    }

    /// What the deciding bundle does with one value under the comparison.
    fn changed(
        &self,
        cause: Cause,
        at: &BundleAt,
        cands: &Candidates,
        res: &MatchResult,
        (stage, value, vt): (Stage, &Value, u16),
        rebuilds: &mut usize,
    ) -> Result<Met, &'static str> {
        let step = if stage == Stage::Query { 3 } else { 5 };
        let concerned = match cause {
            Cause::UnsupportedException => self.has_exception(cands),
            // The feed's rules still decide the query name.
            Cause::AnswerPolicy => stage != Stage::Query && cands.rows.iter().any(|r| r.feed == self.feed),
        };
        if !concerned {
            return Ok(met(cands, res, step));
        }
        let mut spend = |n: usize| {
            *rebuilds = rebuilds.saturating_add(n);
            if *rebuilds > MAX_REBUILDS {
                Err("budget")
            } else {
                Ok(())
            }
        };
        let (caches, client) = (self.x.env.caches, self.x.client);
        let purpose = at.purpose().unwrap_or(BundlePurpose::Block);
        match cause {
            Cause::AnswerPolicy => {
                spend(1)?;
                let rest = cands.without(caches, purpose, |r| r.feed == self.feed);
                Ok(met(&rest, &client.eval(&rest, value, vt), step))
            }
            Cause::UnsupportedException => {
                spend(2)?;
                // The other feeds as they were, with this feed's rewrites, which act across the
                // bundle and come before every block.
                let rest = cands.without(caches, purpose, |r| {
                    r.feed == self.feed && !r.rule.is_rewrite() && !r.rule.is_badfilter()
                });
                let others = met(&rest, &client.eval(&rest, value, vt), step);
                if !matches!(others, Met::Nothing) {
                    return Ok(others);
                }
                let (matcher, index) = self.alone(at, cands);
                let own = client.eval_with(&matcher, value, vt);
                Ok(match own.decisive().next().filter(|_| decides(&own, step)) {
                    Some(m) => {
                        let row = index.get(m.rule).and_then(|i| cands.rows.get(*i));
                        Met::Decides(row.cloned().map(Box::new))
                    }
                    None => Met::Nothing,
                })
            }
        }
    }
}

/// The grouped alert's key: one alert per cause, profile, bundle, feed and exception.
pub fn alert_key(cause: Cause, profile: &str, bundle: &str, feed: &str, rule_id: &str) -> String {
    format!(
        "possible_overblock:{}:{profile}:{bundle}:{feed}:{rule_id}",
        cause.as_str()
    )
}

/// Raises or repeats the grouped alert of a comparison that found a pass or a candidate, in the
/// record's effects transaction. The alert counts its hits, apart for whole answers and for
/// queries blocked before resolution, and keeps the time of the last hit, its deciding hop and the
/// first [`MAX_EXAMPLES`] records. Nothing is raised for a profile that is gone.
pub fn raise_in(
    alerts: &Alerts,
    tx: &rusqlite::Transaction<'_>,
    model: &Model,
    r: &Rec,
    c: &Comparison,
    ch: &mut Changes,
) -> anyhow::Result<()> {
    if !matches!(c.result, Finding::Pass | Finding::Candidate) {
        return Ok(());
    }
    let Some(profile) = r.profile.as_deref() else {
        return Ok(());
    };
    if !model.profiles.contains_key(profile) {
        return Ok(());
    }
    let key = alert_key(c.cause, profile, &c.bundle, &c.feed, &c.exception.id);
    let old: Option<serde_json::Value> = tx
        .query_row(
            "SELECT details_json FROM alerts WHERE dedupe_key = ?1",
            [&key],
            |row| row.get::<_, String>(0),
        )
        .optional()?
        .and_then(|s| serde_json::from_str(&s).ok());
    let counted = |field: &str| old.as_ref().and_then(|o| o[field].as_u64()).unwrap_or(0);
    let whole = c.result == Finding::Pass;
    let answers = counted("answers").saturating_add(u64::from(whole));
    let queries = counted("queries").saturating_add(u64::from(!whole));
    let mut examples = old
        .as_ref()
        .and_then(|o| o["examples"].as_array().cloned())
        .unwrap_or_default();
    if examples.len() < MAX_EXAMPLES {
        examples.push(json!({
            "record": record::record_id(&r.ts, &r.edge, &r.boot, r.seq),
            "at": r.ts, "name": r.qname, "qtype": r.qtype, "stage": c.stage, "value": c.value,
            "result": c.result,
        }));
    }
    // The block, why its exception isn't applied, the hop and the record are the latest hit's, which
    // a record that arrives late isn't.
    let shown = |s: &str| crate::util::sanitize_for_message(s, SHOWN);
    let mut latest = json!({
        "block": {"text": shown(&c.block.text), "line": c.block.line},
        "unsupported": c.unsupported,
        "hop": {"stage": c.stage, "value": c.value},
        "record": record::record_id(&r.ts, &r.edge, &r.boot, r.seq),
        "last_hit_at": r.ts,
    });
    if let Some(o) = old
        .as_ref()
        .filter(|o| o["last_hit_at"].as_str().is_some_and(|at| at > r.ts.as_str()))
    {
        for field in ["block", "unsupported", "hop", "record", "last_hit_at"] {
            latest[field] = o[field].clone();
        }
    }
    let (feed, bundle) = (names::feed(&c.feed), names::bundle(&c.bundle));
    let (title, severity) = match c.cause {
        Cause::AnswerPolicy => (
            format!("Feed {feed} in bundle {bundle} blocked the answer of a name it exempts"),
            Severity::Info,
        ),
        Cause::UnsupportedException if answers > 0 => (
            format!(
                "Feed {feed} in bundle {bundle} blocked an answer that its own exception {} allows",
                shown(&c.exception.text)
            ),
            Severity::Warning,
        ),
        Cause::UnsupportedException => (
            format!(
                "Feed {feed} in bundle {bundle} blocked a name that its own exception {} allows",
                shown(&c.exception.text)
            ),
            Severity::Info,
        ),
    };
    let details = json!({
        "cause": c.cause, "profile": profile, "bundle": c.bundle, "feed": c.feed,
        "exception": {"text": shown(&c.exception.text), "line": c.exception.line, "id": c.exception.id},
        "block": latest["block"], "unsupported": latest["unsupported"], "hop": latest["hop"],
        "record": latest["record"],
        "answers": answers, "queries": queries, "last_hit_at": latest["last_hit_at"], "examples": examples,
    });
    let spec = RaiseSpec::new("possible_overblock", severity, key, title, details)
        .bundle(c.bundle.clone())
        .feed(c.feed.clone())
        .seen_on_edge(&r.edge);
    alerts.raise_in(tx, &spec, ch)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use picket_api::logs::{BundleParts, BundleVersion, ColdShardVersion};

    use super::between_versions;

    fn parts(change: impl FnOnce(&mut BundleParts)) -> BundleVersion {
        let mut p = BundleParts {
            head: "new".into(),
            ..Default::default()
        };
        p.shards.insert("0".into(), "new".into());
        change(&mut p);
        BundleVersion::Parts(p)
    }

    /// A record is between two versions when any part it lists, or a retained version, isn't its
    /// head's: whichever kind of part, and for a cold shard either of the two it is moving between.
    #[test]
    fn a_record_between_two_versions_is_told_by_its_own_parts() {
        assert!(!between_versions(None));
        assert!(!between_versions(Some(&BundleVersion::Plain("new".into()))));
        assert!(!between_versions(Some(&parts(|_| {}))));
        let old = || "old".to_string();
        let moving = || ColdShardVersion::Moving([old(), "new".into()]);
        let changes: [fn(&mut BundleParts); 6] = [
            |p| drop(p.shards.insert("1".into(), "old".into())),
            |p| drop(p.ip_shards.insert("v4/1".into(), "old".into())),
            |p| drop(p.segments.insert("rich.json".into(), "old".into())),
            |p| {
                drop(
                    p.cold_shards
                        .insert("0".into(), ColdShardVersion::One("old".into())),
                )
            },
            |p| p.previous = Some(Box::new(BundleVersion::Plain("old".into()))),
            |p| p.transition.push("old".into()),
        ];
        assert!(between_versions(Some(&parts(|p| drop(
            p.cold_shards.insert("0".into(), moving())
        )))));
        for change in changes {
            assert!(between_versions(Some(&parts(change))));
        }
    }
}
