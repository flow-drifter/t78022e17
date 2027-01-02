//! Attribution by replay (core.md §6 steps 1–4), for each event a rule decided (a block, a
//! rewrite, or an allow by an allow bundle or exception) and each response-phase block.
//!
//! 1. The record's `versions` give each of its profile's allow and block bundles (as the
//!    profile stood in the record's published config) the heads its parts came from
//!    ([`super::replay::BundleAt`]); a version or feed run that is gone makes the attribution
//!    `unavailable` (raising `attribution_unavailable` once per edge and bundle version): never a
//!    replay against current entries, and no self-check.
//! 2. Every rule of every feed of those bundles as it stood at those runs is checked
//!    ([`super::replay`]): keys at each suffix, patterns, rich-rule conditions (`$client` against
//!    the record's client and device, `$ctag` against that device's tags, `$dnstype`), and for a
//!    response-phase block the CNAME chain, addresses and targets of the referenced answer, else
//!    its `response`, else the preview. Scope bundles and other profiles' bundles yield no matches.
//! 3. Every match is stored with its feed, original text, line, format and role: `decisive`,
//!    `also_matched` or `overridden` (by an exception or `$badfilter`). The attribution
//!    of a record whose answer core doesn't hold whole is `incomplete` ([`Rec::incomplete`]), and so
//!    is one with a rule whose text a damaged store lost.
//! 4. **Self-check** (#187): replay against what the edge logged, as the edge could evaluate it.
//!    - **The edge view:** a bundle the record lists in `cold_unchecked` ran without its cold
//!      part. Where replay's result there is a block by a key that could be cold (a plain block
//!      key, merged over every rule folding into it, of a member whose tier isn't `hot`: the
//!      compiler's placement), core probes the record's cold shards for it, as the cold check
//!      does: a hit drops that key's rules and the bundle is matched again; a miss leaves the
//!      key (hot: the edge had it); an unreadable shard leaves the record `unverified`.
//!      Mid-activation a key's hot shard and cold shard can come from different heads: its part
//!      is then decided at its hot shard's head (whose cold part a hot key isn't in), and the
//!      record's cold shards say only whether the edge's cold part has it (`cold_mixed` when it
//!      is in neither part the edge had). The logged bundle keeps its cold part for the deciding
//!      value when `reason.cold` says the edge read it. A listed bundle whose stored definition
//!      has no `cold` or `auto` member is `unverified` too (the evidence doesn't
//!      add up). What can't be told counts only where the ladder looked: a bundle at or before
//!      replay's decisive one, for the value the ladder used, so a later bundle never hides a
//!      mismatch.
//!    - **The checks,** in order, each a `mismatch` with its reason when it fails: the decisive
//!      step and bundle (`ladder`); the decision (`decision`: a hosts mapping is a rewrite only
//!      where the edge answers it with addresses, [`picket_rules::matcher::host_mapping_rewrites`],
//!      and always a block at step 5); the stage and deciding value (`stage`: a value the answer
//!      holds at several stages is replayed at each, with that stage's record type); the
//!      responsible rule (`key`): the logged key is replay's decisive key (the compiler's key,
//!      `Rule::fold`), or a proper suffix of it that a rule applying to subdomains holds at the
//!      same winning level (a parent the compile kept where it subsumed the child), the pattern's
//!      source for a pattern, and the address for an address; the key's tier against `reason.cold`
//!      (`cold`: a cold read must come from a cold key, a hot one from a hot key). A record without a
//!      logged key is `unverified` (`no_key`).
//!
//!    `self_check` is `ok`, `mismatch` (raising `attribution_mismatch`), `unverified` or
//!    `skipped` (the versions are gone, or a cap cut the replay), with `self_check_reason`;
//!    `attribution_self_checks{edge, result, reason}` counts them.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::net::IpAddr;
use std::sync::Arc;

use picket_api::edge_config::BlockResponseType;
use picket_api::logs::{BundleVersion, Decision, MatchKind, Reason, Stage, Versions};
use picket_rules::matcher::{
    MatchHow, MatchResult, Outcome, OverriddenBy, Role, RuleMatch, host_mapping_rewrites,
};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};

use super::cold::{self, Probe};
use super::overblock::{self, Comparison};
use super::record::Rec;
use super::replay::{
    self, BundleAt, CandKey, Candidates, ClientCtx, PublishedConfig, ReplayCaches, Unavailable, Value,
};
use crate::compiler::source::{Row, domain_key};
use crate::compiler::spec::Spec;
use crate::config::model::{BundlePurpose, Model, Tier};

/// What a batch's replay reads: core.db (read), the caches and the configuration model.
pub struct Env<'a> {
    pub c: &'a Connection,
    pub caches: &'a ReplayCaches,
    pub model: &'a Model,
}

impl Env<'_> {
    /// Whether a failed read of `feed` fails for good: its store is damaged, and the rebuild ends what
    /// older versions read. Another try would find no match at all. Any other failure is the moment's.
    fn lost(&self, feed: &str) -> bool {
        let reg = self.caches.entries.registry();
        reg.stores_of(feed).iter().any(|v| reg.is_damaged(v.dir))
    }
}

/// Attribution status (storage.md §3 `attribution.status`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Complete,
    Incomplete,
    Unavailable,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Status::Complete => "complete",
            Status::Incomplete => "incomplete",
            Status::Unavailable => "unavailable",
        }
    }
}

// Strongest first: `dedup_matches` keeps a rule's strongest match by this order.
/// What a rule that matched a value did.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum MatchRole {
    /// It decided the reply.
    Decisive,
    /// Trial checks: it would have blocked the value.
    WouldBlock,
    /// Trial checks: the exception that let the value through.
    LetThrough,
    /// It matched and didn't decide.
    AlsoMatched,
    /// Another rule cancelled it (`by`).
    Overridden,
}

impl MatchRole {
    pub fn as_str(self) -> &'static str {
        match self {
            MatchRole::Decisive => "decisive",
            MatchRole::WouldBlock => "would_block",
            MatchRole::LetThrough => "let_through",
            MatchRole::AlsoMatched => "also_matched",
            MatchRole::Overridden => "overridden",
        }
    }
}

/// One stored match.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct Match {
    /// The bundle whose feed holds the rule.
    pub bundle: String,
    pub feed: String,
    /// The rule as written in the feed.
    pub text: String,
    /// Its line in the feed (as first seen).
    pub line: Option<i64>,
    /// The feed's format as the replayed version read it (the run's, never today's definition);
    /// null when that run recorded none.
    pub format: Option<String>,
    pub role: MatchRole,
    /// What cancelled an `overridden` rule: `exception`, `badfilter` or `rewrite_exception`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub by: Option<String>,
    /// `dns` or `ip`.
    pub rule_type: String,
    /// The stage of the value it matched (`query`, `cname`, `answer_ip`, `svcb_hint`, `svcb`).
    pub stage: String,
    /// The value it matched (a name as log text, or an address).
    pub value: String,
    /// The `feed_entries` row.
    #[serde(default)]
    pub entry: i64,
}

/// One record's attribution (`attribution.matches_json` holds it whole).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct Attribution {
    pub matches: Vec<Match>,
    /// The ladder step and bundle replay found decisive, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decisive: Option<(u8, String)>,
    /// `ok`, `mismatch`, `unverified` or `skipped` (core.md §6 step 4; see the module docs).
    #[serde(default)]
    pub self_check: String,
    /// Why the self-check isn't `ok`: for `mismatch`, the check that failed (`ladder`,
    /// `decision`, `stage`, `key`, `cold`); for `unverified`, the evidence missing
    /// (`cold_unavailable`, `cold_listing`, `cold_bound`, `no_key`); for `skipped`,
    /// `unavailable` or `partial`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub self_check_reason: Option<String>,
    /// The versions or feed runs that are gone (status `unavailable`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unavailable: Vec<UnavailableView>,
    /// For a block: what a change to the deciding feed alone would have done
    /// ([`super::overblock`]). Empty where no such change applies.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub comparisons: Vec<Comparison>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct UnavailableView {
    pub bundle: String,
    pub head: String,
    pub reason: String,
}

impl From<&Unavailable> for UnavailableView {
    fn from(u: &Unavailable) -> Self {
        Self {
            bundle: u.bundle.clone(),
            head: u.head.clone(),
            reason: u.reason.clone(),
        }
    }
}

/// A failed self-check: (logged step, logged bundle, replayed step and bundle).
pub type Mismatch = (u8, Option<String>, Option<(u8, String)>);

/// What attributing one record did, beyond its stored row.
#[derive(Clone, Debug, Default)]
pub struct Effects {
    pub status: Option<Status>,
    pub attribution: Attribution,
    /// Versions gone: raise `attribution_unavailable` once per (edge, bundle, head).
    pub unavailable: Vec<Unavailable>,
    /// The published config is gone (`attribution_unavailable` keyed on it).
    pub config_gone: Option<String>,
    /// Self-check failed: the logged step and bundle, and what replay found.
    pub mismatch: Option<Mismatch>,
    /// `feed_hits{feed, role}` (one per feed and role per record).
    pub feed_hits: BTreeSet<(String, String)>,
    /// `bundle_key_hits`: (bundle, reversed key) of a block from a key of a cold-capable bundle.
    pub key_hit: Option<(String, String)>,
}

/// True when core attributes `r` (core.md §6): a block, rewrite or allow a rule decided (allow
/// bundle at step 2, block bundles at step 3, or an exception there: an allow the edge logs with
/// `reason.step` 3 and the exception's bundle), and each response-phase block (step 5).
pub fn wanted(r: &Rec) -> bool {
    let Some(reason) = r.reason.as_ref() else {
        return false;
    };
    if reason.bundle.is_none() {
        return false;
    }
    if matches!(
        reason.kind,
        MatchKind::TempAllow | MatchKind::Lookup | MatchKind::Forward | MatchKind::Local
    ) {
        return false;
    }
    match r.decision() {
        Some(Decision::Block) => matches!(reason.step, 3 | 5),
        Some(Decision::Rewrite) => reason.step == 3,
        Some(Decision::Allow) => matches!(reason.step, 2 | 3),
        _ => false,
    }
}

pub fn stage_str(s: Stage) -> &'static str {
    match s {
        Stage::Query => "query",
        Stage::Cname => "cname",
        Stage::AnswerIp => "answer_ip",
        Stage::SvcbHint => "svcb_hint",
        Stage::Svcb => "svcb",
    }
}

fn role_of(role: Role, decisive_here: bool) -> MatchRole {
    match role {
        Role::Decisive if decisive_here => MatchRole::Decisive,
        Role::Decisive | Role::AlsoMatched => MatchRole::AlsoMatched,
        Role::Overridden(_) => MatchRole::Overridden,
    }
}

/// What cancelled an overridden rule, as [`Match::by`] holds it.
fn overridden_by(role: Role) -> Option<String> {
    let Role::Overridden(by) = role else { return None };
    let by = match by {
        OverriddenBy::Exception => "exception",
        OverriddenBy::Badfilter => "badfilter",
        OverriddenBy::RewriteException => "rewrite_exception",
    };
    Some(by.into())
}

/// Turns one bundle's result into matches to store, each with its canonical value
/// ([`dedup_matches`]). A match's format is its feed's as the version replayed had it (#188,
/// [`replay::VersionInfo::formats`]): never the feed's current one, and none when that run
/// recorded none. `false` when a damaged store lost the text and line of some: these matches have none.
#[expect(
    clippy::too_many_arguments,
    reason = "one bundle result's context for the matches it stores"
)]
pub fn matches_of(
    env: &Env<'_>,
    bundle: &str,
    cands: &replay::Candidates,
    res: &MatchResult,
    stage: Stage,
    value: &Value,
    role: impl Fn(&RuleMatch) -> MatchRole,
    out: &mut Vec<(Value, Match)>,
) -> anyhow::Result<bool> {
    let canonical = value.canonical();
    let mut whole = true;
    for m in &res.matches {
        let Some(row) = cands.rows.get(m.rule) else {
            continue;
        };
        let (text, line) = match replay::raw_of(env.c, env.caches, row) {
            Err(_) if env.lost(&row.feed) => {
                whole = false;
                Default::default()
            }
            read => read?,
        };
        let stored = Match {
            bundle: bundle.to_string(),
            feed: row.feed.clone(),
            text,
            line,
            format: cands.formats.get(m.rule).cloned().flatten(),
            role: role(m),
            by: overridden_by(m.role),
            rule_type: row.rule.rule_type.as_str().to_string(),
            stage: stage_str(stage).to_string(),
            value: value.text(),
            entry: row.entry_id,
        };
        out.push((canonical.clone(), stored));
    }
    Ok(whole)
}

/// Keeps one match per rule, value and bundle, the one with the strongest role: a rule can match
/// a value at several stages. The decisive matches come first and the overridden ones last. A name
/// and an address with the same text are different values.
pub fn dedup_matches(mut matches: Vec<(Value, Match)>) -> Vec<Match> {
    matches.sort_by_key(|(_, m)| m.role);
    let mut seen: HashSet<(String, i64, Value)> = HashSet::new();
    matches
        .into_iter()
        .filter_map(|(v, m)| seen.insert((m.bundle.clone(), m.entry, v)).then_some(m))
        .collect()
}

/// The bundle a result decides for the ladder at `step` (rules.md §5): an allow bundle that
/// allows; a block bundle that blocks or rewrites (a response check ignores rewrites).
pub(super) fn decides(res: &MatchResult, step: u8) -> bool {
    match step {
        2 => matches!(res.outcome, Outcome::Allow),
        3 => matches!(
            res.outcome,
            Outcome::Block | Outcome::Rewrite(_) | Outcome::HostMapping(_)
        ),
        // A response check blocks on a hosts line's mapping too, as the edge does (AdGuard Home
        // treats hosts lines as block rules answered in its default mode, rules.md §3 hosts
        // lines); a `$dnsrewrite` there is ignored (rules.md §5).
        _ => matches!(res.outcome, Outcome::Block | Outcome::HostMapping(_)),
    }
}

/// Resolves the record's bundles in its profile's ladder order: allow bundles (step 2), then
/// block bundles (step 3), each with how the record's versions name it. The allow list is the
/// one the record's versions say a degraded transition's transitional runtime served
/// (`versions.transitional`, #153 §3.9, §6.8), else the config's; an allow bundle in union mode
/// is followed by its retained version (`BundleParts.previous`, asked when the bundle doesn't
/// allow), as the edge's ladder does. So is a block bundle whose retained version still blocks
/// (`BundleParts.previous_blocks`).
pub fn ladder(
    env: &Env<'_>,
    cfg: &PublishedConfig,
    profile: &str,
    versions: &Versions,
) -> anyhow::Result<Vec<(u8, BundleAt)>> {
    let Some(p) = cfg.profiles.get(profile) else {
        return Ok(Vec::new());
    };
    let allow = versions.transitional.get(profile).unwrap_or(&p.allow);
    let mut out: Vec<(u8, BundleAt)> = Vec::new();
    // A name listed twice is asked once (the record's list isn't validated as a config's is).
    let mut seen: BTreeSet<(u8, &str)> = BTreeSet::new();
    for (step, list) in [(2u8, allow), (3u8, &p.block)] {
        for b in list {
            let Some(v) = versions.bundles.get(b) else {
                continue;
            };
            if !seen.insert((step, b.as_str())) {
                continue;
            }
            let mut at = BundleAt::resolve(env.caches, env.c, b, v)?;
            let previous = at.previous.take();
            out.push((step, at));
            let asked = step == 2 || matches!(v, BundleVersion::Parts(p) if p.previous_blocks);
            if asked && let Some(prev) = previous {
                out.push((step, *prev));
            }
        }
    }
    Ok(out)
}

/// Attributes one record (see the module docs), reading cold parts through `cold` for the
/// self-check's edge view. `None` when it isn't attributed.
pub fn attribute(env: &Env<'_>, cold: &cold::Access<'_>, r: &Rec) -> anyhow::Result<Option<Effects>> {
    if !wanted(r) {
        return Ok(None);
    }
    let Some(reason) = r.reason.clone() else {
        return Ok(None);
    };
    let mut fx = Effects::default();
    let Some(versions) = replay::parse_versions(&r.versions_json) else {
        fx.status = Some(Status::Unavailable);
        fx.attribution.skip("unavailable");
        return Ok(Some(fx));
    };
    let cfg = env.caches.config(env.c, &r.edge, &versions.config)?;
    let Some(cfg) = cfg else {
        fx.status = Some(Status::Unavailable);
        fx.config_gone = Some(versions.config.clone());
        fx.attribution.skip("unavailable");
        fx.attribution.unavailable.push(UnavailableView {
            bundle: String::new(),
            head: versions.config.clone(),
            reason: "the published config is gone".into(),
        });
        return Ok(Some(fx));
    };
    let profile = r.profile.clone().unwrap_or_default();
    let bundles = ladder(env, &cfg, &profile, &versions)?;
    let gone: Vec<Unavailable> = bundles.iter().filter_map(|(_, b)| b.unavailable()).collect();
    if !gone.is_empty() {
        fx.status = Some(Status::Unavailable);
        fx.attribution.skip("unavailable");
        fx.attribution.unavailable = gone.iter().map(UnavailableView::from).collect();
        fx.unavailable = gone;
        return Ok(Some(fx));
    }
    let client = ClientCtx::of(r);
    let qtype = r.qtype_num();
    let response_phase = reason.step == 5;
    // The query name, and for a response-phase block the answer's values.
    let values = r.checked_values(response_phase);
    // The deciding value of a response-phase block.
    let deciding = reason.value.as_deref();
    let mut partial = false;
    // The candidate LRU's version key: the record's version set (its BLAKE3; the text itself for
    // a partition without one).
    let vkey = if r.versions_blake3.is_empty() {
        blake3::hash(r.versions_json.as_bytes()).to_hex().to_string()
    } else {
        r.versions_blake3.clone()
    };
    // Results per (bundle index, value index).
    let mut results: BTreeMap<(usize, usize), (Arc<Candidates>, MatchResult)> = BTreeMap::new();
    for (bi, (_, at)) in bundles.iter().enumerate() {
        for (vi, (_, v, vt)) in values.iter().enumerate() {
            let key = CandKey {
                versions: vkey.clone(),
                value: v.clone(),
                qtype,
                profile: profile.clone(),
                bundle: at.bundle.clone(),
                retained: at.retained,
            };
            let cands = replay::candidates(env.c, env.caches, at, key)?;
            partial |= cands.partial;
            if client.undetermined(&cands) {
                fx.status = Some(Status::Unavailable);
                fx.attribution.skip("unavailable");
                fx.attribution.unavailable.push(UnavailableView {
                    bundle: at.bundle.clone(),
                    head: at.head_id().unwrap_or_default().to_owned(),
                    reason: "a rule turns on the client's $client name, which the record doesn't keep".into(),
                });
                return Ok(Some(fx));
            }
            let res = client.eval(&cands, v, *vt);
            results.insert((bi, vi), (cands, res));
        }
    }
    let query_vi = values.iter().position(|(s, _, _)| *s == Stage::Query);
    // The edge view (see the module docs): the results as the edge could have them, for the
    // ladder; the stored matches stay the full view's, so a cold rule the edge couldn't read
    // still shows (`also_matched`), except where the edge view decided.
    let mut edge = results.clone();
    // Why the edge's result can't be told, per (bundle, value; `None`: every value).
    let mut unknown: Vec<(usize, Option<usize>, &'static str)> = Vec::new();
    let listed: Vec<&str> = r
        .cold_unchecked
        .iter()
        .take(MAX_LISTED)
        .map(String::as_str)
        .collect();
    // The deciding value where the edge logged it: it can be there at another stage too.
    let deciding_vi = if response_phase {
        deciding.and_then(|d| {
            values
                .iter()
                .position(|(s, v, _)| *s == reason.stage && v.is_logged_as(d))
        })
    } else {
        query_vi
    };
    let cold_read = reason.cold == Some(true);
    for (bi, (step, at)) in bundles.iter().enumerate() {
        if *step != 3 || !listed.contains(&at.bundle.as_str()) {
            continue;
        }
        if !at.spec().is_some_and(may_have_cold) {
            unknown.push((bi, None, "cold_listing"));
            continue;
        }
        for (vi, (_, v, vt)) in values.iter().enumerate() {
            if cold_read && reason.bundle.as_deref() == Some(at.bundle.as_str()) && Some(vi) == deciding_vi {
                continue;
            }
            let Some(entry) = edge.get_mut(&(bi, vi)) else {
                continue;
            };
            let view = View {
                env,
                cold,
                versions: &versions,
                at,
            };
            if let Some(why) = view.edge_view_with_qtype(v, &client, *vt, entry)? {
                unknown.push((bi, Some(vi), why));
            }
        }
    }
    let results_full = results;
    let results = edge;
    // The ladder: the first allow bundle that allows, else the first block bundle that blocks or
    // rewrites, on the query name; for a response-phase block, the first block bundle that
    // blocks the deciding value (after the allow bundles let it through).
    let mut decisive: Option<(usize, usize, u8)> = None;
    // The value the ladder decides on: the query name, or a response-phase block's deciding value.
    let ladder_vi = if response_phase {
        deciding_vi.or_else(|| {
            values.iter().enumerate().position(|(vi, (s, _, _))| {
                *s != Stage::Query
                    && bundles.iter().enumerate().any(|(bi, (st, _))| {
                        *st == 3 && results.get(&(bi, vi)).is_some_and(|x| decides(&x.1, 5))
                    })
            })
        })
    } else {
        query_vi
    };
    if response_phase {
        if let Some(vi) = ladder_vi {
            let allowed = bundles
                .iter()
                .enumerate()
                .any(|(bi, (st, _))| *st == 2 && results.get(&(bi, vi)).is_some_and(|x| decides(&x.1, 2)));
            if !allowed {
                decisive = bundles
                    .iter()
                    .enumerate()
                    .find(|(bi, (st, _))| {
                        *st == 3 && results.get(&(*bi, vi)).is_some_and(|x| decides(&x.1, 5))
                    })
                    .map(|(bi, _)| (bi, vi, 5));
            }
        }
    } else if let Some(vi) = ladder_vi {
        decisive = bundles
            .iter()
            .enumerate()
            .find(|(bi, (st, _))| results.get(&(*bi, vi)).is_some_and(|x| decides(&x.1, *st)))
            .map(|(bi, (st, _))| (bi, vi, *st));
        // Nothing decided: a block bundle whose winning rule is an exception let the name through
        // (rules.md §5 step 3; core.md §6 "an allow by … an exception"): the first such bundle
        // is decisive, as the edge logs it.
        if decisive.is_none() {
            decisive = bundles
                .iter()
                .enumerate()
                .find(|(bi, (st, _))| {
                    *st == 3
                        && results
                            .get(&(*bi, vi))
                            .is_some_and(|x| matches!(x.1.outcome, Outcome::Exception))
                })
                .map(|(bi, _)| (bi, vi, 3));
        }
    }
    let null_ip = cfg
        .profiles
        .get(&profile)
        .is_some_and(|p| p.block_response.kind == BlockResponseType::NullIp);
    let checks = Checks {
        env,
        cold,
        versions: &versions,
        r,
        reason: &reason,
        bundles: &bundles,
        values: &values,
        results: &results,
        deciding,
        qtype,
        null_ip,
    };
    // While a block bundle keeps the version it ran, both can block the value: the edge asks what the kept
    // one has in memory before it reads the drive for the other. The one that the record agrees with decided.
    let kept = decisive
        .map(|(bi, vi, step)| (bi.saturating_add(1), vi, step))
        .filter(|(bi, _, step)| *step != 2 && bundles.get(*bi).is_some_and(|(_, at)| at.retained));
    // A block of the kept one always stands above a host mapping of the other.
    let outcome =
        |at: Option<(usize, usize, u8)>| at.and_then(|(bi, vi, _)| Some(&results.get(&(bi, vi))?.1.outcome));
    let over_mapping = matches!(
        (outcome(decisive), outcome(kept)),
        (Some(Outcome::HostMapping(_)), Some(Outcome::Block))
    );
    if kept.is_some()
        && (over_mapping || (checks.run(decisive)? != Verdict::Ok && checks.run(kept)? == Verdict::Ok))
    {
        decisive = kept;
    }
    let mut matches = Vec::new();
    let mut whole = true;
    for ((bi, vi), full) in &results_full {
        let (_, at) = &bundles[*bi];
        let (stage, v, _) = &values[*vi];
        let here = decisive.is_some_and(|(b, x, _)| b == *bi && x == *vi);
        let (cands, res) = if here {
            results.get(&(*bi, *vi)).unwrap_or(full)
        } else {
            full
        };
        whole &= matches_of(
            env,
            &at.bundle,
            cands,
            res,
            *stage,
            v,
            |m| role_of(m.role, here),
            &mut matches,
        )?;
    }
    let matches = dedup_matches(matches);
    let replayed = decisive.map(|(bi, _, st)| (st, bundles[bi].1.bundle.clone()));
    // What the edge view couldn't tell matters only where the ladder looked: a bundle at or before
    // the decisive one (every bundle when none decided), for the value the ladder used.
    let unverified = unknown
        .iter()
        .find(|(bi, vi, _)| {
            decisive.is_none_or(|(d, _, _)| *bi <= d) && vi.is_none_or(|v| Some(v) == ladder_vi)
        })
        .map(|(_, _, why)| *why);
    // Self-check (step 4, see the module docs). A replay cut by a cap (`partial`: rules it
    // couldn't read) may miss the decisive rule, so it is `incomplete` and skips the self-check
    // rather than raise a mismatch only a person could clear (README §2 Bounded).
    let verdict = if partial {
        Verdict::Skipped("partial")
    } else if let Some(why) = unverified {
        Verdict::Unverified(why)
    } else {
        checks.run(decisive)?
    };
    let compared = overblock::compare(&overblock::Replayed {
        env,
        r,
        client: &client,
        versions: &versions,
        bundles: &bundles,
        values: &values,
        results: &results,
        full: &results_full,
        decisive,
        reproduced: verdict == Verdict::Ok,
        checks_after_allow: cfg
            .profiles
            .get(&profile)
            .is_some_and(|p| p.response_checks.apply(true)),
    });
    fx.attribution.comparisons = match compared {
        // The matches still say what blocked the query.
        Err(_) if matches.iter().any(|m| env.lost(&m.feed)) => {
            whole = false;
            Vec::new()
        }
        compared => compared?,
    };
    let (result, why) = verdict.parts();
    fx.attribution.self_check = result.into();
    fx.attribution.self_check_reason = why.map(str::to_string);
    if matches!(verdict, Verdict::Mismatch(_)) {
        fx.mismatch = Some((reason.step, reason.bundle.clone(), replayed.clone()));
    }
    fx.attribution.decisive = replayed;
    for m in &matches {
        if matches!(m.role, MatchRole::Decisive | MatchRole::AlsoMatched) {
            fx.feed_hits.insert((m.feed.clone(), m.role.as_str().to_string()));
        }
    }
    // `last_hit_at` goes to the compiled key the edge matched (the logged `reason.key`), in a
    // block bundle with hot/cold tiering (core.md §6 step 3; bundles.md §2 Tiering).
    if r.decision() == Some(Decision::Block)
        && matches!(reason.kind, MatchKind::Exact | MatchKind::Subs)
        && let (Some(b), Some(k)) = (reason.bundle.as_ref(), reason.key.as_ref())
        && env.model.bundles.get(b).is_some_and(|d| d.cold_capable())
        && let Some(Value::Name(labels)) = Value::name_from_log(k)
    {
        let rev: Vec<String> = labels
            .iter()
            .rev()
            .map(|l| String::from_utf8_lossy(l).into_owned())
            .collect();
        fx.key_hit = Some((b.clone(), rev.join(".")));
    }
    fx.attribution.matches = matches;
    fx.status = Some(if r.incomplete() || partial || !whole {
        Status::Incomplete
    } else {
        Status::Complete
    });
    Ok(Some(fx))
}

// Self-check (#187) ------------------------------------------------------------------------------

/// Listed bundles (`cold_unchecked`) one record's edge view reads (README §2 Bounded; a profile
/// lists far fewer block bundles).
const MAX_LISTED: usize = 64;

/// Cold keys one value's edge view drops in one bundle before it gives up (`cold_bound`): each
/// is a block the edge couldn't read, and a name has few keys that could block it.
const MAX_COLD_DROPS: usize = 8;

impl Attribution {
    fn skip(&mut self, why: &str) {
        self.self_check = "skipped".into();
        self.self_check_reason = Some(why.into());
    }
}

/// The self-check's result and why (see the module docs).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Verdict {
    Ok,
    Mismatch(&'static str),
    Unverified(&'static str),
    Skipped(&'static str),
}

impl Verdict {
    fn parts(self) -> (&'static str, Option<&'static str>) {
        match self {
            Verdict::Ok => ("ok", None),
            Verdict::Mismatch(w) => ("mismatch", Some(w)),
            Verdict::Unverified(w) => ("unverified", Some(w)),
            Verdict::Skipped(w) => ("skipped", Some(w)),
        }
    }
}

/// A block bundle whose stored definition can place keys in a cold part: a member whose tier
/// isn't `hot` (whether `auto` keys go cold depends on `hot_max_mib`, which the
/// stored definition doesn't keep).
pub(crate) fn may_have_cold(spec: &Spec) -> bool {
    spec.purpose == BundlePurpose::Block && spec.members.iter().any(|m| m.tier != Tier::Hot)
}

/// The compiled key a rule folds into (`Rule::fold`: the reversed name), if it has one.
fn folded_key(row: &Row) -> Option<String> {
    row.rule.fold().map(|f| f.key)
}

/// A compiled key a value matched: its reversed form and how many of the value's labels it
/// spans (from the right).
struct KeyAt {
    key: String,
    labels: usize,
    /// Which of the candidates' versions the rule was read at ([`Candidates::versions`]).
    version: usize,
}

/// The compiled key of replay's decisive rule, when a key decided (not a pattern or an IP range).
fn decisive_key(cands: &Candidates, res: &MatchResult) -> Option<KeyAt> {
    res.decisive().find_map(|m| match m.how {
        MatchHow::Key { labels, .. } => Some(KeyAt {
            key: folded_key(cands.rows.get(m.rule)?)?,
            labels: usize::from(labels),
            version: cands.versions.get(m.rule).copied().unwrap_or(0),
        }),
        _ => None,
    })
}

/// The version at which a block of `key` matched and wasn't cancelled: the hot shard's when one did
/// there, since the edge asks its hot part first. An exception there, of the version before, blocked nothing.
fn matched_version(at: &BundleAt, cands: &Candidates, res: &MatchResult, key: &str) -> usize {
    let hot = at.key_heads(key).map(|(h, _)| h.head_id.as_str());
    res.matches
        .iter()
        .filter(|m| !matches!(m.role, Role::Overridden(_)))
        .filter(|m| m.level.is_some_and(|l| !l.is_allow()))
        .filter(|m| cands.rows.get(m.rule).and_then(folded_key).as_deref() == Some(key))
        .filter_map(|m| cands.versions.get(m.rule).copied())
        .min_by_key(|n| cands.heads.get(*n).map(String::as_str) != hot)
        .unwrap_or(0)
}

/// A compiled key's labels, most specific first (`org.example.ads` → `ads`, `example`, `org`).
fn key_labels(key: &str) -> Vec<Vec<u8>> {
    key.rsplit('.')
        .map(|l| l.as_bytes().to_ascii_lowercase())
        .collect()
}

fn same_labels(a: &[Vec<u8>], b: &[Vec<u8>]) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|(x, y)| x.eq_ignore_ascii_case(y))
}

/// True when `short` is a proper suffix (an ancestor) of `long`.
fn proper_suffix(short: &[Vec<u8>], long: &[Vec<u8>]) -> bool {
    short.len() < long.len() && same_labels(short, &long[long.len() - short.len()..])
}

/// A compiled key's tier on the edge, as far as core can tell.
enum KeyTier {
    Hot,
    Cold,
    /// Not in the bundle: a `cold`-tier key the compile subsumed under an ancestor (bundles.md
    /// §2), which holds its effect, hot or cold. The edge's hot part doesn't have it.
    Subsumed,
    /// It can't be told: `cold_unavailable` (the shards that would tell can't be read, or an
    /// `auto` key is in neither part where a cold ancestor applies: hot, or
    /// subsumed under it), or `cold_mixed` (mid-activation, a key cold at its hot shard's head
    /// that the record's cold shards don't hold: in neither part the edge had).
    Unknown(&'static str),
}

const UNAVAILABLE: KeyTier = KeyTier::Unknown("cold_unavailable");

/// One bundle of a record, for the edge view and the tier check.
struct View<'a> {
    env: &'a Env<'a>,
    cold: &'a cold::Access<'a>,
    versions: &'a Versions,
    at: &'a BundleAt,
}

impl View<'_> {
    /// Where the edge put `key` (a key the value matched), at the record's version: hot unless it
    /// may be cold (the candidate rules standing there merge into a plain block, and the hottest
    /// tier of their members isn't `hot`, as the compiler places it), then the cold shards
    /// decide. A key they don't hold, of a version with a cold part, is subsumed when its tier is
    /// `cold` (such a key is never hot); an `auto` one is hot unless a cold
    /// ancestor applies to the value, which leaves it unknown.
    ///
    /// Mid-activation (#187) the key's hot shard and its cold shard can come from different
    /// heads (a key the new head promoted or demoted): its part is decided at its hot shard's
    /// head (its tiers, and whether that head's own cold part holds it), and the record's cold
    /// shards only say whether the edge's cold part has it.
    fn key_tier(&self, cands: &Candidates, v: &Value, key: &KeyAt) -> anyhow::Result<KeyTier> {
        let Some((hot, colds)) = self.at.key_heads(&key.key) else {
            return Ok(UNAVAILABLE);
        };
        let at_key: Vec<Row> = cands
            .rows
            .iter()
            .zip(&cands.versions)
            .filter(|(r, n)| **n == key.version && domain_key(&r.rule).as_deref() == Some(key.key.as_str()))
            .map(|(r, _)| r.clone())
            .collect();
        // A rule of another version than the hot shard's came with the cold part.
        let from_cold = cands.heads.get(key.version).is_some_and(|h| *h != hot.head_id);
        let (hottest, _) = self.env.caches.placed(self.env.c, hot, &key.key, &at_key)?;
        if hottest == Tier::Hot && !from_cold {
            return Ok(KeyTier::Hot);
        }
        let Some(record) = self.at.entry_in(self.versions) else {
            return Ok(UNAVAILABLE);
        };
        let labels = cold::value_labels(v);
        let Some(start) = labels.len().checked_sub(key.labels) else {
            return Ok(UNAVAILABLE);
        };
        let mixed = colds.iter().any(|c| c.head_id != hot.head_id);
        let at_hot = BundleVersion::Plain(hot.head_id.clone());
        // The head whose cold part tells the key's part: the record's, or mid-activation the hot
        // shard's head.
        let own = if mixed { &at_hot } else { record };
        let probe = |version: &BundleVersion, starts: std::ops::Range<usize>| {
            cold::probe_suffixes(self.env, self.cold, &self.at.bundle, version, &labels, starts)
        };
        let key_only = start..start.saturating_add(1);
        // A key not in the hot part at its head, mid-activation: the edge's cold part (the
        // record's cold shards) decides whether the edge had it at all.
        let edge_cold = |otherwise: KeyTier| -> anyhow::Result<KeyTier> {
            Ok(match probe(record, key_only.clone())? {
                Probe::Hit(_) => KeyTier::Cold,
                Probe::Unavailable => UNAVAILABLE,
                Probe::Miss | Probe::NoColdPart => otherwise,
            })
        };
        if from_cold {
            return edge_cold(KeyTier::Unknown("cold_mixed"));
        }
        Ok(match probe(own, key_only.clone())? {
            Probe::NoColdPart => KeyTier::Hot,
            Probe::Unavailable => UNAVAILABLE,
            Probe::Hit(_) if !mixed => KeyTier::Cold,
            Probe::Hit(_) => edge_cold(KeyTier::Unknown("cold_mixed"))?,
            Probe::Miss if hottest == Tier::Cold && !mixed => KeyTier::Subsumed,
            Probe::Miss if hottest == Tier::Cold => edge_cold(KeyTier::Subsumed)?,
            Probe::Miss => match probe(own, start.saturating_add(1)..labels.len())? {
                Probe::Miss | Probe::NoColdPart => KeyTier::Hot,
                Probe::Hit(_) | Probe::Unavailable => UNAVAILABLE,
            },
        })
    }

    /// Turns one listed bundle's result for a value, checked with record type `vt`, into the
    /// edge's: while a cold key blocks it, that key's rules go and the bundle is matched again.
    /// `Some(reason)` when the edge's result can't be told.
    fn edge_view_with_qtype(
        &self,
        v: &Value,
        client: &ClientCtx,
        vt: u16,
        entry: &mut (Arc<Candidates>, MatchResult),
    ) -> anyhow::Result<Option<&'static str>> {
        for _ in 0..MAX_COLD_DROPS {
            let (cands, res) = &*entry;
            // Only a plain block key goes cold, so only a block can come from one.
            if !matches!(res.outcome, Outcome::Block) {
                return Ok(None);
            }
            let Some(key) = decisive_key(cands, res) else {
                return Ok(None);
            };
            match self.key_tier(cands, v, &key)? {
                KeyTier::Hot => return Ok(None),
                KeyTier::Unknown(why) => return Ok(Some(why)),
                KeyTier::Cold | KeyTier::Subsumed => {
                    let purpose = self.at.purpose().unwrap_or(BundlePurpose::Block);
                    let rest = cands.without(self.env.caches, purpose, |row| {
                        folded_key(row).as_deref() == Some(key.key.as_str())
                    });
                    let res = client.eval(&rest, v, vt);
                    *entry = (Arc::new(rest), res);
                }
            }
        }
        Ok(Some("cold_bound"))
    }
}

/// Applies attribution's `cold_unchecked` edge view to one bundle's replay result
/// (`View::edge_view_with_qtype`, #187), returning `Ok(None)` when determined or `Ok(Some(why))`
/// when cold placement can't be told.
#[expect(
    clippy::too_many_arguments,
    reason = "mirrors View::edge_view_with_qtype inputs across modules"
)]
pub(crate) fn edge_view_for_bundle(
    env: &Env<'_>,
    cold: &cold::Access<'_>,
    versions: &Versions,
    at: &BundleAt,
    val: &Value,
    client: &ClientCtx,
    vt: u16,
    entry: &mut (Arc<Candidates>, MatchResult),
) -> anyhow::Result<Option<&'static str>> {
    View {
        env,
        cold,
        versions,
        at,
    }
    .edge_view_with_qtype(val, client, vt, entry)
}

/// The decision a bundle's result makes at `step`, as the edge logs it.
fn replayed_decision(step: u8, outcome: &Outcome, qtype: u16, null_ip: bool) -> Option<Decision> {
    match (step, outcome) {
        (2, Outcome::Allow) => Some(Decision::Allow),
        (5, Outcome::Block | Outcome::HostMapping(_)) => Some(Decision::Block),
        (3, Outcome::Block) => Some(Decision::Block),
        (3, Outcome::Rewrite(_)) => Some(Decision::Rewrite),
        (3, Outcome::HostMapping(ips)) => Some(if host_mapping_rewrites(qtype, ips, null_ip) {
            Decision::Rewrite
        } else {
            Decision::Block
        }),
        (3, Outcome::Exception) => Some(Decision::Allow),
        _ => None,
    }
}

/// The responsible-rule check (see the module docs): `None` when the record logged no key.
fn key_agrees(logged: Option<&str>, v: &Value, cands: &Candidates, res: &MatchResult) -> Option<bool> {
    let logged = logged?;
    let logged_labels = match Value::name_from_log(logged) {
        Some(Value::Name(l)) => Some(l),
        _ => None,
    };
    let logged_ip = logged.parse::<IpAddr>().ok().map(picket_rules::ip::canonical_ip);
    // A rule applying to subdomains, matched at `level`, holding the logged key.
    let parent_holds = |level| {
        res.matches.iter().any(|m| {
            matches!(m.role, Role::Decisive | Role::AlsoMatched)
                && matches!(m.how, MatchHow::Key { at_name: false, .. })
                && m.level == level
                && cands
                    .rows
                    .get(m.rule)
                    .and_then(folded_key)
                    .zip(logged_labels.as_ref())
                    .is_some_and(|(k, l)| same_labels(&key_labels(&k), l))
        })
    };
    Some(res.decisive().any(|m| {
        let Some(row) = cands.rows.get(m.rule) else {
            return false;
        };
        match (m.how, v) {
            (MatchHow::Pattern, _) if row.rule.key == logged => true,
            // The edge blocks a listed address without a look at the patterns, also where one with
            // `$important` or a condition ranks above it.
            (MatchHow::Pattern, Value::Ip(ip)) => {
                ip.is_ipv4()
                    && logged_ip == Some(picket_rules::ip::canonical_ip(*ip))
                    && m.level.is_some_and(|l| !l.is_allow())
                    && res.matches.iter().any(|m| {
                        matches!(m.role, Role::Decisive | Role::AlsoMatched)
                            && m.how == MatchHow::IpRange
                            && m.level == Some(picket_rules::flags::Level::Block)
                    })
            }
            (MatchHow::Pattern, Value::Name(_)) => false,
            // An address hit logs the address, whatever rule decided (but a pattern).
            (_, Value::Ip(ip)) => logged_ip == Some(picket_rules::ip::canonical_ip(*ip)),
            (MatchHow::Key { .. }, Value::Name(_)) => {
                let (Some(key), Some(l)) = (folded_key(row), logged_labels.as_ref()) else {
                    return false;
                };
                let key = key_labels(&key);
                same_labels(&key, l) || (proper_suffix(l, &key) && parent_holds(m.level))
            }
            (MatchHow::IpRange, Value::Name(_)) => false,
        }
    }))
}

/// One record's checks after the ladder (see the module docs).
struct Checks<'a> {
    env: &'a Env<'a>,
    cold: &'a cold::Access<'a>,
    versions: &'a Versions,
    r: &'a Rec,
    reason: &'a Reason,
    bundles: &'a [(u8, BundleAt)],
    values: &'a [(Stage, Value, u16)],
    results: &'a BTreeMap<(usize, usize), (Arc<Candidates>, MatchResult)>,
    deciding: Option<&'a str>,
    qtype: u16,
    null_ip: bool,
}

impl Checks<'_> {
    fn run(&self, decisive: Option<(usize, usize, u8)>) -> anyhow::Result<Verdict> {
        let reason = self.reason;
        // The ladder: the decisive step and bundle.
        let Some((bi, vi, step)) = decisive else {
            return Ok(Verdict::Mismatch("ladder"));
        };
        let at = &self.bundles[bi].1;
        if step != reason.step || reason.bundle.as_deref() != Some(at.bundle.as_str()) {
            return Ok(Verdict::Mismatch("ladder"));
        }
        let (Some((cands, res)), Some((stage, v, _))) = (self.results.get(&(bi, vi)), self.values.get(vi))
        else {
            return Ok(Verdict::Mismatch("ladder"));
        };
        // The decision.
        if replayed_decision(step, &res.outcome, self.qtype, self.null_ip) != self.r.decision() {
            return Ok(Verdict::Mismatch("decision"));
        }
        // The stage, and at step 5 the deciding value.
        if *stage != reason.stage || (step == 5 && self.deciding.is_some_and(|d| !v.is_logged_as(d))) {
            return Ok(Verdict::Mismatch("stage"));
        }
        // The responsible rule.
        match key_agrees(reason.key.as_deref(), v, cands, res) {
            None => return Ok(Verdict::Unverified("no_key")),
            Some(false) => return Ok(Verdict::Mismatch("key")),
            Some(true) => {}
        }
        // The key's tier against `reason.cold`. For a name, the logged key (replay's, or the
        // parent the compile kept); for an address, replay's decisive key.
        let cold_read = reason.cold == Some(true);
        if !matches!(res.outcome, Outcome::Block) {
            return Ok(if cold_read {
                Verdict::Mismatch("cold")
            } else {
                Verdict::Ok
            });
        }
        let key = match (v, reason.key.as_deref().and_then(Value::name_from_log)) {
            (Value::Name(_), Some(Value::Name(l))) => {
                let labels: Vec<_> = l.iter().rev().map(|x| String::from_utf8_lossy(x)).collect();
                let key = labels.join(".").to_ascii_lowercase();
                Some(KeyAt {
                    version: matched_version(at, cands, res, &key),
                    key,
                    labels: l.len(),
                })
            }
            (Value::Ip(_), _) => decisive_key(cands, res),
            _ => None,
        };
        let Some(key) =
            key.filter(|_| matches!(reason.kind, MatchKind::Exact | MatchKind::Subs | MatchKind::Ip))
        else {
            // A pattern, a rich rule or an IP range: always hot.
            return Ok(if cold_read {
                Verdict::Mismatch("cold")
            } else {
                Verdict::Ok
            });
        };
        let view = View {
            env: self.env,
            cold: self.cold,
            versions: self.versions,
            at,
        };
        let tier = if cold_read || at.spec().is_some_and(may_have_cold) {
            view.key_tier(cands, v, &key)?
        } else {
            KeyTier::Hot
        };
        Ok(match (cold_read, tier) {
            (true, KeyTier::Cold) | (false, KeyTier::Hot) => Verdict::Ok,
            (_, KeyTier::Unknown(why)) => Verdict::Unverified(why),
            _ => Verdict::Mismatch("cold"),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use picket_api::logs::Reason;

    fn rec(decision: &str, step: u8, bundle: Option<&str>, kind: MatchKind) -> Rec {
        Rec {
            decision: decision.into(),
            reason: Some(Reason {
                step,
                bundle: bundle.map(str::to_string),
                kind,
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    /// Otherwise a block logged with a parent's key would pass for one by the name's own.
    #[test]
    fn labels_are_the_same_only_at_the_same_length() {
        let (name, upper) = (key_labels("example.ads.x"), key_labels("Example.ADS.x"));
        assert!(same_labels(&name, &upper));
        assert!(!same_labels(&name, &name[..2]) && !same_labels(&name[..2], &name));
        assert!(!same_labels(&name, &key_labels("example.ads.y")));
    }

    /// A rule keeps one match per value, the strongest; the name `1.2.3.4` and the address are two
    /// values.
    #[test]
    fn matches_are_kept_once_per_typed_value() {
        let name = Value::name_from_log("1.2.3.4").unwrap();
        let ip = Value::Ip("1.2.3.4".parse().unwrap());
        let m = |v: &Value, stage: &str, role: MatchRole| {
            let stored = Match {
                bundle: "b".into(),
                feed: "f".into(),
                text: "||3.4^".into(),
                line: None,
                format: None,
                role,
                by: None,
                rule_type: "dns".into(),
                stage: stage.into(),
                value: v.text(),
                entry: 1,
            };
            (v.clone(), stored)
        };
        let kept: Vec<(String, MatchRole)> = dedup_matches(vec![
            m(&name, "query", MatchRole::Overridden),
            m(&name, "cname", MatchRole::AlsoMatched),
            m(&ip, "answer_ip", MatchRole::AlsoMatched),
            m(&name, "svcb", MatchRole::Decisive),
            m(&ip, "svcb_hint", MatchRole::AlsoMatched),
        ])
        .into_iter()
        .map(|m| (m.stage, m.role))
        .collect();
        assert_eq!(
            kept,
            [
                ("svcb".to_string(), MatchRole::Decisive),
                ("answer_ip".to_string(), MatchRole::AlsoMatched)
            ]
        );
    }

    #[test]
    fn which_events_are_attributed() {
        assert!(wanted(&rec("block", 3, Some("b"), MatchKind::Subs)));
        assert!(wanted(&rec("block", 5, Some("b"), MatchKind::Ip)));
        assert!(wanted(&rec("rewrite", 3, Some("b"), MatchKind::Rich)));
        assert!(wanted(&rec("allow", 2, Some("a"), MatchKind::Exact)));
        assert!(!wanted(&rec("block", 4, None, MatchKind::Lookup)));
        assert!(!wanted(&rec("allow", 1, None, MatchKind::TempAllow)));
        assert!(!wanted(&rec("allow", 6, None, MatchKind::Exact)));
        assert!(!wanted(&Rec {
            decision: "allow".into(),
            ..Default::default()
        }));
    }
}
