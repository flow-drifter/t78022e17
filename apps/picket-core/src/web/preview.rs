//! Offline query previews. This module has no DNS, lookup, firewall, log-writer or edge client.
//! Retained policies use replay's compiled inputs, including pattern admission (decision 0110).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;
use std::rc::Rc;

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use picket_api::edge_config::{BlockResponseType, EdgeConfig, LookupTiming, Profile, ZoneFallback};
use picket_api::logs::Refusal;
use picket_api::unifi::{Assignment, AssignmentLease, Source};
use picket_rules::matcher::{BundleMatcher, MatchResult, Outcome, OverriddenBy, Role, host_mapping_rewrites};
use picket_rules::rewrite::{RewriteAnswer, RewriteValue};
use rusqlite::{Connection, OptionalExtension};

use super::error::{ApiError, ApiJson, ApiResult};
use crate::compiler::compile::LeftOutRules;
use crate::compiler::source::{LocalByFeed, OrderKey, PreviewSpecials, Row, View, cuts, reference_matcher};
use crate::compiler::spec::{self, Spec};
use crate::config::Model;
use crate::logs::{protection, replay};
use crate::state::SharedState;
use picket_rules::exclusion::is_local_exception;

const MAX_RECORDS: usize = 64;
const MAX_SAMPLE_BYTES: usize = 16 * 1024;
const MAX_RULES: usize = 4096;
const PAST_WORK: &str = "Proposed rule inputs are incomplete at the cumulative 4096-entry work bound";

mod types;
pub(super) use types::PreviewResponse;
use types::*;
pub use types::{Preview, PreviewBody};

pub(super) fn name(text: &str) -> ApiResult<picket_wire::QName> {
    if text.is_empty()
        || text.strip_suffix('.').unwrap_or(text).len() > 253
        || text.chars().any(char::is_control)
    {
        return Err(ApiError::bad_request("name: a DNS name of at most 253 bytes"));
    }
    picket_wire::QName::from_text(text).map_err(|e| ApiError::bad_request(format!("name: {e}")))
}

pub(super) fn qtype(text: &str) -> ApiResult<u16> {
    picket_wire::types::rtype_from_text(text)
        .filter(|t| *t != 0)
        .ok_or_else(|| ApiError::bad_request("qtype: a DNS record type"))
}

/// The type of a question an edge evaluates policy for.
pub(super) fn question_type(text: &str) -> ApiResult<u16> {
    let qt = qtype(text)?;
    if qt == 41 || (128..=254).contains(&qt) {
        return Err(ApiError::bad_request(
            "qtype: meta query types are not previewed; the edge answers NOTIMP before policy evaluation",
        ));
    }
    Ok(qt)
}

/// The order in which an edge asks a profile's bundles about a value: the first allow bundle that
/// allows it, then the first block bundle that blocks or rewrites it. A block bundle's exception only
/// cancels blocks of its own feed: the next bundles are still asked, and the first such exception is
/// what is left when none of them decides. `decide` gives a bundle's outcome, and what to return with
/// it.
pub(super) fn ladder<'p, D, E>(
    p: &'p Profile,
    mut decide: impl FnMut(&'p str) -> Result<(Outcome, Option<D>), E>,
) -> Result<(Outcome, Option<D>), E> {
    for id in &p.allow {
        let (o, detail) = decide(id)?;
        if o == Outcome::Allow {
            return Ok((o, detail));
        }
    }
    let mut exception = None;
    for id in &p.block {
        let (o, detail) = decide(id)?;
        match o {
            Outcome::Block | Outcome::HostMapping(_) | Outcome::Rewrite(_) => {
                return Ok((o, detail));
            }
            Outcome::Exception if exception.is_none() => exception = detail,
            _ => {}
        }
    }
    Ok(match exception {
        Some(detail) => (Outcome::Exception, Some(detail)),
        None => (Outcome::None, None),
    })
}

/// True when a bundle with this outcome for a name holds it, for the scope of a lookup.
pub(super) fn in_scope(outcome: &Outcome) -> bool {
    !matches!(outcome, Outcome::None | Outcome::Exception)
}

fn validate(b: &PreviewBody) -> ApiResult<u16> {
    name(&b.name)?;
    let qt = question_type(&b.qtype)?;
    if b.device.is_empty() || b.device.len() > 256 {
        return Err(ApiError::bad_request("device: a device key or address"));
    }
    if let Some(a) = &b.address {
        a.parse::<IpAddr>()
            .map_err(|_| ApiError::bad_request("address: a source IP address"))?;
    }
    if let Some(records) = &b.sample_answer {
        if records.len() > MAX_RECORDS
            || serde_json::to_vec(records).map_err(anyhow::Error::from)?.len() > MAX_SAMPLE_BYTES
        {
            return Err(ApiError::bad_request(
                "sample_answer: at most 64 records and 16384 bytes",
            ));
        }
        for r in records {
            name(&r.name)?;
            match qtype(&r.rtype)? {
                1 if r.data.parse::<std::net::Ipv4Addr>().is_ok() => {}
                28 if r.data.parse::<std::net::Ipv6Addr>().is_ok() => {}
                5 => {
                    name(&r.data)?;
                }
                _ => {
                    return Err(ApiError::bad_request(
                        "sample_answer: supported records are A, AAAA and CNAME with valid data",
                    ));
                }
            }
        }
    }
    for p in [&b.policy, b.before.as_ref().unwrap_or(&b.policy)]
        .into_iter()
        .chain(b.after.iter())
    {
        if let PreviewPolicy::Head { head } = p
            && (!(16..=64).contains(&head.len()) || !head.bytes().all(|c| c.is_ascii_hexdigit()))
        {
            return Err(ApiError::bad_request("head: 16 to 64 hexadecimal characters"));
        }
    }
    Ok(qt)
}

fn unavailable(message: impl Into<String>) -> ApiError {
    ApiError::new(StatusCode::GONE, "version_not_retained", message)
}

/// Matchers a changed bundle keeps for its loaded row sets, most recently used first. Stages
/// without key rows share one set for names and one for addresses, so a few cover nearly every
/// stage while bounding the compiled rules held at once.
const MATCHERS_PER_BUNDLE: usize = 4;

/// A changed bundle's matcher and the exact rows it was built from, in order.
struct BuiltMatcher {
    rows: Vec<(OrderKey, i64)>,
    matcher: Rc<picket_rules::BundleMatcher>,
}

impl BuiltMatcher {
    fn holds(&self, rows: &[Row]) -> bool {
        self.rows.len() == rows.len()
            && self
                .rows
                .iter()
                .zip(rows)
                .all(|((order, id), row)| *order == row.order && *id == row.entry_id)
    }
}

/// A bundle's decision for one value and type: its outcome and the stage that shows it.
type BundleDecision = (Outcome, Option<MatcherStage>);

/// Each request owns its replay caches: no analysis counters, query logs or metrics are changed.
struct Evaluator<'a> {
    c: &'a Connection,
    entries: &'a crate::entries::Entries,
    caches: &'a replay::ReplayCaches,
    proposed_specs: BTreeMap<String, Option<Rc<Spec>>>,
    specials: BTreeMap<String, PreviewSpecials>,
    /// Changed bundles' matchers, by bundle, reused while a stage loads the same rows.
    matchers: BTreeMap<String, Vec<BuiltMatcher>>,
    /// Each changed bundle's feeds' own exceptions ([`View::local_exceptions`]).
    locals: BTreeMap<String, Option<Rc<LocalByFeed>>>,
    /// What each changed bundle's build would leave out for its limits.
    left_out: BTreeMap<String, Rc<LeftOutRules>>,
    /// Decisions by (bundle, value, type): provider scopes and repeated values reuse them.
    decided: HashMap<(String, replay::Value, u16), BundleDecision>,
    /// Changed-bundle matchers built in this evaluation.
    #[cfg(test)]
    matcher_builds: usize,
    model: &'a Model,
    heads: BTreeMap<String, String>,
    proposed: bool,
    proposed_runs: BTreeMap<String, spec::Runs>,
    pins: Vec<crate::entries::Pin>,
    ctx: replay::ClientCtx,
    stages: Vec<MatcherStage>,
    unknowns: Vec<String>,
    notes: Vec<String>,
    incomplete: bool,
    proposed_work_left: usize,
}

impl<'a> Evaluator<'a> {
    fn new(
        c: &'a Connection,
        entries: &'a crate::entries::Entries,
        caches: &'a replay::ReplayCaches,
        model: &'a Model,
        heads: BTreeMap<String, String>,
        proposed: bool,
        ctx: replay::ClientCtx,
    ) -> Self {
        Evaluator {
            c,
            entries,
            caches,
            proposed_specs: BTreeMap::new(),
            specials: BTreeMap::new(),
            matchers: BTreeMap::new(),
            locals: BTreeMap::new(),
            left_out: BTreeMap::new(),
            decided: HashMap::new(),
            #[cfg(test)]
            matcher_builds: 0,
            model,
            heads,
            proposed,
            proposed_runs: BTreeMap::new(),
            pins: vec![],
            ctx,
            stages: vec![],
            unknowns: vec![],
            notes: vec![],
            incomplete: false,
            proposed_work_left: MAX_RULES,
        }
    }
}

impl Evaluator<'_> {
    fn unknown(&mut self, text: impl Into<String>) {
        let text = text.into();
        if !self.unknowns.contains(&text) {
            self.unknowns.push(text);
        }
    }

    fn note(&mut self, text: &str) {
        if !self.notes.iter().any(|note| note == text) {
            self.notes.push(text.into());
        }
    }

    fn incomplete(&mut self, message: impl Into<String>) {
        self.incomplete = true;
        self.unknown(message);
    }

    fn finish(self, mut out: PreviewResult) -> PreviewResult {
        if self.incomplete {
            out.outcome = PreviewOutcome::Unknown;
            out.sample_returned = None;
        }
        for id in self.proposed_runs.keys() {
            out.policy.evaluated_heads.remove(id);
        }
        out.policy.proposed_feed_runs = self.proposed_runs;
        out.stages = self.stages;
        out.unknowns.extend(self.unknowns);
        out.notes = self.notes;
        out
    }

    /// A retained head can be replayed directly until its definition changes.
    fn proposed_spec(&mut self, bundle: &str) -> ApiResult<Option<Rc<Spec>>> {
        if !self.proposed {
            return Ok(None);
        }
        if let Some(spec) = self.proposed_specs.get(bundle) {
            return Ok(spec.clone());
        }
        let spec = if let Some(def) = self.model.bundles.get(bundle) {
            let proposed = Spec::of(def, self.model);
            let retained = self
                .heads
                .get(bundle)
                .map(|h| self.caches.version(self.c, bundle, h))
                .transpose()?;
            let retained = retained.as_deref().and_then(|v| v.as_ref().ok());
            let unchanged = match retained {
                Some(v) => v.spec.def_hash == proposed.def_hash && self.same_ignores(v, &proposed)?,
                None => false,
            };
            (!unchanged).then(|| Rc::new(proposed))
        } else {
            None
        };
        self.proposed_specs.insert(bundle.into(), spec.clone());
        Ok(spec)
    }

    /// True when version `v` ignores what the proposed bundle does. A version can be from before there were
    /// ignores, and stands as long as nothing is.
    fn same_ignores(&self, v: &replay::VersionInfo, proposed: &Spec) -> ApiResult<bool> {
        if v.spec.ignores == proposed.ignores {
            return Ok(true);
        }
        let now = spec::snapshot(self.entries, proposed).runs;
        let held = |feeds: &[String], runs: &spec::Runs| {
            crate::compiler::ignore::at(self.entries, feeds, runs).map_err(anyhow::Error::from)
        };
        Ok(held(&v.spec.ignores, &v.runs)?.is_empty() && held(&proposed.ignores, &now)?.is_empty())
    }

    /// A changed bundle's matcher over `rows`: built once per distinct row set, then reused.
    fn proposed_matcher(
        &mut self,
        bundle: &str,
        spec: &Spec,
        rows: &[Row],
        cuts: HashMap<usize, String>,
        left_out: HashSet<usize>,
    ) -> Rc<picket_rules::BundleMatcher> {
        let built = self.matchers.entry(bundle.into()).or_default();
        if let Some(i) = built.iter().position(|b| b.holds(rows)) {
            let hit = built.remove(i);
            let matcher = Rc::clone(&hit.matcher);
            built.insert(0, hit);
            return matcher;
        }
        let matcher = Rc::new(
            reference_matcher(spec.purpose, rows)
                .with_cuts(cuts)
                .with_rules_left_out(left_out)
                .with_regex_budget(spec.pattern_budget)
                .with_public_suffix_list(crate::psl::rules_list()),
        );
        built.insert(
            0,
            BuiltMatcher {
                rows: rows.iter().map(|r| (r.order.clone(), r.entry_id)).collect(),
                matcher: Rc::clone(&matcher),
            },
        );
        built.truncate(MATCHERS_PER_BUNDLE);
        #[cfg(test)]
        {
            self.matcher_builds += 1;
        }
        matcher
    }

    /// Without a source address, a candidate whose `$client` range could decide the stage makes
    /// the result unknown: the edge decides it by the address.
    fn address_dependent(&mut self, bundle: &str, rule: Option<String>) {
        let rule = rule.filter(|r| !r.is_empty()).unwrap_or_else(|| "a rule".into());
        self.incomplete(format!(
            "Source address is unknown: {rule} in bundle {bundle} has a $client address condition that could decide this query; supply address"
        ));
    }

    /// `bundle`'s decision for `value` as `stage`, computed once per (bundle, value, type) in an
    /// evaluation; every call still shows its stage.
    fn bundle(
        &mut self,
        bundle: &str,
        value: &replay::Value,
        qt: u16,
        stage: PreviewStage,
    ) -> ApiResult<BundleDecision> {
        let key = (bundle.to_string(), value.clone(), qt);
        let (out, detail) = match self.decided.get(&key) {
            Some(done) => done.clone(),
            None => {
                let done = self.decide(bundle, value, qt, stage)?;
                self.decided.insert(key, done.clone());
                done
            }
        };
        let detail = detail.map(|d| MatcherStage { stage, ..d });
        if let Some(d) = &detail {
            if self.stages.len() < 256 {
                self.stages.push(d.clone());
            } else {
                self.note(
                    "Only the first 256 matcher stages are shown; evaluation continued through the full ladder",
                );
            }
        }
        Ok((out, detail))
    }

    /// The blocks among a changed bundle's `rows` past the cap on exceptions, only where an exception
    /// could decide.
    fn proposed_cuts(
        &mut self,
        bundle: &str,
        view: &View<'_>,
        rows: &[Row],
    ) -> ApiResult<HashMap<usize, String>> {
        if !rows.iter().any(|r| is_local_exception(&r.rule)) {
            return Ok(HashMap::new());
        }
        let local = self.proposed_local(bundle, view)?;
        Ok(local.map(|l| cuts(&l, rows)).unwrap_or_default())
    }

    /// The exceptions of a changed bundle's feeds; `None` when the feeds act as one list.
    fn proposed_local(&mut self, bundle: &str, view: &View<'_>) -> ApiResult<Option<Rc<LocalByFeed>>> {
        if let Some(l) = self.locals.get(bundle) {
            return Ok(l.clone());
        }
        let l = view
            .local_exceptions(self.c, &mut 0)
            .map_err(anyhow::Error::from)?
            .map(|(l, _)| Rc::new(l));
        self.locals.insert(bundle.into(), l.clone());
        Ok(l)
    }

    /// The rules among a changed bundle's `rows` past its limits on `$denyallow` entities and rules
    /// with conditions, read only where one has conditions; `None` when that takes more than the work
    /// left.
    fn proposed_left_out(
        &mut self,
        bundle: &str,
        view: &View<'_>,
        rows: &[Row],
    ) -> ApiResult<Option<HashSet<usize>>> {
        if rows
            .iter()
            .all(|r| !r.rule.spec.is_rich() && !r.rule.is_badfilter())
        {
            return Ok(Some(HashSet::new()));
        }
        let cut = match self.left_out.get(bundle) {
            Some(cut) => cut.clone(),
            None => {
                let local = self.proposed_local(bundle, view)?;
                let work = &mut self.proposed_work_left;
                let Some(cut) = LeftOutRules::within(view, self.c, local.as_deref(), work)? else {
                    return Ok(None);
                };
                let cut = Rc::new(cut);
                self.left_out.insert(bundle.into(), cut.clone());
                cut
            }
        };
        Ok(Some(cut.left_out(view.spec.purpose, rows)))
    }

    /// Marks the preview incomplete when `r`, a match in a changed bundle, turns on the order of its
    /// rewrites, which only a build knows. An answer's check and a provider's scope use only whether a
    /// rewrite matches, which the order decides for a rewrite of a name to itself, or where one
    /// exception cancels another: they aren't marked.
    fn check_rewrite_order(
        &mut self,
        bundle: &str,
        stage: PreviewStage,
        matcher: &BundleMatcher,
        rows: &[Row],
        r: &MatchResult,
    ) {
        if stage == PreviewStage::Query && rewrite_undecided(matcher, rows, r) {
            self.incomplete(format!(
                "Several rewrite rules in the proposed bundle {bundle} match, and which one answers is only known once it is built"
            ));
        }
    }

    fn decide(
        &mut self,
        bundle: &str,
        value: &replay::Value,
        qt: u16,
        stage: PreviewStage,
    ) -> ApiResult<BundleDecision> {
        let (out, matches, truncated) = if let Some(spec) = self.proposed_spec(bundle)? {
            self.unknown(format!("Proposed bundle {bundle} uses a changed definition; future compilation and pattern admission can change the result"));
            let runs = if let Some(runs) = self.proposed_runs.get(bundle) {
                runs.clone()
            } else {
                let snapshot = spec::snapshot(self.entries, &spec);
                self.pins.push(snapshot.pin);
                self.proposed_runs.insert(bundle.into(), snapshot.runs.clone());
                snapshot.runs
            };
            let view = View::new(self.entries, &spec, &runs).map_err(anyhow::Error::from)?;
            let mut bad = 0;
            let labels: Vec<Vec<u8>> = match value {
                replay::Value::Name(labels) => labels.clone(),
                replay::Value::Ip(ip) => picket_rules::ip::go_ip_string(ip.to_canonical())
                    .split('.')
                    .map(|l| l.as_bytes().to_vec())
                    .collect(),
            };
            let keys: Vec<String> = (0..labels.len())
                .filter(|i| !labels[*i..].iter().any(|l| l.contains(&b'.')))
                .map(|i| {
                    labels[i..]
                        .iter()
                        .rev()
                        .map(|l| String::from_utf8_lossy(l).to_ascii_lowercase())
                        .collect::<Vec<_>>()
                        .join(".")
                })
                .collect();
            let rows = view
                .preview_rules(
                    self.c,
                    &keys,
                    matches!(value, replay::Value::Ip(_)),
                    self.specials.entry(bundle.into()).or_default(),
                    &mut self.proposed_work_left,
                    &mut bad,
                )
                .map_err(anyhow::Error::from)?;
            let Some(rows) = rows else {
                self.incomplete(PAST_WORK);
                return Ok((Outcome::None, None));
            };
            if bad > 0 {
                self.incomplete("Proposed rule inputs include unreadable rules");
            }
            let cut = self.proposed_cuts(bundle, &view, &rows)?;
            let Some(left_out) = self.proposed_left_out(bundle, &view, &rows)? else {
                self.incomplete(PAST_WORK);
                return Ok((Outcome::None, None));
            };
            let matcher = self.proposed_matcher(bundle, &spec, &rows, cut, left_out);
            let r = self.ctx.eval_with(&matcher, value, qt);
            self.check_rewrite_order(bundle, stage, &matcher, &rows, &r);
            if let Some(row) = self
                .ctx
                .address_dependent(&matcher, value, qt)
                .first()
                .and_then(|&i| rows.get(i))
            {
                let raw = view.raw_of(self.c, row).map_err(anyhow::Error::from)?;
                self.address_dependent(bundle, raw.map(|r| r.0));
            }
            let mut matches = vec![];
            for m in r.matches.iter().take(128) {
                if let Some(row) = rows.get(m.rule) {
                    let raw = view
                        .raw_of(self.c, row)
                        .map_err(anyhow::Error::from)?
                        .unwrap_or_default();
                    matches.push(PreviewMatch {
                        feed: row.feed.clone(),
                        rule: raw.0,
                        line: raw.1,
                        role: m.role,
                        level: m.level,
                        how: m.how,
                    });
                }
            }
            (r.outcome, matches, r.matches.len() > 128)
        } else {
            let Some(head) = self.heads.get(bundle).cloned() else {
                self.incomplete(format!(
                    "Bundle {bundle} has no served head; the edge may retain an earlier bundle"
                ));
                return Ok((Outcome::None, None));
            };
            let at = replay::BundleAt::resolve(
                self.caches,
                self.c,
                bundle,
                &picket_api::logs::BundleVersion::Plain(head.clone()),
            )?;
            if let Some(u) = at.unavailable() {
                return Err(unavailable(format!("{} {}: {}", u.bundle, u.head, u.reason)));
            }
            let key = replay::CandKey {
                versions: head,
                value: value.clone(),
                qtype: qt,
                profile: String::new(),
                bundle: bundle.into(),
                retained: false,
            };
            let cands = replay::candidates(self.c, self.caches, &at, key)?;
            if cands.partial {
                self.incomplete(format!(
                    "Bundle {bundle}'s retained rules are incomplete at the replay bound"
                ));
            }
            let r = self.ctx.eval(&cands, value, qt);
            if let Some(row) = self
                .ctx
                .address_dependent(&cands.matcher, value, qt)
                .first()
                .and_then(|&i| cands.rows.get(i))
            {
                let (raw, _) = replay::raw_of(self.c, self.caches, row)?;
                self.address_dependent(bundle, Some(raw));
            }
            let mut matches = vec![];
            for m in r.matches.iter().take(128) {
                if let Some(row) = cands.rows.get(m.rule) {
                    let (raw, line) = replay::raw_of(self.c, self.caches, row)?;
                    matches.push(PreviewMatch {
                        feed: row.feed.clone(),
                        rule: raw,
                        line,
                        role: m.role,
                        level: m.level,
                        how: m.how,
                    });
                }
            }
            (r.outcome, matches, r.matches.len() > 128)
        };
        if truncated {
            self.note("Only the first 128 matching rules are shown; all candidates decided the outcome");
        }
        let detail = MatcherStage {
            stage,
            value: value.text(),
            qtype: picket_wire::types::TypeText(qt).to_string(),
            bundle: bundle.into(),
            outcome: out.clone(),
            matches,
        };
        Ok((out, Some(detail)))
    }

    fn ladder(
        &mut self,
        p: &Profile,
        value: &replay::Value,
        qt: u16,
        stage: PreviewStage,
    ) -> ApiResult<(Outcome, Option<MatcherStage>)> {
        ladder(p, |id| self.bundle(id, value, qt, stage))
    }

    fn in_bundles(&mut self, ids: &[String], value: &replay::Value, qt: u16) -> ApiResult<bool> {
        for id in ids {
            if in_scope(&self.bundle(id, value, qt, PreviewStage::ProviderScope)?.0) {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

/// True when the order of the rewrites in `r`, a match of `rows`, can change the answer. Equal rewrites,
/// which lists often share, answer alike, and a single exception cancels the same ones in any order.
fn rewrite_undecided(matcher: &BundleMatcher, rows: &[Row], r: &MatchResult) -> bool {
    let rule = |i: usize| rows.get(i).map(|row| &row.rule);
    let applied = r
        .matches
        .iter()
        .filter(|m| m.role != Role::Overridden(OverriddenBy::Badfilter))
        .filter_map(|m| Some((m, rule(m.rule)?)));
    let exceptions: HashSet<_> = applied
        .clone()
        .filter(|(_, r)| r.is_exception() && r.is_rewrite())
        .map(|(_, r)| (r.is_important(), r.spec.dnsrewrite.as_ref()))
        .collect();
    let settled = exceptions.len() < 2;
    let mut distinct = HashSet::new();
    let left = applied
        .filter(|(m, _)| !(settled && m.role == Role::Overridden(OverriddenBy::RewriteException)))
        .filter(|(_, r)| {
            let important = !settled && r.is_important();
            distinct.insert((r.is_exception(), important, r.spec.dnsrewrite.as_ref()))
        })
        .map(|(m, _)| m.rule);
    matcher.rewrite_order_matters(left)
}

pub async fn preview(
    State(s): State<SharedState>,
    ApiJson(b): ApiJson<PreviewBody>,
) -> ApiResult<Json<Preview>> {
    let qt = validate(&b)?;
    let current = s.config.model().await?;
    if !current.edges.contains_key(&b.edge) {
        return Err(ApiError::not_found("no such edge"));
    }
    // Never current_or_render: that helper can publish a config and write pins.
    let served = s.edges.publisher.current(&b.edge).ok_or_else(|| {
        ApiError::new(
            StatusCode::CONFLICT,
            "policy_not_ready",
            "No configuration has been published for this edge",
        )
    })?;
    let before_policy = b.before.as_ref().unwrap_or(&b.policy).clone();
    let proposed_needed = [&before_policy]
        .into_iter()
        .chain(b.after.iter())
        .any(|p| matches!(p, PreviewPolicy::Named(PreviewPolicyName::Proposed)));
    if b.proposed_change.is_some() && !proposed_needed {
        return Err(ApiError::bad_request(
            "proposed_change requires a proposed policy",
        ));
    }
    let proposed = if proposed_needed {
        let change = b
            .proposed_change
            .clone()
            .ok_or_else(|| ApiError::bad_request("proposed_change is required for proposed policy"))?;
        // It shows what the change would do and saves nothing.
        let opts = crate::config::SaveOpts {
            accept_subdomains: crate::feeds::attach::Accept::Unchecked,
            ..Default::default()
        };
        Some(s.config.preview(change.proposed()?, opts).await?)
    } else {
        None
    };
    let mut unifi = crate::unifi::inputs(&s).await?;
    let entries = s.entries.diagnostic();
    let core_ips = crate::net::local_lan_ips(&s.core_ips());
    let state = s.clone();
    let store = s.logs.writer().store().clone();
    let out =
        s.db.read(move |c| {
            // Sample the wall clock after acquiring the database reader so lease expiry is judged
            // consistently with observed edge state and stored assignment rows.
            let now = state.clock.now();
            unifi.now = now;
            let source = preview_source(&store, &state, &b, &unifi)?;
            let assigned = served_assignment(c, &b.edge, served.manifest.assignment.as_ref())?;
            let caches = replay::ReplayCaches::new(entries.clone());
            let evaluate = |policy: &PreviewPolicy| {
                // Read observed edge state after acquiring the database reader, for this result.
                let live = state.edges.hub.live(&b.edge);
                let eval_now = state.clock.now();
                let online = state.edges.hub.connected(&b.edge)
                    && crate::edges::status::online(
                        &live,
                        state.edges.core_started_at(&state.clock),
                        eval_now,
                    );
                evaluate(
                    c,
                    &entries,
                    &caches,
                    &current,
                    proposed.as_ref(),
                    &unifi,
                    eval_now,
                    &core_ips,
                    assigned.as_ref(),
                    &served.config_id,
                    &served.config,
                    &served.manifest.bundles,
                    &live,
                    online,
                    &source,
                    &b,
                    qt,
                    policy,
                )
            };
            let before = evaluate(&before_policy)?;
            let after = b.after.as_ref().map(evaluate).transpose()?;
            Ok::<_, ApiError>(Preview {
                source,
                name: b.name.clone(),
                qtype: picket_wire::types::TypeText(qt).to_string(),
                before,
                after,
            })
        })
        .await?;
    Ok(Json(out))
}

/// The assignment the serving manifest names, as core issued it.
fn served_assignment(
    c: &Connection,
    edge: &str,
    lease: Option<&AssignmentLease>,
) -> anyhow::Result<Option<(AssignmentLease, Assignment)>> {
    let Some(lease) = lease else { return Ok(None) };
    let Some((body, _)) = crate::unifi::store::assignment_body(c, edge, &lease.id)? else {
        return Ok(None);
    };
    Ok(Some((lease.clone(), serde_json::from_slice(&body)?)))
}

fn preview_source(
    store: &crate::logs::partition::LogStore,
    state: &SharedState,
    b: &PreviewBody,
    unifi: &crate::unifi::Inputs,
) -> ApiResult<PreviewSource> {
    let (address, address_from, last_seen_at) = if let Some(address) = &b.address {
        (address.parse::<IpAddr>().ok(), AddressFrom::Request, None)
    } else if let Ok(address) = b.device.parse() {
        (Some(address), AddressFrom::DeviceKey, None)
    } else {
        let now = state.clock.now();
        let scope = crate::logs::query::Scope {
            from: now - jiff::SignedDuration::from_hours(72),
            to: now,
            step_s: 3600,
            edge: Some(b.edge.clone()),
        };
        match protection::last_address(store, &b.device, &scope)?
            .and_then(|(ts, address)| address.parse().ok().map(|ip| (ts, ip)))
        {
            Some((ts, address)) => (Some(address), AddressFrom::LastSeen, Some(ts)),
            None => (None, AddressFrom::Unknown, None),
        }
    };
    let address = address.map(|ip| ip.to_canonical());
    let (mac, mac_from) = if protection::is_mac_key(&b.device) {
        (Some(b.device.to_ascii_lowercase()), MacFrom::DeviceKey)
    } else {
        match address.and_then(|ip| mac_at(unifi, &b.edge, ip)) {
            Some(mac) => (Some(mac), MacFrom::Controller),
            None => (None, MacFrom::Unknown),
        }
    };
    Ok(PreviewSource {
        address,
        address_from,
        last_seen_at,
        mac,
        mac_from,
    })
}

/// The MAC of the one UniFi client or device the controller lists at `ip`. `None` too where the
/// inventory leaves clients out: one of them may have had the address as well.
fn mac_at(unifi: &crate::unifi::Inputs, edge: &str, ip: IpAddr) -> Option<String> {
    let inv = &unifi.snapshots.get(edge)?.inventory;
    if inv.clients_left_out > 0 {
        return None;
    }
    let clients = inv.clients.iter().map(|c| (&c.mac, &c.ips));
    let mut at = clients
        .chain(inv.devices.iter().map(|d| (&d.mac, &d.ips)))
        .filter(|(_, ips)| ips.contains(&ip))
        .map(|(mac, _)| mac);
    let mac = at.next()?;
    at.all(|m| m == mac).then(|| mac.clone())
}

/// Canonicalizes a subnet string (converting IPv4-mapped IPv6 prefixes to IPv4) to match the
/// edge's subnet table.
fn parse_subnet(s: &str) -> Option<ipnet::IpNet> {
    let n: ipnet::IpNet = s.trim().parse().ok()?;
    let net = match (n.addr().to_canonical(), n) {
        (IpAddr::V4(v4), ipnet::IpNet::V6(v6)) => {
            ipnet::IpNet::V4(ipnet::Ipv4Net::new(v4, v6.prefix_len().checked_sub(96)?).ok()?)
        }
        _ => n,
    };
    Some(net.trunc())
}

/// The unique longest-prefix local (non-routed) network in `a` containing `ip`.
/// Returns `Err(())` when two different local networks tie for the longest prefix.
fn best_local(a: &Assignment, ip: IpAddr) -> Result<Option<&picket_api::unifi::NetworkAssignment>, ()> {
    let mut best: Option<(&picket_api::unifi::NetworkAssignment, u8)> = None;
    let mut tied = false;
    for n in a.networks.iter().filter(|n| !n.routed) {
        for net in n.subnets.iter().filter_map(|s| parse_subnet(s)) {
            if !net.contains(&ip) {
                continue;
            }
            let len = net.prefix_len();
            match best {
                None => {
                    best = Some((n, len));
                    tied = false;
                }
                Some((_, b)) if len > b => {
                    best = Some((n, len));
                    tied = false;
                }
                Some((prev, b)) if len == b && prev.id != n.id => tied = true,
                _ => {}
            }
        }
    }
    if tied { Err(()) } else { Ok(best.map(|(n, _)| n)) }
}

/// The unique routed network in `a` containing `ip`. Returns `Err(())` when two or more distinct routed
/// networks contain `ip`, or a tunnel's ranges overlap another network, as the edge then refuses it.
fn only_routed(a: &Assignment, ip: IpAddr) -> Result<Option<&picket_api::unifi::NetworkAssignment>, ()> {
    let mut found: Option<&picket_api::unifi::NetworkAssignment> = None;
    for (i, n) in a.networks.iter().enumerate().filter(|(_, n)| n.routed) {
        if n.subnets
            .iter()
            .filter_map(|s| parse_subnet(s))
            .any(|net| net.contains(&ip))
            || n.tunnel.as_ref().is_some_and(|t| t.holds(ip))
        {
            if a.ambiguous_tunnels().contains(&i) {
                return Err(());
            }
            match found {
                None => found = Some(n),
                Some(prev) if prev.id == n.id => {}
                Some(_) => return Err(()),
            }
        }
    }
    Ok(found)
}

struct Placed<'a> {
    source: Source<'a>,
    /// True when placement fell back to the newest controller inventory's client `network_id`.
    used_inventory_network: bool,
    /// True when placement selected or refused a routed subnet (rather than a local subnet tie).
    routed: bool,
}

/// Places the source in `a` as the edge would: on a local subnet containing its address (refusing
/// as `unknown_network` on an equally specific local tie without falling back to the inventory
/// network), else on a routed subnet (refusing as `Source::Routed { network: None }` ->
/// `unknown_network` when two routed networks both contain the address, matching the edge instead
/// of falling back to the client's LAN network), else on the network the newest controller
/// inventory lists the client on.
fn place<'a>(
    a: &'a Assignment,
    unifi: &'a crate::unifi::Inputs,
    edge: &str,
    mac: Option<&'a str>,
    ip: Option<IpAddr>,
) -> Option<Placed<'a>> {
    let local_by_address = match ip.map(|ip| best_local(a, ip)) {
        Some(Ok(Some(n))) => Some(n),
        Some(Err(())) => {
            // Two or more equally specific local networks contain `ip`: match the edge's
            // `unknown_network` refusal (while still identifying non-gateway UniFi devices by MAC)
            // instead of falling back to the inventory network.
            if let Some(mac) = mac {
                let device = a.device(mac);
                if device.is_some_and(|d| d.is_gateway) {
                    return None;
                }
                return Some(Placed {
                    source: Source::Local { network: None, mac },
                    used_inventory_network: false,
                    routed: false,
                });
            }
            return Some(Placed {
                source: Source::Routed { network: None },
                used_inventory_network: false,
                routed: false,
            });
        }
        Some(Ok(None)) => {
            if let Some(ip) = ip {
                match only_routed(a, ip) {
                    Ok(Some(n)) => {
                        return Some(Placed {
                            source: Source::Routed { network: Some(&n.id) },
                            used_inventory_network: false,
                            routed: true,
                        });
                    }
                    Err(()) => {
                        // Two or more equally applicable routed networks contain `ip`: match the
                        // edge's `unknown_network` refusal instead of falling back to the LAN.
                        return Some(Placed {
                            source: Source::Routed { network: None },
                            used_inventory_network: false,
                            routed: true,
                        });
                    }
                    Ok(None) => {}
                }
            }
            None
        }
        None => None,
    };
    let mac = mac?;
    let (network, used_inventory_network) = match local_by_address {
        Some(n) => (Some(n.id.as_str()), false),
        None => {
            let inv_net = unifi.snapshots.get(edge).and_then(|s| {
                s.inventory
                    .clients
                    .iter()
                    .find(|c| c.mac == mac)?
                    .network_id
                    .as_deref()
            });
            (inv_net, inv_net.is_some())
        }
    };
    let device = a.device(mac);
    if device.is_some_and(|d| d.is_gateway) {
        return None;
    }
    (network.is_some() || device.is_some()).then_some(Placed {
        source: Source::Local { network, mac },
        used_inventory_network,
        routed: false,
    })
}

fn describe_source(source: Option<Source<'_>>) -> String {
    match source {
        Some(Source::Local { network: Some(n), .. }) => format!("local network {n}"),
        Some(Source::Local { network: None, .. }) => "local device without network".into(),
        Some(Source::Routed { network: Some(n) }) => format!("routed network {n}"),
        Some(Source::Routed { network: None }) => "ambiguous routed networks (unknown_network)".into(),
        Some(Source::Unresolved) => "unresolved".into(),
        None => "unplaced".into(),
    }
}

fn describe_choice(choice: Option<&Result<picket_api::unifi::Choice, Refusal>>) -> String {
    match choice {
        Some(Ok(c)) => format!("profile {} ({})", c.profile, c.selected.as_str()),
        Some(Err(r)) => format!("refused ({})", r.as_str()),
        None => "unknown_source".into(),
    }
}

/// The firewall entries an answer with `addresses` asks for, using the resolved network's
/// per-network policy and the global `firewall.grace_s`.
fn grant(
    ev: &mut Evaluator<'_>,
    out: &mut PreviewResult,
    cfg: &EdgeConfig,
    network: Option<&str>,
    addresses: Vec<(IpAddr, u32)>,
) {
    // A redirected network needs the helper too, but only destination access needs entries.
    let net_policy = network
        .and_then(|id| cfg.unifi.networks.iter().find(|n| n.network == id))
        .filter(|n| n.destination != picket_api::edge_config::FwMode::Off)
        .or_else(|| {
            network.is_none().then(|| {
                let mut protected = cfg
                    .unifi
                    .networks
                    .iter()
                    .filter(|n| n.destination != picket_api::edge_config::FwMode::Off);
                let first = protected.next()?;
                protected.next().is_none().then_some(first)
            })?
        });
    let Some(net) = net_policy else {
        return;
    };
    let fw = net.firewall(cfg.firewall.grace_s);
    if fw.add_entries && !addresses.is_empty() {
        for (address, ttl) in addresses {
            let address = address.to_canonical();
            if picket_api::is_unspecified(address) || address.is_multicast() {
                continue;
            }
            let timeout_s = ttl
                .saturating_add(fw.grace_s)
                .saturating_add(u32::from(fw.confirm_before_answer))
                .clamp(1, picket_api::helper::MAX_TIMEOUT_S);
            if let Some(g) = out.grants.iter_mut().find(|g| g.address == address) {
                g.client_ttl = g.client_ttl.max(ttl);
                g.timeout_s = g.timeout_s.max(timeout_s);
            } else {
                out.grants.push(GrantPreview {
                    address,
                    client_ttl: ttl,
                    timeout_s,
                    granularity: fw.granularity,
                });
            }
        }
        ev.unknown("Firewall requests are conditional on runtime interfaces, exemptions and existing grants; helper refusal or missing confirmation can cause SERVFAIL");
        if out.sample_returned == Some(true) {
            out.sample_returned = None;
        }
    }
}

/// Route an IN question without resolving it, including a CNAME rewrite's target.
fn preview_route(
    cfg: &EdgeConfig,
    p: &Profile,
    qn: picket_wire::NameRef<'_>,
    qt: u16,
) -> Option<PreviewResponse> {
    if let Some(answer) = fixed_route(qn, qt) {
        return Some(answer);
    }
    if crate::edges::render::is_edge_name(&cfg.listeners, qn) {
        return Some(PreviewResponse::EdgeName);
    }
    if crate::edges::render::is_core_name(&cfg.core, qn) {
        return Some(local_answer(Some(&cfg.core.addresses), qt));
    }
    let zone_of = |id: &str| {
        let z = cfg.forward_zones.get(id)?;
        Some((z.zone.as_str(), z.group.as_str(), z.fallback))
    };
    zone_route(p, zone_of, qn, qt)
}

/// An answer of the edge's own: `ips` of the asked family, or that there is no such name.
fn local_answer(ips: Option<&[IpAddr]>, qt: u16) -> PreviewResponse {
    PreviewResponse::Local {
        rcode: if ips.is_some() { "NOERROR" } else { "NXDOMAIN" }.into(),
        addresses: ips
            .unwrap_or_default()
            .iter()
            .copied()
            .filter(|a| (qt == 1 && a.is_ipv4()) || (qt == 28 && a.is_ipv6()))
            .collect(),
    }
}

/// The answer of a special name that comes before the edge's own names and any forward zone.
pub(super) fn fixed_route(qn: picket_wire::NameRef<'_>, qt: u16) -> Option<PreviewResponse> {
    let answer = picket_wire::special::SpecialName::of(qn).fixed()?;
    Some(local_answer(answer, qt))
}

/// Where a name goes that isn't one of the edge's own: to the profile's longest forward zone that
/// holds it (`zone_of`: a zone's name, group and fallback), else a private name is answered here.
/// `None`: the profile's lists decide.
pub(super) fn zone_route<'z>(
    p: &Profile,
    zone_of: impl Fn(&str) -> Option<(&'z str, &'z str, ZoneFallback)>,
    qn: picket_wire::NameRef<'_>,
    qt: u16,
) -> Option<PreviewResponse> {
    let private = picket_wire::special::SpecialName::of(qn).private_route(
        qn,
        picket_wire::types::class::IN,
        p.private_reverse == picket_api::edge_config::PrivateReverse::Nxdomain,
    );
    let mut best = None;
    let mut depth = None;
    for id in p
        .forward_zones
        .iter()
        .take(picket_api::edge_limits::PROFILE_FORWARD_ZONES)
    {
        let Some((zone, group, fallback)) = zone_of(id) else {
            continue;
        };
        let Ok(zone) = picket_wire::WireName::from_text(zone) else {
            continue;
        };
        let n = zone.as_name();
        if private && n.is_root() {
            continue;
        }
        if qn.is_at_or_below(n) && depth.is_none_or(|old| old < n.wire_len()) {
            best = Some(PreviewResponse::ForwardZone {
                zone: id.clone(),
                group: group.into(),
                fallback: if private { ZoneFallback::None } else { fallback },
            });
            depth = Some(n.wire_len());
        }
    }
    best.or_else(|| private.then(|| local_answer(None, qt)))
}

#[allow(
    clippy::too_many_arguments,
    reason = "one immutable request and its captured policy snapshots"
)]
fn evaluate(
    c: &Connection,
    entries: &crate::entries::Entries,
    caches: &replay::ReplayCaches,
    current: &Model,
    proposed: Option<&Model>,
    unifi: &crate::unifi::Inputs,
    now: jiff::Timestamp,
    core_ips: &[IpAddr],
    served_assignment: Option<&(AssignmentLease, Assignment)>,
    config_id: &str,
    served: &EdgeConfig,
    served_heads: &BTreeMap<String, String>,
    live: &crate::edges::hub::EdgeLive,
    online: bool,
    source: &PreviewSource,
    b: &PreviewBody,
    qt: u16,
    policy: &PreviewPolicy,
) -> ApiResult<PreviewResult> {
    let raw_mac = source.mac.as_deref();
    let ip = source.address;
    let versions = live.versions.as_ref();
    let is_proposed = matches!(policy, PreviewPolicy::Named(PreviewPolicyName::Proposed));
    let mut heads = served_heads.clone();
    let mut assigned = served_assignment.cloned();
    let (kind, cfg) = match policy {
        PreviewPolicy::Named(PreviewPolicyName::Serving) => (PreviewKind::Serving, served.clone()),
        PreviewPolicy::Named(PreviewPolicyName::Proposed) => {
            let m = proposed.ok_or_else(|| ApiError::bad_request("missing proposed change"))?;
            // A held config can name a deleted bundle's head: the one that has its id now never gets it.
            let named = heads.clone().into_iter().collect();
            let own = crate::compiler::store::own_heads(c, &named).map_err(anyhow::Error::from)?;
            heads = own.into_iter().collect();
            for (id, head) in crate::edges::publish::current_bundle_heads(c).map_err(anyhow::Error::from)? {
                heads.entry(id).or_insert(head);
            }
            // The assignment core would issue with the change.
            let issued = m
                .edges
                .get(&b.edge)
                .and_then(|def| crate::unifi::issue(unifi, m, def));
            assigned = issued.as_ref().map(|i| (i.lease.clone(), i.assignment.clone()));
            let state = crate::edges::render::EdgeState {
                bundle_heads: heads.clone(),
                core_ips: core_ips.to_vec(),
                unifi_issued: issued.map(std::sync::Arc::new),
                lookup_modules: live
                    .hello
                    .as_ref()
                    .filter(|_| {
                        m.edges
                            .get(&b.edge)
                            .is_some_and(|def| live.hello_key.as_ref() == Some(&def.key))
                    })
                    .map(|hello| hello.lookup_modules.clone()),
                unifi_controller: crate::unifi::store::controller(c, &b.edge)
                    .map_err(anyhow::Error::from)?
                    .map(|ctl| crate::unifi::controller_config(&ctl, m)),
                unifi_networks: m
                    .edges
                    .get(&b.edge)
                    .map(|def| crate::unifi::nat::applied(unifi, m, def))
                    .unwrap_or_default(),
                dns_cleanup_pending: m
                    .edges
                    .get(&b.edge)
                    .is_some_and(|def| crate::unifi::nat::cleanup_pending(unifi, m, def)),
                ..Default::default()
            };
            let r = crate::edges::render::render(m, &b.edge, &state)
                .map_err(|e| ApiError::bad_request(e.to_string()))?;
            heads = r.manifest.bundles;
            (PreviewKind::Proposed, r.config)
        }
        PreviewPolicy::Head { head } => {
            let h = head.to_ascii_lowercase();
            let row: Option<(String,String)> = c.query_row("SELECT bundle_id,head_id FROM bundle_versions WHERE head_id >= ?1 AND head_id < ?1 || 'g' LIMIT 1",[h],|r|Ok((r.get(0)?,r.get(1)?))).optional().map_err(anyhow::Error::from)?;
            let (bundle, full) =
                row.ok_or_else(|| unavailable("The requested bundle version is no longer retained"))?;
            if !served_heads.contains_key(&bundle) {
                return Err(ApiError::bad_request(
                    "head: this bundle is not in the edge's serving policy",
                ));
            }
            heads.insert(bundle, full);
            (PreviewKind::HistoricalBundle, served.clone())
        }
    };
    let source_model = proposed.filter(|_| is_proposed).unwrap_or(current);
    let mut cfg = cfg;
    // Match the edge's numeric clamps (dns::runtime::sane_profile).
    for p in cfg.profiles.values_mut() {
        p.block_response.ttl = p.block_response.ttl.min(picket_api::edge_config::MAX_BLOCK_TTL_S);
        p.ttl.max = p.ttl.max.min(picket_api::edge_limits::TTL_MAX_S);
        p.ttl.min = p.ttl.min.min(p.ttl.max);
    }
    let placed_info = assigned
        .as_ref()
        .and_then(|(_, a)| place(a, unifi, &b.edge, raw_mac, ip));
    let placed = placed_info.as_ref().map(|p| p.source);
    let used_inventory_network = placed_info.as_ref().is_some_and(|p| p.used_inventory_network);
    let routed_source = placed_info.as_ref().is_some_and(|p| p.routed);
    let mac = raw_mac.filter(|_| !routed_source);
    let named = b
        .profile
        .as_deref()
        .map(|label| cfg.profile_id_for_dns_name(label).unwrap_or(""));
    let choice = match &assigned {
        None => Some(Err(Refusal::AssignmentMissing)),
        Some((lease, _)) if lease.expires_at <= now.as_second() => Some(Err(Refusal::AssignmentExpired)),
        Some((_, a)) => placed.map(|source| picket_api::unifi::select(a, source, named)),
    };
    let mut ev = Evaluator::new(
        c,
        entries,
        caches,
        source_model,
        heads.clone(),
        is_proposed,
        replay::ClientCtx {
            ip,
            names: mac.map(str::to_owned).into_iter().collect(),
            tags: choice
                .iter()
                .flatten()
                .map(|c| picket_api::unifi::profile_ctag(&c.profile))
                .collect(),
            identity_known: true,
        },
    );
    if is_proposed {
        ev.notes.push("Proposed policy uses saved configuration and available builds captured separately from serving policy; other saved changes or concurrent builds may also contribute to differences".into());
    }
    if routed_source {
        ev.unknown("The edge gives a VPN's profile only to a query that came in on the VPN's own interface, which this preview can't tell from the address");
    }
    if !is_proposed && let Some((served_lease, _)) = &assigned {
        if let Some(Source::Local {
            network: Some(served_net),
            mac: local_mac,
        }) = placed
            && let Some(inv_net) = unifi.snapshots.get(&b.edge).and_then(|s| {
                s.inventory
                    .clients
                    .iter()
                    .find(|c| c.mac == local_mac)?
                    .network_id
                    .as_deref()
            })
            && inv_net != served_net
        {
            ev.unknown(format!(
                "The newest controller inventory places this client on network {inv_net}, which differs from network {served_net} in the assignment being served"
            ));
        }
        let newest = current
            .edges
            .get(&b.edge)
            .and_then(|def| crate::unifi::issue(unifi, current, def));
        if let Some(newest) = newest.as_ref()
            && (served_lease.id != newest.lease.id || served_lease.read_id != newest.lease.read_id)
        {
            let newest_placed = place(&newest.assignment, unifi, &b.edge, raw_mac, ip).map(|p| p.source);
            let newest_choice =
                newest_placed.map(|src| picket_api::unifi::select(&newest.assignment, src, named));
            if newest_placed != placed || newest_choice != choice {
                ev.unknown(format!(
                    "The newest controller inventory places this source differently from the assignment being served (newest: {}, {}; served: {}, {})",
                    describe_source(newest_placed),
                    describe_choice(newest_choice.as_ref()),
                    describe_source(placed),
                    describe_choice(choice.as_ref()),
                ));
            } else if used_inventory_network || source.mac_from == MacFrom::Controller {
                ev.unknown("The source's MAC or network was inferred from a newer controller inventory than the assignment being served");
            }
        }
    }
    let applied_config = versions.map(|v| v.config.clone());
    let applied_heads = versions.map(|v| v.bundles.clone()).unwrap_or_default();
    let assignment_confirmed = match assigned.as_ref() {
        Some((lease, _)) => crate::unifi::lease_applied(live.have.assignment.as_ref(), lease),
        None => live.have.assignment.is_none(),
    };
    let confirmed = online
        && kind == PreviewKind::Serving
        && applied_config
            .as_ref()
            .is_some_and(|h| h.len() >= 16 && config_id.starts_with(h))
        && assignment_confirmed
        && heads.iter().all(|(id, h)| {
            versions.and_then(|v| v.bundles.get(id)).is_some_and(
            |v| matches!(v,picket_api::logs::BundleVersion::Plain(p) if p.len() >= 16 && h.starts_with(p)),
        )
        });
    let label = PolicyLabel {
        kind,
        configuration: (!is_proposed).then(|| config_id.to_string()),
        proposed_feed_runs: BTreeMap::new(),
        assignment: assigned.as_ref().map(|(lease, _)| lease.id.clone()),
        serving_configuration: config_id.into(),
        applied_configuration: applied_config,
        serving_heads: served_heads.clone(),
        applied_heads,
        evaluated_heads: heads,
        confirmation: if confirmed {
            PreviewConfirmation::Confirmed
        } else {
            PreviewConfirmation::Unconfirmed
        },
        online,
    };
    let mut out = PreviewResult {
        policy: label,
        selection: PreviewSelection {
            profile: None,
            reason: "unknown_source".into(),
        },
        outcome: PreviewOutcome::Refused,
        response: PreviewResponse::Admission {
            rcode: "REFUSED".into(),
        },
        winning_rule: None,
        stages: vec![],
        providers: vec![],
        sample_returned: b.sample_answer.as_ref().map(|_| false),
        host_mapping_rewrites: false,
        grants: vec![],
        unknowns: vec![],
        notes: vec![],
    };
    if ip.is_none() {
        out.unknowns.push(
            "Source address is unknown: supply address for source-dependent selection and modifiers".into(),
        );
    }
    let Some(choice) = choice else {
        out.outcome = PreviewOutcome::Unknown;
        out.response = PreviewResponse::UnknownAdmission;
        out.sample_returned = None;
        ev.unknown("The edge chooses the profile by the network and MAC it sees for the source, and the controller's inventory can't prove this one");
        return Ok(ev.finish(out));
    };
    let chosen = match choice {
        Ok(c) => c,
        Err(refusal) => {
            out.selection.reason = refusal.as_str().into();
            return Ok(ev.finish(out));
        }
    };
    // The edge refuses a profile its configuration does not hold.
    let Some(p) = cfg.profiles.get(&chosen.profile) else {
        out.selection.reason = match b.profile {
            Some(_) => Refusal::NamedNotPermitted,
            None => Refusal::NetworkUnassigned,
        }
        .as_str()
        .into();
        return Ok(ev.finish(out));
    };
    out.selection = PreviewSelection {
        profile: Some(chosen.profile.clone()),
        reason: chosen.selected.as_str().into(),
    };
    if mac.is_some() && !protection::is_mac_key(&b.device) {
        ev.unknown("The MAC address is the controller's: the edge refuses the query until it has seen it for this address on its own link");
    }
    ev.unknown("Edge temporary allows, cache freshness, cold-part availability and in-progress activations are unknown");
    let qn = name(&b.name)?;
    let value = replay::Value::Name(qn.labels().map(<[u8]>::to_vec).collect());
    let zone = match preview_route(&cfg, p, qn.as_name(), qt) {
        Some(forward @ PreviewResponse::ForwardZone { .. }) => Some(forward),
        Some(local) => {
            out.outcome = PreviewOutcome::Answer;
            if let PreviewResponse::Local { addresses, .. } = &local
                && crate::edges::render::is_core_name(&cfg.core, qn.as_name())
            {
                let ttl = p.ttl.clamp(300);
                let addresses = addresses.iter().map(|&ip| (ip, ttl)).collect();
                let preview_net = match placed {
                    Some(Source::Local { network, .. }) => network,
                    Some(Source::Routed { network }) => network,
                    _ => None,
                };
                grant(&mut ev, &mut out, &cfg, preview_net, addresses);
            }
            out.response = local;
            return Ok(ev.finish(out));
        }
        None => None,
    };
    let (decision, winner) = if zone.is_some() {
        (Outcome::None, None)
    } else {
        ev.ladder(p, &value, qt, PreviewStage::Query)?
    };
    out.winning_rule = winner;
    let allowed = decision == Outcome::Allow;
    let mut answered = false;
    let mut addresses: Vec<(IpAddr, u32)> = vec![];
    out.outcome = PreviewOutcome::Answer;
    out.response = PreviewResponse::SampleOrUpstream {
        upstream_group: p.upstream_group.clone(),
    };
    match &decision {
        Outcome::Block => {
            out.outcome = PreviewOutcome::BlockResponse;
            out.response = PreviewResponse::Block {
                response: p.block_response,
            };
            answered = true;
        }
        Outcome::HostMapping(ips) => {
            answered = true;
            out.host_mapping_rewrites =
                host_mapping_rewrites(qt, ips, p.block_response.kind == BlockResponseType::NullIp);
            if out.host_mapping_rewrites {
                let ttl = p.ttl.clamp(p.block_response.ttl);
                addresses = ips
                    .iter()
                    .filter(|ip| (qt == 1 && ip.is_ipv4()) || (qt == 28 && ip.is_ipv6()))
                    .map(|ip| (*ip, ttl))
                    .collect();
                out.response = PreviewResponse::HostMapping {
                    host_mapping: addresses.clone(),
                    ttl,
                };
            } else {
                out.outcome = PreviewOutcome::BlockResponse;
                out.response = PreviewResponse::Block {
                    response: p.block_response,
                };
            }
        }
        Outcome::Rewrite(r) => {
            answered = true;
            out.response = PreviewResponse::Rewrite {
                answer: r.clone(),
                target: None,
            };
            match r {
                // The edge answers these with the alias alone and doesn't follow it.
                RewriteAnswer::Cname(_)
                    if matches!(
                        qt,
                        picket_wire::types::rtype::CNAME | picket_wire::types::rtype::ANY
                    ) => {}
                RewriteAnswer::Cname(n) => {
                    let route = picket_wire::WireName::from_text(n)
                        .ok()
                        .and_then(|n| preview_route(&cfg, p, n.as_name(), qt));
                    match &route {
                        Some(PreviewResponse::Local { addresses: ips, .. }) => {
                            addresses.extend(ips.iter().map(|&ip| (ip, p.ttl.clamp(300))));
                        }
                        _ => {
                            out.outcome = PreviewOutcome::Unknown;
                            ev.unknown(
                                "Rewrite CNAME target answer is unknown; no DNS resolution was attempted",
                            );
                        }
                    }
                    out.response = PreviewResponse::Rewrite {
                        answer: r.clone(),
                        target: route.map(Box::new),
                    };
                }
                RewriteAnswer::Rcode(rc) => {
                    out.outcome = match *rc {
                        2 => PreviewOutcome::Servfail,
                        5 => PreviewOutcome::Refused,
                        _ => PreviewOutcome::Answer,
                    };
                }
                RewriteAnswer::Records(rs) => {
                    let records: Vec<_> = rs
                        .iter()
                        .filter(|(rt, _)| *rt == qt)
                        .filter_map(|(rt, r)| {
                            let (value, ips) = match (rt, r) {
                                (1, RewriteValue::Ip(IpAddr::V4(ip))) => (r.clone(), vec![IpAddr::V4(*ip)]),
                                (28, RewriteValue::Ip(IpAddr::V6(ip))) => (r.clone(), vec![IpAddr::V6(*ip)]),
                                (28, RewriteValue::Ip(IpAddr::V4(ip))) => {
                                    let ip = IpAddr::V6(ip.to_ipv6_mapped());
                                    (RewriteValue::Ip(ip), vec![ip])
                                }
                                (_, RewriteValue::Ip(_)) => return None,
                                (
                                    _,
                                    RewriteValue::Svcb {
                                        priority,
                                        target,
                                        params,
                                    },
                                ) => {
                                    let data = picket_wire::svcb::rewrite_rdata(*priority, target, params)?;
                                    let facts = picket_wire::svcb::rdata_facts(*rt, &data)?;
                                    (r.clone(), facts.hints)
                                }
                                _ => (r.clone(), vec![]),
                            };
                            Some((*rt, value, ips))
                        })
                        .collect();
                    let served = records.iter().map(|(rt, r, _)| (*rt, r.clone())).collect();
                    out.response = PreviewResponse::Rewrite {
                        answer: RewriteAnswer::Records(served),
                        target: None,
                    };
                    let ttl = p.ttl.clamp(p.block_response.ttl);
                    for (_, _, ips) in records {
                        addresses.extend(ips.into_iter().map(|ip| (ip, ttl)));
                    }
                }
            }
        }
        _ => {}
    }
    if !answered {
        let mut provider_unknown = false;
        if let Some(forward) = &zone {
            out.response = forward.clone();
        }
        for att in p
            .lookup_providers
            .iter()
            .filter(|a| a.timing == LookupTiming::BeforeAnswer && zone.is_none())
            .take(picket_api::edge_limits::PROFILE_SYNC_ATTACHMENTS)
        {
            let Some(lp) = cfg.lookup_providers.get(&att.provider) else {
                ev.unknown(format!(
                    "Lookup provider {} is absent from the configuration",
                    att.provider
                ));
                continue;
            };
            let scope = &lp.settings.scope;
            let excluded = !allowed
                && (ev.in_bundles(&scope.exclude_bundles, &value, qt)?
                    || ev.in_bundles(&att.exclude_bundles, &value, qt)?);
            let included = !allowed
                && !excluded
                && (scope.include_bundles.is_empty() || ev.in_bundles(&scope.include_bundles, &value, qt)?)
                && (att.include_bundles.is_empty() || ev.in_bundles(&att.include_bundles, &value, qt)?);
            // The edge checks cached verdicts even for types it would not send live (ANY included).
            let applies = !allowed && !excluded && included;
            let calls_for_type = scope.qtypes.iter().any(|t| qtype(t).ok() == Some(qt));
            out.providers.push(PreviewProvider {
                provider: att.provider.clone(),
                in_scope: applies,
                would_consult: applies && calls_for_type && qt != 255,
                cached_verdict_unknown: applies,
                called: false,
                fail_mode: lp.settings.fail_mode,
            });
            if applies {
                provider_unknown = true;
                let could = if calls_for_type && qt != 255 {
                    "could block or fail closed"
                } else {
                    "isn't asked for this type, but a Block that the edge has could count"
                };
                ev.unknown(format!(
                    "Provider {} verdict and edge cache state are unknown; it {could}",
                    att.provider
                ));
            }
        }
        let check = zone.is_none() && p.response_checks.apply(allowed);
        if qt == 255 && zone.is_none() {
            out.outcome = PreviewOutcome::Answer;
            out.response = PreviewResponse::MinimalAny {
                rcode: "NOERROR".into(),
            };
            out.sample_returned = b.sample_answer.as_ref().map(|_| false);
            addresses.clear();
        } else if let Some(records) = &b.sample_answer {
            let sample = sample_answer(&qn, qt, records, cfg.limits.max_rrset_records)?;
            match sample {
                Err(e) => {
                    out.outcome = PreviewOutcome::Servfail;
                    out.response = PreviewResponse::InvalidSample {
                        invalid_sample: e.to_string(),
                    };
                }
                Ok(facts) => {
                    if check {
                        for target in &facts.chain {
                            let v =
                                replay::Value::Name(target.as_name().labels().map(<[u8]>::to_vec).collect());
                            let (d, w) = ev.ladder(p, &v, 5, PreviewStage::Cname)?;
                            if matches!(d, Outcome::Block | Outcome::HostMapping(_)) {
                                out.outcome = PreviewOutcome::BlockResponse;
                                out.response = PreviewResponse::Block {
                                    response: p.block_response,
                                };
                                out.winning_rule = w;
                                break;
                            }
                        }
                        if out.outcome == PreviewOutcome::Answer {
                            for a in &facts.addrs {
                                let rt = if a.ip.is_ipv4() { 1 } else { 28 };
                                let (d, w) = ev.ladder(
                                    p,
                                    &replay::Value::Ip(a.match_ip()),
                                    rt,
                                    PreviewStage::AnswerIp,
                                )?;
                                if matches!(d, Outcome::Block | Outcome::HostMapping(_)) {
                                    out.outcome = PreviewOutcome::BlockResponse;
                                    out.response = PreviewResponse::Block {
                                        response: p.block_response,
                                    };
                                    out.winning_rule = w;
                                    break;
                                }
                            }
                        }
                    }
                    if out.outcome == PreviewOutcome::Answer {
                        let params = picket_wire::cache::ServeParams {
                            age_s: 0,
                            clamp: p.ttl,
                            stale: None,
                        };
                        addresses.extend(facts.addrs.iter().map(|a| (a.ip, params.served_ttl(a.ttl))));
                        if !facts.chain.is_empty() && facts.addrs.is_empty() {
                            ev.unknown("The sample CNAME chain has no terminal address answer; the target's answer remains unknown");
                        }
                    }
                }
            }
            out.sample_returned = Some(out.outcome == PreviewOutcome::Answer);
        } else {
            ev.unknown("Upstream answer and unknown CNAME targets could change the result; no DNS resolution was attempted");
        }
        if provider_unknown && matches!(out.outcome, PreviewOutcome::Answer | PreviewOutcome::Servfail) {
            out.outcome = PreviewOutcome::Unknown;
            out.sample_returned = None;
        }
    }
    let preview_net = match placed {
        Some(Source::Local { network, .. }) => network,
        Some(Source::Routed { network }) => network,
        _ => None,
    };
    grant(&mut ev, &mut out, &cfg, preview_net, addresses);
    Ok(ev.finish(out))
}

/// The edge's own answer scrub/facts path, with an in-memory response; no resolver is involved.
fn sample_answer(
    qn: &picket_wire::QName,
    qt: u16,
    records: &[SampleRecord],
    max_rrset: u32,
) -> ApiResult<Result<picket_wire::answer::AnswerFacts, picket_wire::answer::Invalid>> {
    let mut bytes = vec![0, 0, 0x81, 0x80, 0, 1];
    bytes.extend_from_slice(
        &u16::try_from(records.len())
            .map_err(|_| ApiError::bad_request("too many records"))?
            .to_be_bytes(),
    );
    bytes.extend_from_slice(&[0, 0, 0, 0]);
    bytes.extend_from_slice(qn.as_name().wire());
    bytes.extend_from_slice(&qt.to_be_bytes());
    bytes.extend_from_slice(&[0, 1]);
    for r in records {
        bytes.extend_from_slice(name(&r.name)?.as_name().wire());
        let rt = qtype(&r.rtype)?;
        bytes.extend_from_slice(&rt.to_be_bytes());
        bytes.extend_from_slice(&[0, 1]);
        bytes.extend_from_slice(&r.ttl.to_be_bytes());
        let data = match rt {
            1 => r
                .data
                .parse::<std::net::Ipv4Addr>()
                .map(|ip| ip.octets().to_vec())
                .map_err(|_| ApiError::bad_request("bad A address"))?,
            28 => r
                .data
                .parse::<std::net::Ipv6Addr>()
                .map(|ip| ip.octets().to_vec())
                .map_err(|_| ApiError::bad_request("bad AAAA address"))?,
            _ => name(&r.data)?.as_name().wire().to_vec(),
        };
        bytes.extend_from_slice(
            &u16::try_from(data.len())
                .map_err(|_| ApiError::bad_request("record too large"))?
                .to_be_bytes(),
        );
        bytes.extend_from_slice(&data);
    }
    let sent = picket_wire::answer::SentQuery {
        id: 0,
        qname: qn.as_name(),
        qtype: qt,
        qclass: 1,
    };
    let limits = picket_wire::answer::AnswerLimits {
        max_rrset: (max_rrset != 0).then(|| u16::try_from(max_rrset).unwrap_or(u16::MAX)),
    };
    Ok(picket_wire::answer::check_answer(&bytes, &sent, &limits).map(|a| a.facts))
}

#[cfg(test)]
mod tests {
    use picket_rules::classify::{Item, Line, classify_adblock_line};

    use super::*;
    use crate::config::model::{BundleDef, BundleFeed, BundlePurpose};
    use crate::feeds::testkit;
    use crate::store::record::tests::run;

    /// Seeds feed `feed` with `lines` (adblock rules) at run 1.
    fn seed(c: &Connection, entries: &crate::entries::Entries, feed: &str, lines: &[String]) {
        let recs = lines
            .iter()
            .zip(1u64..)
            .map(|(line, id)| match classify_adblock_line(line, false) {
                Line::Items(items) => match items.as_slice() {
                    [Item::Rule(rule)] => testkit::rule(id, rule, line, run(1)),
                    other => panic!("{line}: {other:?}"),
                },
                Line::Skipped => panic!("{line} is not a rule"),
            })
            .collect();
        testkit::seed(c, entries.registry(), feed, Some(1), recs).unwrap();
    }

    fn name(text: &str) -> replay::Value {
        replay::Value::Name(text.split('.').map(|l| l.as_bytes().to_vec()).collect())
    }

    /// An address says which client is meant only where every client that may have had it is listed.
    #[test]
    fn an_address_names_no_client_where_some_are_left_out() {
        use picket_api::unifi::{ClientInfo, SiteInventory};
        const MAC: &str = "aa:00:00:00:00:01";
        let ip: IpAddr = "192.168.1.20".parse().unwrap();
        let at = |clients_left_out| {
            let snapshot = crate::unifi::Snapshot {
                site: "s1".into(),
                read_id: "r1".into(),
                observed_at: jiff::Timestamp::UNIX_EPOCH,
                adoption: true,
                max_age_s: 3600,
                inventory: std::sync::Arc::new(SiteInventory {
                    clients: vec![ClientInfo {
                        mac: MAC.into(),
                        ips: vec![ip],
                        ..Default::default()
                    }],
                    clients_left_out,
                    ..Default::default()
                }),
            };
            let unifi = crate::unifi::Inputs {
                snapshots: [("e1".to_owned(), snapshot)].into(),
                ..Default::default()
            };
            mac_at(&unifi, "e1", ip)
        };
        assert_eq!(at(0).as_deref(), Some(MAC));
        assert_eq!(at(1), None);
    }

    /// R1: a 64-address sample over changed bundles builds each bundle's matcher once. The
    /// query, CNAME, answer-address and provider-scope stages that load the same rows reuse it.
    #[test]
    fn a_changed_bundle_builds_its_matcher_once_per_evaluation() {
        let c = crate::store::control::tests::db();
        let entries = testkit::memory(&c).unwrap();
        let patterns = |prefix: &str| -> Vec<String> {
            (0..2000)
                .map(|i| format!("||{prefix}{i}x*.n{i}.pattern.test^"))
                .collect()
        };
        seed(&c, &entries, "first-feed", &patterns("p"));
        seed(&c, &entries, "second-feed", &patterns("q"));
        let mut model = Model::default();
        for (id, feed) in [("first", "first-feed"), ("second", "second-feed")] {
            model.bundles.insert(
                id.into(),
                BundleDef {
                    id: id.into(),
                    name: id.into(),
                    pattern_budget_mib: if id == "first" { 1 } else { 32 },
                    purpose: BundlePurpose::Block,
                    feeds: vec![BundleFeed {
                        feed: feed.into(),
                        ..Default::default()
                    }],
                    ..Default::default()
                },
            );
        }
        let caches = replay::ReplayCaches::new(entries.clone());
        let ctx = replay::ClientCtx {
            ip: "192.0.2.20".parse().ok(),
            names: vec![],
            tags: vec![],
            identity_known: true,
        };
        let mut ev = Evaluator::new(&c, &entries, &caches, &model, BTreeMap::new(), true, ctx);
        let profile = picket_api::edge_config::Profile {
            block: vec!["first".into(), "second".into()],
            ..Default::default()
        };
        let query = name("clean.pattern.test");
        let (o, _) = ev.ladder(&profile, &query, 1, PreviewStage::Query).unwrap();
        assert_eq!(o, Outcome::None);
        let (o, _) = ev
            .ladder(&profile, &name("target.pattern.test"), 5, PreviewStage::Cname)
            .unwrap();
        assert_eq!(o, Outcome::None);
        for i in 1..=64u8 {
            let ip = replay::Value::Ip(IpAddr::from([192, 0, 2, i]));
            let (o, _) = ev.ladder(&profile, &ip, 1, PreviewStage::AnswerIp).unwrap();
            assert_eq!(o, Outcome::None, "{i}");
        }
        let scope: Vec<String> = vec!["second".into(), "first".into()];
        assert!(!ev.in_bundles(&scope, &query, 1).unwrap());
        assert_eq!(ev.matcher_builds, 2, "one matcher per changed bundle");
        // A matching name reuses the same matchers, and the second bundle still decides.
        let (o, winner) = ev
            .ladder(&profile, &name("q7xyz.n7.pattern.test"), 1, PreviewStage::Query)
            .unwrap();
        assert_eq!(o, Outcome::Block);
        let winner = winner.unwrap();
        assert_eq!(winner.bundle, "second");
        assert_eq!(winner.matches[0].rule, "||q7x*.n7.pattern.test^");
        assert_eq!(ev.matcher_builds, 2);
        // Every call still shows its stage, including the reused provider-scope decisions.
        let scoped: Vec<_> = ev
            .stages
            .iter()
            .filter(|s| s.stage == PreviewStage::ProviderScope)
            .map(|s| s.bundle.as_str())
            .collect();
        assert_eq!(scoped, ["second", "first"]);
        assert_eq!(ev.stages.len(), 2 * (1 + 1 + 64 + 1) + 2);
        assert!(!ev.matchers["first"][0].matcher.patterns_over_budget().is_empty());
        assert!(ev.matchers["second"][0].matcher.patterns_over_budget().is_empty());
        assert!(!ev.incomplete, "{:?}", ev.unknowns);
    }
}
