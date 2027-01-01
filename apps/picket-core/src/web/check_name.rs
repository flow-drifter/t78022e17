//! "Check a name": what a profile's lists do with a name, and why
//! (docs/decisions/0110-query-preview.md, "Check a name").
//!
//! It reads the feeds as they stand now, as `GET bundles/{id}/explain` does, and walks them in the
//! edge's order with the functions the query preview uses ([`super::preview`]). No edge or device
//! takes part, so what only they know is left open: the edge's own names, temporary allows, and what
//! a lookup provider says. A bundle that can't be read makes the result `unknown` from there on.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use axum::Json;
use axum::extract::State;
use picket_api::edge_config::{BlockResponseType, LookupTiming, Profile, ResponseChecks};
use picket_rules::matcher::{Outcome, Role, host_mapping_rewrites};
use picket_rules::rewrite::RewriteAnswer;
use picket_wire::types::rtype;
use rusqlite::Connection;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::error::{ApiError, ApiJson, ApiPath, ApiResult};
use super::preview::{self, PreviewResponse};
use crate::compiler::api::{BuiltMatch, ExplainMatch, ExplainRules, ExplainTarget, ExplainValueType};
use crate::compiler::spec::Spec;
use crate::config::Model;
use crate::entries::{Entries, Snapshot};
use crate::logs::protection::is_mac_key;
use crate::logs::replay::{ClientCtx, Value};
use crate::logs::trial;
use crate::state::SharedState;

/// The answer values one request checks.
const MAX_ANSWERS: usize = 32;
/// The matching rules shown for a bundle and a value.
const MAX_MATCHES: usize = 128;

#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CheckNameBody {
    pub name: String,
    /// The query type (default A). OPT and meta types 128–254 are refused: the edge answers NOTIMP.
    #[serde(default = "address_type")]
    pub qtype: String,
    /// The client's address, for `$client` rules: without it, and without `client`, a rule limited to
    /// clients counts as for a client it doesn't name.
    pub source_addr: Option<IpAddr>,
    /// The client's MAC (`$client`). An edge names a client by nothing else, so other text counts as none.
    pub client: Option<String>,
    /// Names and addresses in an answer, each checked as the edge checks it after the name.
    #[serde(default)]
    #[schemars(length(max = MAX_ANSWERS))]
    pub answers: Vec<AnswerValue>,
}

fn address_type() -> String {
    "A".into()
}

#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AnswerValue {
    pub value: String,
    /// A CNAME or service target can be spelled like an address.
    pub value_type: ExplainValueType,
    /// The record type the edge checks the value with.
    pub qtype: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum StepKind {
    SpecialName,
    ForwardZone,
    AllowBundle,
    BlockBundle,
    TrialBundle,
    Lookup,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum StepResult {
    /// It settles what happens to the name.
    Decides,
    /// Nothing here decides.
    Passes,
    /// An exception cancelled its own feed's block, and no other feed of the bundle blocks.
    Exception,
    /// A trial bundle's match: recorded, and the reply stays the same.
    WouldBlock,
    /// A lookup provider is asked when a device queries the name. It isn't asked here.
    Asked,
    /// Not consulted: see `reason`, or an earlier step decided.
    Skipped,
    /// Core couldn't tell.
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum StepReason {
    /// The bundle or lookup provider doesn't exist.
    Missing,
    /// The bundle has too many wildcard and regular expression rules to check here.
    TooManyPatterns,
    /// The bundle's rules couldn't be read.
    Unreadable,
    /// The lookup's scope leaves the name out.
    OutOfScope,
    /// A bundle of the lookup's scope couldn't be checked.
    ScopeUnknown,
    /// The provider isn't asked for this query type. A verdict it already gave can still apply.
    QueryType,
}

#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct CheckStep {
    pub step: StepKind,
    /// The bundle, forward zone or lookup provider; the name itself for `special_name`.
    pub id: String,
    pub result: StepResult,
    pub reason: Option<StepReason>,
    /// What the bundle's rules make of the value, whether or not the step was reached. Null when no
    /// rules were read.
    pub rules: Option<BundleAnswer>,
}

/// A bundle's answer for one value from its feeds as they stand now.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct BundleAnswer {
    pub outcome: Outcome,
    /// The matching rules, at most 128 and the deciding ones.
    pub matches: Vec<ExplainMatch>,
    /// Matching rules left out of `matches`.
    pub more_matches: usize,
    /// Several rewrites match and it isn't known which answers, so the outcome, and a decision by it,
    /// can be wrong.
    pub rewrite_order_unknown: bool,
    /// Whether the bundle's built version, which edges get, holds this content.
    pub built: BuiltMatch,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CheckDecision {
    /// The edge answers a special name itself.
    Local {
        rcode: String,
        addresses: Vec<IpAddr>,
    },
    Forward {
        zone: String,
        group: String,
    },
    Allow {
        bundle: String,
    },
    Block {
        bundle: String,
    },
    /// A rewrite or host mapping answers. `records`: with records; false for an error code or an
    /// empty answer, which counts as a block.
    Replace {
        bundle: String,
        records: bool,
    },
    /// No list decides. `exception`: the first bundle where an exception cancelled a block.
    /// `rewrite`: the bundle whose rewrite ended the check of an answer value, which it leaves as is.
    None {
        exception: Option<String>,
        rewrite: Option<String>,
    },
    /// `bundle` couldn't be checked, and nothing before it decides.
    Unknown {
        bundle: String,
    },
}

#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct NameCheck {
    pub name: String,
    pub qtype: String,
    /// The feeds as they stand now, in the edge's order. An edge runs the bundle versions it applied.
    pub steps: Vec<CheckStep>,
    pub decision: CheckDecision,
    /// The edge's own names and Core's are answered before this decision: the name could be one.
    pub edge_names_first: bool,
    /// After this decision the edge checks the names and addresses in the answer too.
    pub checks_answer: bool,
    /// Bundles of the profile or its lookups' scopes that couldn't be checked for the name.
    pub unread: Vec<String>,
    /// The checks of the request's `answers`, in their order; empty unless `checks_answer`.
    pub answers: Vec<AnswerCheck>,
}

#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct AnswerCheck {
    pub value: String,
    pub qtype: String,
    pub steps: Vec<CheckStep>,
    pub decision: CheckDecision,
}

/// A value to match and the type to match it with.
struct Asked {
    value: Value,
    qtype: u16,
}

impl Asked {
    fn name(text: &str, qtype: u16) -> ApiResult<Asked> {
        let labels = preview::name(text)?.labels().map(<[u8]>::to_vec).collect();
        Ok(Asked {
            value: Value::Name(labels),
            qtype,
        })
    }

    fn answer(a: &AnswerValue) -> ApiResult<Asked> {
        let qtype = preview::qtype(&a.qtype)?;
        match a.value_type {
            ExplainValueType::Name => Asked::name(&a.value, qtype),
            ExplainValueType::Address => {
                let ip: IpAddr = a
                    .value
                    .parse()
                    .map_err(|_| ApiError::bad_request("answers: an address, as value_type says"))?;
                Ok(Asked {
                    value: Value::Ip(ip.to_canonical()),
                    qtype,
                })
            }
        }
    }
}

/// A bundle's answers, one for each value asked, or why there are none.
type Read = Result<Vec<BundleAnswer>, StepReason>;
type ReadBundles = BTreeMap<String, Read>;

/// What every bundle of a check is read from.
struct Reader<'a> {
    c: &'a Connection,
    entries: &'a Entries,
    model: &'a Model,
    snapshot: &'a Snapshot,
    client: &'a ClientCtx,
    now: jiff::Timestamp,
}

impl Reader<'_> {
    /// Asks `bundles` about `asked`, reading each bundle's rules once and keeping one's at a time.
    fn read(&self, bundles: BTreeSet<&String>, asked: &[Asked]) -> ReadBundles {
        bundles
            .into_iter()
            .map(|id| {
                let read = self.bundle(id, asked).unwrap_or_else(|e| {
                    tracing::warn!(bundle = %id, "can't check a name against the bundle: {e:#}");
                    Err(StepReason::Unreadable)
                });
                (id.clone(), read)
            })
            .collect()
    }

    fn bundle(&self, id: &str, asked: &[Asked]) -> anyhow::Result<Read> {
        let Some(def) = self.model.bundles.get(id) else {
            return Ok(Err(StepReason::Missing));
        };
        let spec = Spec::of(def, self.model);
        let target = ExplainTarget::current(self.c, spec, self.snapshot, self.now)?;
        let values: Vec<Value> = asked.iter().map(|a| a.value.clone()).collect();
        let mut rules = ExplainRules::read(self.c, self.entries, &target, &values)?;
        if rules.partial {
            return Ok(Err(StepReason::TooManyPatterns));
        }
        let answers = asked.iter().map(|a| {
            let (r, rewrite_order_unknown) = rules.decide(|m| self.client.eval_with(m, &a.value, a.qtype))?;
            let mut matches = Vec::new();
            for m in &r.matches {
                if matches.len() < MAX_MATCHES || m.role == Role::Decisive {
                    matches.extend(rules.shown(m)?);
                }
            }
            Ok(BundleAnswer {
                more_matches: r.matches.len().saturating_sub(matches.len()),
                outcome: r.outcome,
                matches,
                rewrite_order_unknown,
                built: target.built,
            })
        });
        answers.collect::<anyhow::Result<_>>().map(Ok)
    }
}

/// The outcome of `bundle` for value `i`. `None` when there is none to go by: an edge skips a bundle
/// that doesn't exist, and no bundle is read for a name that never reaches the lists.
fn outcome<'r>(read: &'r ReadBundles, bundle: &str, i: usize) -> Result<Option<&'r Outcome>, StepReason> {
    match read.get(bundle) {
        Some(Ok(answers)) => Ok(answers.get(i).map(|a| &a.outcome)),
        Some(Err(StepReason::Missing)) | None => Ok(None),
        Some(Err(why)) => Err(*why),
    }
}

/// A step of `bundle` for value `i`; `result` is what became of it, unless it doesn't exist.
fn bundle_step(read: &ReadBundles, step: StepKind, bundle: &str, i: usize, result: StepResult) -> CheckStep {
    let (rules, reason) = match read.get(bundle) {
        Some(Ok(answers)) => (answers.get(i).cloned(), None),
        Some(Err(why)) => (None, Some(*why)),
        None => (None, None),
    };
    let result = match reason {
        Some(StepReason::Missing) => StepResult::Skipped,
        _ => result,
    };
    let id = bundle.into();
    CheckStep {
        step,
        id,
        result,
        reason,
        rules,
    }
}

/// True when a rewrite answers a question of type `qtype` with records: the edge gives only those of
/// that type, and a rewrite to none counts as a block.
fn gives_records(answer: &RewriteAnswer, qtype: u16) -> bool {
    match answer {
        RewriteAnswer::Cname(_) => true,
        RewriteAnswer::Rcode(_) => false,
        RewriteAnswer::Records(records) => records.iter().any(|(t, _)| *t == qtype),
    }
}

/// The allow and block bundles' steps for value `i`, and what they decide. `query`: the value is the
/// query's name, of this type; in an answer a host mapping blocks and a rewrite does nothing.
fn walk(p: &Profile, read: &ReadBundles, i: usize, query: Option<u16>) -> (Vec<CheckStep>, CheckDecision) {
    let found = preview::ladder(p, |id| match outcome(read, id, i) {
        Ok(o) => Ok((o.cloned().unwrap_or(Outcome::None), Some(id))),
        Err(_) => Err(id),
    });
    let null_ip = p.block_response.kind == BlockResponseType::NullIp;
    let of = |bundle: Option<&str>| bundle.unwrap_or_default().to_string();
    // `last`: the bundle after which no other is asked.
    let (last, decision) = match found {
        Err(id) => (Some(id), CheckDecision::Unknown { bundle: id.into() }),
        Ok((Outcome::Allow, id)) => (id, CheckDecision::Allow { bundle: of(id) }),
        Ok((Outcome::HostMapping(ips), id))
            if query.is_some_and(|qt| host_mapping_rewrites(qt, &ips, null_ip)) =>
        {
            let (bundle, records) = (of(id), true);
            (id, CheckDecision::Replace { bundle, records })
        }
        Ok((Outcome::Block | Outcome::HostMapping(_), id)) => (id, CheckDecision::Block { bundle: of(id) }),
        Ok((Outcome::Rewrite(answer), id)) => {
            let bundle = of(id);
            let decision = match query {
                Some(qt) => CheckDecision::Replace {
                    bundle,
                    records: gives_records(&answer, qt),
                },
                None => CheckDecision::None {
                    exception: None,
                    rewrite: Some(bundle),
                },
            };
            (id, decision)
        }
        Ok((Outcome::Exception | Outcome::None | Outcome::InScope, id)) => {
            let exception = id.map(str::to_string);
            let rewrite = None;
            (None, CheckDecision::None { exception, rewrite })
        }
    };
    let bundles = p.allow.iter().map(|b| (StepKind::AllowBundle, b));
    let bundles = bundles.chain(p.block.iter().map(|b| (StepKind::BlockBundle, b)));
    let mut done = false;
    let steps = bundles.map(|(step, bundle)| {
        let result = if done {
            StepResult::Skipped
        } else if last == Some(bundle.as_str()) {
            done = true;
            match &decision {
                CheckDecision::Unknown { .. } => StepResult::Unknown,
                CheckDecision::None { .. } => StepResult::Passes,
                _ => StepResult::Decides,
            }
        } else if let Ok(Some(Outcome::Exception)) = outcome(read, bundle, i) {
            StepResult::Exception
        } else {
            StepResult::Passes
        };
        bundle_step(read, step, bundle, i, result)
    });
    (steps.collect(), decision)
}

/// The trial bundles' steps. A trial counts for a query the profile answers without an allow bundle.
fn trials(bundles: &[String], read: &ReadBundles, decision: &CheckDecision) -> Vec<CheckStep> {
    let counts = matches!(
        decision,
        CheckDecision::None { .. } | CheckDecision::Replace { records: true, .. }
    );
    let steps = bundles.iter().map(|bundle| {
        let result = match outcome(read, bundle, 0) {
            Err(_) => StepResult::Unknown,
            Ok(_) if !counts => StepResult::Skipped,
            Ok(Some(o)) if trial::blocks(o, picket_api::logs::Stage::Query) => StepResult::WouldBlock,
            Ok(_) => StepResult::Passes,
        };
        bundle_step(read, StepKind::TrialBundle, bundle, 0, result)
    });
    steps.collect()
}

/// A lookup attached to run before the answer, with its scope; `None` when the provider is missing.
type Lookup<'m> = (&'m str, Option<crate::lookups::api::EffectiveScope>);

fn lookups<'m>(model: &'m Model, p: &'m Profile) -> Vec<Lookup<'m>> {
    p.lookup_providers
        .iter()
        .filter(|a| a.timing == LookupTiming::BeforeAnswer)
        .map(|a| {
            let provider = model.lookup_providers.get(&a.provider);
            let scope = provider.map(|def| crate::lookups::api::effective_scope(def, a));
            (a.provider.as_str(), scope)
        })
        .collect()
}

fn lookup_step(
    (provider, scope): &Lookup<'_>,
    read: &ReadBundles,
    qtype: u16,
    decision: &CheckDecision,
) -> CheckStep {
    // Whether a bundle holds the name; `None` when that isn't known. An edge can't tell for one it
    // doesn't have either.
    let holds = |b: &String| outcome(read, b, 0).ok().flatten().map(preview::in_scope);
    let (result, reason) = match (scope, decision) {
        (None, _) => (StepResult::Skipped, Some(StepReason::Missing)),
        (_, CheckDecision::Unknown { .. }) => (StepResult::Unknown, None),
        (Some(scope), CheckDecision::None { .. }) => {
            let excluded: Vec<_> = scope.exclude_bundles.iter().map(holds).collect();
            // Of each list one bundle must hold the name.
            let included = scope.include_all_of.iter().map(|list| {
                let found: Vec<_> = list.bundles.iter().map(holds).collect();
                if found.contains(&Some(true)) {
                    Some(true)
                } else {
                    (!found.contains(&None)).then_some(false)
                }
            });
            let included: Vec<_> = included.collect();
            if excluded.contains(&Some(true)) || included.contains(&Some(false)) {
                (StepResult::Skipped, Some(StepReason::OutOfScope))
            } else if excluded.contains(&None) || included.contains(&None) {
                (StepResult::Unknown, Some(StepReason::ScopeUnknown))
            } else if qtype == rtype::ANY
                || !scope.qtypes.iter().any(|t| preview::qtype(t).ok() == Some(qtype))
            {
                (StepResult::Skipped, Some(StepReason::QueryType))
            } else {
                (StepResult::Asked, None)
            }
        }
        _ => (StepResult::Skipped, None),
    };
    CheckStep {
        step: StepKind::Lookup,
        id: (*provider).into(),
        result,
        reason,
        rules: None,
    }
}

/// True when the edge checks the names and addresses of an answer after this decision. An ANY query
/// gets a minimal reply of the edge's own.
fn checks_answer(checks: ResponseChecks, qtype: u16, decision: &CheckDecision) -> bool {
    match decision {
        _ if qtype == rtype::ANY => false,
        CheckDecision::None { .. } => checks.apply(false),
        CheckDecision::Allow { .. } => checks.apply(true),
        _ => false,
    }
}

/// The step and decision of a name that never reaches the profile's lists.
fn routed(name: &str, route: PreviewResponse) -> Option<(CheckStep, CheckDecision)> {
    let (step, id, decision) = match route {
        PreviewResponse::Local { rcode, addresses } => {
            let decision = CheckDecision::Local { rcode, addresses };
            (StepKind::SpecialName, name.to_string(), decision)
        }
        PreviewResponse::ForwardZone { zone, group, .. } => {
            let id = zone.clone();
            (StepKind::ForwardZone, id, CheckDecision::Forward { zone, group })
        }
        _ => return None,
    };
    let result = StepResult::Decides;
    let (reason, rules) = (None, None);
    Some((
        CheckStep {
            step,
            id,
            result,
            reason,
            rules,
        },
        decision,
    ))
}

pub async fn check_name(
    State(s): State<SharedState>,
    ApiPath(id): ApiPath<String>,
    ApiJson(b): ApiJson<CheckNameBody>,
) -> ApiResult<Json<NameCheck>> {
    let qn = preview::name(&b.name)?;
    let qtype = preview::question_type(&b.qtype)?;
    if b.answers.len() > MAX_ANSWERS {
        return Err(ApiError::bad_request(format!(
            "answers: at most {MAX_ANSWERS} values"
        )));
    }
    // The name first, then the answer's values.
    let mut asked = vec![Asked::name(&b.name, qtype)?];
    for a in &b.answers {
        asked.push(Asked::answer(a)?);
    }
    let model = s.config.model().await?;
    let p = model
        .profiles
        .get(&id)
        .ok_or_else(|| ApiError::not_found(format!("no profile {id:?}")))?
        .clone();
    let zone_of = |id: &str| {
        let z = model.forward_zones.get(id)?;
        Some((z.zone.as_str(), z.group.as_str(), z.fallback))
    };
    let fixed = preview::fixed_route(qn.as_name(), qtype);
    let edge_names_first = fixed.is_none();
    let route = fixed.or_else(|| preview::zone_route(&p.edge, zone_of, qn.as_name(), qtype));
    let route = route.and_then(|r| routed(&b.name, r));
    let client = ClientCtx {
        ip: b.source_addr,
        // The edge names a client by its MAC alone.
        names: b
            .client
            .filter(|c| is_mac_key(c))
            .map(|c| c.to_ascii_lowercase())
            .into_iter()
            .collect(),
        // The edge tags every query with the profile that answers it.
        tags: vec![picket_api::unifi::profile_ctag(&id)],
        identity_known: true,
    };
    let entries = s.entries.clone();
    let now = s.clock.now();
    let out = s.db.read(move |c| {
        let lookups = lookups(&model, &p.edge);
        let scopes = lookups
            .iter()
            .filter_map(|(_, scope)| scope.as_ref())
            .flat_map(|s| {
                let included = s.include_all_of.iter().flat_map(|l| &l.bundles);
                s.exclude_bundles.iter().chain(included)
            });
        let lists = p.edge.allow.iter().chain(&p.edge.block);
        let mut bundles: BTreeSet<&String> = lists.chain(&p.trial_bundles).chain(scopes).collect();
        if route.is_some() {
            bundles.clear();
        }
        // One state of the feeds and one of the database for every bundle and value.
        let defs = bundles.iter().filter_map(|b| model.bundles.get(*b));
        let feeds: BTreeSet<&str> = defs
            .flat_map(|d| {
                d.feeds
                    .iter()
                    .chain(model.ignore_bundle(d).into_iter().flat_map(|i| &i.feeds))
            })
            .map(|f| f.feed.as_str())
            .collect();
        let snapshot = entries.snapshot(feeds);
        let tx = c.unchecked_transaction()?;
        let reader = Reader {
            c: &tx,
            entries: &entries,
            model: &model,
            snapshot: &snapshot,
            client: &client,
            now,
        };
        let read = reader.read(bundles, &asked);
        let (mut steps, mut decision) = walk(&p.edge, &read, 0, Some(qtype));
        if let Some((step, answered)) = route {
            for step in &mut steps {
                step.result = StepResult::Skipped;
            }
            steps.insert(0, step);
            decision = answered;
        }
        steps.extend(trials(&p.trial_bundles, &read, &decision));
        steps.extend(lookups.iter().map(|l| lookup_step(l, &read, qtype, &decision)));
        let unread = read
            .iter()
            .filter(|(_, r)| matches!(r, Err(why) if *why != StepReason::Missing));
        let unread = unread.map(|(b, _)| b.clone()).collect();
        let checks_answer = checks_answer(p.edge.response_checks, qtype, &decision);
        let given = if checks_answer { b.answers } else { vec![] };
        let given = given.into_iter().zip(asked.iter().enumerate().skip(1));
        let answers = given.map(|(given, (i, asked))| {
            let (steps, decision) = walk(&p.edge, &read, i, None);
            let (value, qtype) = (given.value, type_text(asked.qtype));
            AnswerCheck {
                value,
                qtype,
                steps,
                decision,
            }
        });
        let answers = answers.collect();
        Ok::<_, anyhow::Error>(NameCheck {
            name: b.name,
            qtype: type_text(qtype),
            steps,
            decision,
            edge_names_first,
            checks_answer,
            unread,
            answers,
        })
    });
    Ok(Json(out.await?))
}

fn type_text(qtype: u16) -> String {
    picket_wire::types::TypeText(qtype).to_string()
}

#[cfg(test)]
mod tests;
