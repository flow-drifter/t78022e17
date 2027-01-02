//! `GET ignore-preview`: what ignoring a rule would do, for the console to show before the entry is saved. The
//! entry itself is a line of a manual feed (`POST feeds/{id}/file/lines`).

use std::collections::{BTreeMap, BTreeSet, HashSet};

use axum::Json;
use axum::extract::State;
use jiff::Timestamp;
use picket_api::edge_config::BlockResponseType;
use picket_rules::flags::Flags;
use picket_rules::matcher::{Outcome, Role, host_mapping_rewrites};
use picket_rules::name::RuleName;
use picket_rules::{QueryCtx, Rule, RuleType};
use rusqlite::Connection;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::api::{ExplainRules, ExplainTarget, ExplainValueType};
use super::ignore::{self, Target};
use super::source::View;
use super::spec::{self, Spec};
use crate::config::Model;
use crate::config::model::{BundleDef, BundlePurpose, FeedDef, Mode};
use crate::entries::{Entries, EntrySource, KeyFilter};
use crate::feeds::types::IngestParams;
use crate::logs::replay::Value;
use crate::state::SharedState;
use crate::web::error::{ApiError, ApiQuery, ApiResult};
use crate::web::openapi::{Op, Routes};

/// The longest rule asked about.
const MAX_RULE: usize = 4096;
/// The longest name, with the dot it may end in.
const MAX_NAME: usize = 254;
/// The record type of a question that doesn't say.
const A: u16 = 1;
/// Browser rules for one host counted per feed and form.
const MAX_BROWSER: usize = 1_000;

#[derive(Debug, Deserialize, JsonSchema)]
pub struct IgnoreQuery {
    /// The feed that has the rule.
    pub feed: String,
    /// The rule as the feed writes it.
    #[schemars(length(max = MAX_RULE))]
    pub rule: String,
    /// The block bundle it decided in. Without one, every block bundle that has the feed counts.
    pub bundle: Option<String>,
    /// The name that was asked for, or the address. Without one, what the rule is written for.
    #[schemars(length(max = MAX_NAME))]
    pub name: Option<String>,
    /// What `name` is: a name in an answer can be spelled like an address. Without it, text that reads as an address
    /// is one.
    pub value_type: Option<ExplainValueType>,
    /// The profile that blocked it: `blocked_by` looks at all its block bundles.
    pub profile: Option<String>,
    /// What was asked for, for `blocked_by`: a record type (default A). For a value of the answer, the type of its
    /// record there.
    pub qtype: Option<String>,
    /// `name` is a value of the answer, not what was asked for.
    #[serde(default)]
    pub answer: bool,
    /// Who asked: an address.
    pub source_addr: Option<String>,
}

/// Why a rule can't be ignored.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum NotIgnored {
    /// The feed doesn't come from a provider: its rules always count.
    ManualRule,
    /// A wildcard or a regex isn't written for one name.
    Pattern,
    /// An exception, a rewrite or something else that isn't a block.
    NotABlock,
    /// No block bundle has the rule now: it left the feed, or the feed left the bundle.
    Gone,
    /// No block bundle that has the feed has an ignore bundle.
    NoIgnoreBundle,
    /// The ignore bundle has no feed that the entry can be saved in.
    NoManualFeed,
}

/// A rule that still decides the name.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct StillBlocked {
    pub bundle: String,
    pub feed: String,
    pub rule: String,
    pub line: Option<i64>,
    /// It gives another answer instead of blocking the name.
    pub rewrites: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, JsonSchema)]
pub struct IgnorePreview {
    /// The name, address or range that the rule is written for; null when it can't be ignored.
    pub target: Option<String>,
    /// The line to save.
    pub entry: Option<String>,
    /// A rule it takes blocks the names below too.
    pub subdomains: bool,
    /// The manual feed to save it in.
    pub save_to: Option<String>,
    /// The entry is there already.
    pub exists: bool,
    pub reason: Option<NotIgnored>,
    /// The block bundles that it applies to, by id.
    pub bundles: Vec<String>,
    /// The profiles that block with one of them, by id.
    pub profiles: Vec<String>,
    /// The rules that it takes in them, and the feeds that have them. A browser rule whose host is written in
    /// another form (upper case, Unicode, a longer form of an IPv6 address) is taken too, but not counted.
    pub rules: usize,
    pub feeds: usize,
    /// There are more rules than were counted.
    pub more: bool,
    /// What blocks or rewrites the name all the same.
    pub blocked_by: Option<StillBlocked>,
}

pub(super) fn route(routes: Routes) -> Routes {
    routes.route(
        Op::get(
            "/ignore-preview",
            "previewIgnore",
            "What ignoring a rule of a provider's feed would do: the entry and where it goes, the rules it takes, and what still blocks the name",
            "bundles",
        )
        .query::<IgnoreQuery>()
        .ok::<IgnorePreview>(),
        preview,
    )
}

async fn preview(
    State(s): State<SharedState>,
    ApiQuery(q): ApiQuery<IgnoreQuery>,
) -> ApiResult<Json<IgnorePreview>> {
    if q.rule.len() > MAX_RULE || q.rule.contains(['\n', '\r']) {
        return Err(ApiError::bad_request("rule: one rule"));
    }
    if q.name.as_ref().is_some_and(|n| n.len() > MAX_NAME) {
        return Err(ApiError::bad_request("name: a DNS name or an address"));
    }
    let known = |t: &String| picket_wire::types::rtype_from_text(t).is_some();
    if !q.qtype.as_ref().is_none_or(known) {
        return Err(ApiError::bad_request("qtype: a record type"));
    }
    let model = s.config.model().await?;
    if !model.feeds.contains_key(&q.feed) {
        return Err(ApiError::not_found("no such feed"));
    }
    let (entries, now) = (s.entries.clone(), s.clock.now());
    Ok(Json(s.db.read(move |c| of(c, &entries, &model, &q, now)).await?))
}

/// The rules that feed `def` reads `line` as.
fn rules_of(def: &FeedDef, line: &str) -> Vec<Rule> {
    let mut rules = Vec::new();
    let cfg = crate::feeds::ingest::parse_config(&IngestParams::of(def), Timestamp::UNIX_EPOCH);
    let read = picket_rules::formats::parse_feed(|| Ok(line.as_bytes()), &cfg, |e| rules.push(e.rule));
    // The line is in memory.
    debug_assert!(read.is_ok());
    rules
}

/// The target of one of `rules` that `name` is, or is below; else of the first.
fn target_for(rules: &[Rule], name: Option<&str>) -> Option<Target> {
    let targets: Vec<Target> = rules
        .iter()
        .filter_map(|r| match r.kind.is_browser() {
            true => Target::of_browser(&r.key),
            false => Target::of(r),
        })
        .collect();
    let address = name.and_then(|n| n.parse().ok());
    let asked = name.and_then(|n| RuleName::parse_kept(n).ok());
    let holds = |t: &&Target| match (t, &asked) {
        (Target::Name(key) | Target::Below(key), Some(asked)) => {
            let asked = asked.reversed();
            asked
                .strip_prefix(key)
                .is_some_and(|r| r.is_empty() || r.starts_with('.'))
        }
        (Target::Range(r), _) => address.is_some_and(|ip| r.contains(ip)),
        _ => false,
    };
    targets.iter().find(holds).or_else(|| targets.first()).cloned()
}

/// `target` as it is shown, and the lines that may stand for it.
fn written(target: &Target) -> Option<(String, Vec<String>)> {
    let name = |key: &str| RuleName::from_reversed(key).ok().map(String::from);
    Some(match target {
        Target::Name(key) => {
            let name = name(key)?;
            let lines = vec![name.clone(), format!("||{name}^")];
            (name, lines)
        }
        Target::Below(key) => {
            let name = format!("*.{}", name(key)?);
            (name.clone(), vec![name.clone(), format!("{name}^")])
        }
        Target::Range(r) => {
            let text = r.to_text();
            (text.clone(), vec![text.clone(), format!("||{text}^")])
        }
    })
}

/// The feed of `ignores` to save in and the line for `target` that it reads as it: `manual-ignore`, else the
/// first that can.
fn place(model: &Model, ignores: &BundleDef, target: &Target, lines: &[String]) -> Option<(String, String)> {
    let mut feeds: Vec<&FeedDef> = ignores
        .feeds
        .iter()
        .filter_map(|f| model.feeds.get(&f.feed))
        .filter(|f| f.is_manual() && !f.picket && f.enabled)
        .collect();
    feeds.sort_by_key(|f| f.id != crate::config::system::IGNORE_FEED);
    feeds.into_iter().find_map(|f| {
        let params = IngestParams::of(f);
        let keeps = |t: RuleType| params.mode(t) != Mode::Drop;
        let reads = |line: &&String| match rules_of(f, line).as_slice() {
            [rule] => Target::of(rule).as_ref() == Some(target) && keeps(rule.rule_type),
            _ => false,
        };
        Some((f.id.clone(), lines.iter().find(reads)?.clone()))
    })
}

fn of(
    c: &Connection,
    entries: &Entries,
    model: &Model,
    q: &IgnoreQuery,
    now: Timestamp,
) -> anyhow::Result<IgnorePreview> {
    let no = |reason| {
        Ok(IgnorePreview {
            reason: Some(reason),
            ..IgnorePreview::default()
        })
    };
    let Some(feed) = model.feeds.get(&q.feed) else {
        return no(NotIgnored::NotABlock);
    };
    if feed.is_manual() {
        return no(NotIgnored::ManualRule);
    }
    let rules = rules_of(feed, &q.rule);
    let Some(target) = target_for(&rules, q.name.as_deref()) else {
        let pattern = rules.iter().any(|r| r.kind.is_pattern() && !r.is_exception());
        return no(if pattern {
            NotIgnored::Pattern
        } else {
            NotIgnored::NotABlock
        });
    };
    let Some((shown, lines)) = written(&target) else {
        return no(NotIgnored::NotABlock);
    };
    // The bundles the rule is in, and the ignore bundle to save in: the default one if any has it.
    let has_feed = |b: &&BundleDef| {
        b.purpose == BundlePurpose::Block
            && b.feeds.iter().any(|f| f.feed == q.feed)
            && q.bundle.as_ref().is_none_or(|id| *id == b.id)
    };
    let concerned: Vec<&BundleDef> = model.bundles.values().filter(has_feed).collect();
    if concerned.is_empty() {
        return no(NotIgnored::Gone);
    }
    let mut ignores: Vec<&BundleDef> = concerned.iter().filter_map(|b| model.ignore_bundle(b)).collect();
    ignores.sort_by_key(|b| b.id != crate::config::system::DEFAULT_IGNORE_BUNDLE);
    if ignores.is_empty() {
        return no(NotIgnored::NoIgnoreBundle);
    }
    let mut places: Vec<(String, String)> = Vec::new();
    for place in ignores.iter().filter_map(|b| place(model, b, &target, &lines)) {
        if !places.contains(&place) {
            places.push(place);
        }
    }
    if places.is_empty() {
        return no(NotIgnored::NoManualFeed);
    }
    let browser = rules.iter().any(|r| r.kind.is_browser());
    // The first place where the entry takes something, or is already.
    for (save_to, entry) in places {
        let applies: Vec<&BundleDef> = model
            .bundles
            .values()
            .filter(|b| {
                let ignores = model.ignore_bundle(b);
                ignores.is_some_and(|i| i.feeds.iter().any(|f| f.feed == save_to))
            })
            .collect();
        let taken = taken(c, entries, model, &applies, &target)?;
        let own = entries.snapshot([save_to.as_str()]);
        let exists = ignore::at(entries, std::slice::from_ref(&save_to), &own.runs)?.contains(&target);
        // Not every browser rule that an entry takes is counted.
        let uncounted = browser && taken.browser.contains(&q.feed);
        if taken.rules.is_empty() && !taken.more && !uncounted && !exists {
            continue;
        }
        return Ok(IgnorePreview {
            exists,
            subdomains: taken.subdomains,
            bundles: applies.iter().map(|b| b.id.clone()).collect(),
            profiles: model
                .profiles
                .iter()
                .filter(|(_, p)| p.edge.block.iter().any(|b| applies.iter().any(|a| a.id == *b)))
                .map(|(id, _)| id.clone())
                .collect(),
            rules: taken.rules.len(),
            feeds: taken.rules.iter().map(|(f, _)| f).collect::<HashSet<_>>().len(),
            more: taken.more,
            blocked_by: still_blocked(c, entries, model, q, &concerned, &applies, &target, now)?,
            target: Some(shown),
            entry: Some(entry),
            save_to: Some(save_to),
            reason: None,
        });
    }
    no(NotIgnored::Gone)
}

#[derive(Default)]
struct Taken {
    /// Feed and line, or the entry's id where it has none: a line can give two rules.
    rules: BTreeSet<(String, i64)>,
    subdomains: bool,
    more: bool,
    /// The feeds whose browser rules it takes.
    browser: BTreeSet<String>,
}

/// The rules that an entry for `target` takes in the bundles `applies`.
fn taken(
    c: &Connection,
    entries: &Entries,
    model: &Model,
    applies: &[&BundleDef],
    target: &Target,
) -> anyhow::Result<Taken> {
    let mut out = Taken::default();
    let mut browser: BTreeMap<String, i64> = BTreeMap::new();
    for def in applies {
        let spec = Spec::of(def, model);
        let snapshot = spec::snapshot(entries, &spec);
        let view = View::new(entries, &spec, &snapshot.runs)?;
        for (m, e) in view.taken_by(c, target)? {
            out.subdomains |= Flags(e.flags).intersects(Flags::ALL_SUBS);
            out.rules.insert((m.feed.clone(), e.line_no.unwrap_or(-e.id)));
        }
        for m in spec
            .members
            .iter()
            .filter(|m| m.downloaded && m.takes(RuleType::Browser))
        {
            browser.insert(m.feed.clone(), snapshot.runs.get(&m.feed).copied().unwrap_or(0));
        }
    }
    out.browser = browser.keys().cloned().collect();
    let Some((shown, _)) = written(target) else {
        return Ok(out);
    };
    let host = match target {
        Target::Range(r) if !r.v4 => format!("[{shown}]"),
        _ => shown,
    };
    let src = entries.open(c);
    for (feed, run) in &browser {
        for anchor in picket_rules::browser::HOST_ANCHORS {
            // What may follow the host, and the same with its last character's successor.
            for (next, past) in [("$", "%"), ("^", "_"), ("|", "}"), ("/$", "/%"), ("/*$", "/*%")] {
                let (lo, hi) = (format!("{anchor}{host}{next}"), format!("{anchor}{host}{past}"));
                let page = src.feed_keys(
                    (feed, *run),
                    RuleType::Browser,
                    Some((&lo, &hi)),
                    KeyFilter::All,
                    None,
                    MAX_BROWSER,
                )?;
                out.more |= page.next.is_some();
                for e in page.entries {
                    if Target::of_browser(&e.key).as_ref() == Some(target) {
                        out.subdomains |= anchor == "||";
                        out.rules.insert((feed.clone(), e.line_no.unwrap_or(-e.id)));
                    }
                }
            }
        }
    }
    Ok(out)
}

/// What still blocks or rewrites the name that was asked for, once `target` is ignored. A value of the answer is
/// judged as an edge does ([`decides`](crate::logs::attribution)): a hosts line blocks it, and a rewrite leaves it as
/// it is and ends its check. At the query a hosts line may block or rewrite, by what the profile answers.
#[expect(clippy::too_many_arguments, reason = "the question and what is known of it")]
fn still_blocked(
    c: &Connection,
    entries: &Entries,
    model: &Model,
    q: &IgnoreQuery,
    concerned: &[&BundleDef],
    applies: &[&BundleDef],
    target: &Target,
    now: Timestamp,
) -> anyhow::Result<Option<StillBlocked>> {
    let name = match (&q.name, target) {
        (Some(name), _) => name.trim_end_matches('.').to_ascii_lowercase(),
        (None, Target::Range(r)) => picket_rules::ip::go_ip_string(r.first_ip()),
        (None, Target::Name(key)) => String::from(RuleName::from_reversed(key)?),
        // Any name below it would do, and one may have a rule of its own.
        (None, Target::Below(_)) => return Ok(None),
    };
    let address = match q.value_type {
        Some(ExplainValueType::Name) => None,
        Some(ExplainValueType::Address) | None => name.parse().ok(),
    };
    let value = match address {
        Some(ip) => Value::Ip(ip),
        None => {
            let labels = picket_rules::OwnedName::from_dotted(&name);
            Value::Name(labels.as_labels().iter().map(|l| l.to_vec()).collect())
        }
    };
    let qtype = q
        .qtype
        .as_deref()
        .and_then(picket_wire::types::rtype_from_text)
        .unwrap_or(A);
    let client_ip = q.source_addr.as_ref().and_then(|a| a.parse().ok());
    let tag = q.profile.as_deref().map(picket_api::unifi::profile_ctag);
    let tags: Vec<&str> = tag.iter().map(String::as_str).collect();
    let profile = q.profile.as_ref().and_then(|p| model.profiles.get(p));
    let null_ip = profile.is_none_or(|p| p.edge.block_response.kind == BlockResponseType::NullIp);
    let blocks = profile.map(|p| p.edge.block.iter().filter_map(|b| model.bundles.get(b)).collect());
    let blocks: Vec<&BundleDef> = blocks.unwrap_or_else(|| concerned.to_vec());
    for def in blocks {
        let spec = Spec::of(def, model);
        let snapshot = spec::snapshot(entries, &spec);
        let bundle = ExplainTarget::current(c, spec, &snapshot, now)?;
        let ignored = applies.iter().any(|b| b.id == def.id).then(|| target.clone());
        let values = std::slice::from_ref(&value);
        let mut rules = ExplainRules::without(c, entries, &bundle, values, ignored)?;
        let ctx = QueryCtx {
            qtype,
            client_ip,
            client_names: &[],
            client_tags: &tags,
        };
        let (found, _) = rules.decide(|m| match &value {
            Value::Ip(ip) => m.match_ip(*ip, &ctx),
            Value::Name(_) => m.match_dotted(&name, &ctx),
        })?;
        let rewrites = match (&found.outcome, q.answer) {
            (Outcome::Block, _) | (Outcome::HostMapping(_), true) => false,
            (Outcome::HostMapping(ips), false) => host_mapping_rewrites(qtype, ips, null_ip),
            (Outcome::Rewrite(_), false) => true,
            (Outcome::Rewrite(_), true) => return Ok(None),
            _ => continue,
        };
        let decisive = found.matches.iter().filter(|m| m.role == Role::Decisive);
        let mut shown = decisive.filter_map(|m| rules.shown(m).transpose());
        if let Some(m) = shown.next().transpose()? {
            return Ok(Some(StillBlocked {
                bundle: def.id.clone(),
                feed: m.feed,
                rule: m.rule,
                line: m.line,
                rewrites,
            }));
        }
    }
    Ok(None)
}
