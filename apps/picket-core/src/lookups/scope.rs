//! Scope checks on core: whether a name is in a bundle (a
//! profile's allow bundles, a provider's or attachment's scope bundles), in one of a profile's
//! forward zones, and in a provider's and attachment's scope.
//!
//! A block bundle is read as its published version: that version's definition and feed runs. A name
//! excluded from lookups because the bundle holds it is one it blocks, so rules that aren't
//! published (a refused or failed build, or a run waiting for its build) exclude nothing yet. Before
//! its first version nothing says which names it is to keep back, so none is looked up, as on an edge.
//! Any other bundle is read at its current definition and its member feeds' current runs: it blocks
//! nothing, and an edit of a scope counts at once.
//!
//! The rules are matched by picket-rules' reference matcher, the semantics the edge's matcher is
//! tested against: the key rules at each suffix of the name, plus the bundle's patterns. The
//! patterns and a matcher built from them alone are cached per bundle and version, or definition
//! and runs (within [`CACHED_BYTES`]), so a name without key rules (most names) costs the key
//! lookups and one match; only a name with key rules builds a matcher of its own. A name is in a
//! bundle when it would be blocked by a block bundle, allowed by an allow bundle, or in scope of
//! a scope bundle.
//!
//! Scope, in the order the edge takes it: the provider's and the attachment's `exclude_bundles` first
//! (exclude wins), then their `include_bundles` (each list, when set, must hold the name). Core holds back
//! more than the edge: it doesn't know the client here, nor which of the name's queries it is, so where that
//! decides whether a bundle holds the name (`$dnstype`, `$client` and `$ctag` on a rule or an exception that
//! matches it), it makes no call.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use picket_api::edge_config::LookupAttachment;
use picket_rules::badfilter::BadfilterEffect;
use picket_rules::{BundleMatcher, Outcome, QueryCtx, Rule};

use crate::compiler::compile::LeftOutRules;
use crate::compiler::source::{
    LocalByFeed, Row, View, badfilter_effects, cuts, matcher_by_feed, rewrite_order_decides,
};
use crate::compiler::spec::{self, Runs, Spec};
use crate::compiler::store;
use crate::config::Model;
use crate::config::model::{BundleDef, BundlePurpose, LookupProviderDef, ProfileDef};
use crate::config::validate::{Issue, Severity};
use crate::entries::{Entries, Pin};
use crate::logs::replay;

/// Bundles whose patterns stay cached (allow bundles, scope bundles of providers and attachments).
const CACHED: usize = 16;
/// The bytes they may take together, compiled regexes included: two bundles that fill the default
/// pattern budget (224 MiB) and many usual ones. The bundle in use stays whatever its size, which its
/// own pattern budget bounds. Scopes whose bundles together take more compile regexes again as names
/// go from one to the other.
const CACHED_BYTES: usize = 512 * 1024 * 1024;

/// What a scope check reads of a bundle (module docs).
struct Reading {
    spec: Spec,
    runs: Runs,
    /// The version read, or the definition and runs: what the cached patterns belong to.
    key: String,
    /// Holds current runs readable; a version's are kept with it.
    _pin: Option<Pin>,
}

/// What `in_bundle` reads of a bundle.
enum Read {
    Rules(Box<Reading>),
    /// A block bundle with no published version yet, or one whose rules can't be read any more.
    Unreadable,
}

fn read(
    c: &rusqlite::Connection,
    entries: &Entries,
    model: &Model,
    def: &BundleDef,
) -> crate::entries::Result<Read> {
    if !spec::isolates_feeds(def.purpose) {
        let spec = Spec::of(def, model);
        let now = spec::snapshot(entries, &spec);
        return Ok(Read::Rules(Box::new(Reading {
            // The effective definition decides which rows the view reads (each member's rule
            // types) and the matcher's action, so an edit that leaves the runs as they were still
            // misses (#170).
            key: format!("{}|{:?}", spec.def_hash, now.runs),
            spec,
            runs: now.runs,
            _pin: Some(now.pin),
        })));
    }
    let Some(head) = store::published_head(c, &def.id)? else {
        return Ok(Read::Unreadable);
    };
    Ok(match replay::load_version(c, entries, &def.id, &head)? {
        Ok(v) => Read::Rules(Box::new(Reading {
            key: v.head_id,
            spec: v.spec,
            runs: v.runs,
            _pin: None,
        })),
        Err(why) => {
            tracing::debug!(bundle = %def.id, reason = %why.reason, "a lookup scope bundle's published version can't be read; no call is made for names it could exclude");
            Read::Unreadable
        }
    })
}

/// A bundle's patterns as read, and the matcher of the patterns alone.
struct Patterns {
    rules: Arc<[Rule]>,
    /// Each rule's member position.
    feeds: Arc<[u32]>,
    /// What the bundle's build leaves out, and which patterns that is.
    past: LeftOutRules,
    /// Its feeds' own exceptions.
    local: Option<LocalByFeed>,
    left_out: HashSet<usize>,
    /// The patterns none of their feed's exceptions applies to ([`cuts`]).
    cuts: HashMap<usize, String>,
    matcher: Option<Arc<BundleMatcher>>,
    /// About the bytes of all this but the matcher's compiled regexes.
    bytes: usize,
    /// The most bytes those took: they are compiled on first use, and their caches grow.
    regex_bytes: AtomicUsize,
}

/// A cached bundle: its key, and its patterns, or `None` when they can't decide a name.
type Cached = (String, Arc<Option<Patterns>>);
type PatternCache = Mutex<VecDeque<Cached>>;

fn weight((_, p): &Cached) -> usize {
    p.as_ref().as_ref().map_or(0, |p| {
        p.bytes.saturating_add(p.regex_bytes.load(Ordering::Relaxed))
    })
}

/// Drops the heaviest bundles, but not `keep`, until the rest fit in `max` bytes. A few large ones so
/// don't push out the others.
fn trim(q: &mut VecDeque<Cached>, keep: &str, max: usize) {
    while q.iter().map(weight).sum::<usize>() > max {
        let others = q.iter().enumerate().filter(|(_, e)| e.0 != keep && weight(e) > 0);
        let Some((i, _)) = others.max_by_key(|(_, e)| weight(e)) else {
            return;
        };
        q.remove(i);
    }
}

fn cache() -> &'static PatternCache {
    static C: std::sync::OnceLock<PatternCache> = std::sync::OnceLock::new();
    C.get_or_init(|| Mutex::new(VecDeque::new()))
}

/// True when `name` (log text) is under one of the profile's forward zones.
pub fn in_forward_zone(model: &Model, profile: &ProfileDef, name: &str) -> bool {
    profile.edge.forward_zones.iter().any(|z| {
        model.forward_zones.get(z).is_some_and(|d| {
            let zone = d.zone.trim_end_matches('.').to_ascii_lowercase();
            !zone.is_empty() && (name == zone || name.ends_with(&format!(".{zone}")))
        })
    })
}

/// True when `name` is in `bundle` (module docs). An unknown bundle holds nothing. A bundle with more
/// pattern rules than a build takes, a lookup scope that a limit leaves rules out of, a block bundle before its first version, or one whose
/// published version can no longer be read (a rebuild of a feed's store ended its runs, or another
/// compiler version built it) until its next build, can't be decided and answers `undecided`. So does a
/// name for which the order of several `$dnsrewrite` rules decides, which isn't read here, and one that the
/// bundle holds for some query types or clients only, or may, with a `$dnsrewrite` among its rules. Each
/// caller passes the answer that makes no call (a name may be in an exclude or allow bundle, and may
/// be outside an include bundle).
pub fn in_bundle(
    c: &rusqlite::Connection,
    entries: &Entries,
    model: &Model,
    bundle: &str,
    name: &str,
    undecided: bool,
) -> crate::entries::Result<bool> {
    let Some(def) = model.bundles.get(bundle) else {
        return Ok(false);
    };
    let read = match read(c, entries, model, def)? {
        Read::Rules(r) => r,
        Read::Unreadable => return Ok(undecided),
    };
    let Reading { spec, runs, key, .. } = &*read;
    let view = View::new(entries, spec, runs)?;
    let mut bad = 0u64;
    let mut keyed: Vec<Row> = Vec::new();
    let rn = picket_rules::OwnedName::from_dotted(name);
    let labels: Vec<String> = rn
        .as_labels()
        .iter()
        .map(|l| String::from_utf8_lossy(l).into_owned())
        .collect();
    for i in 0..labels.len() {
        let suffix: Vec<&str> = labels[i..].iter().rev().map(String::as_str).collect();
        if suffix.iter().any(|l| l.contains('.')) {
            continue;
        }
        keyed.extend(view.key_rules(c, &suffix.join("."), &mut bad)?);
    }
    let key = format!("{bundle}|{key}");
    let cached = cache()
        .lock()
        .ok()
        .and_then(|q| q.iter().find(|(k, _)| *k == key).map(|(_, v)| v.clone()));
    let cached = match cached {
        Some(p) => p,
        None => {
            let p = match view.patterns_and_exceptions(c, view.pattern_cap(), &mut bad)? {
                Ok(rows) => {
                    let local = view.local_exceptions(c, &mut bad)?.map(|(l, _)| l);
                    let past = LeftOutRules::of(&view, c, local.as_ref())?;
                    let left_out = past.left_out(spec.purpose, &rows);
                    let effects = (spec.purpose == BundlePurpose::LookupScope)
                        .then(|| badfilter_effects(spec.isolates_feeds(), &rows));
                    let cuts = local.as_ref().map(|l| cuts(l, &rows)).unwrap_or_default();
                    // The rules are held twice, here and in the matcher with its indexes.
                    let bytes = rows
                        .iter()
                        .map(replay::row_bytes)
                        .sum::<usize>()
                        .saturating_mul(2)
                        .saturating_add(
                            local
                                .as_ref()
                                .map_or(0, |l| l.feeds().map(|(_, e)| e.bytes()).sum::<usize>()),
                        );
                    let (feeds, p): (Vec<u32>, Vec<Rule>) =
                        rows.into_iter().map(|r| (r.order.position, r.rule)).unzip();
                    let matcher = (!p.is_empty()).then(|| {
                        Arc::new(
                            matcher_by_feed(spec.purpose, p.clone(), &feeds)
                                .with_regex_budget(spec.pattern_budget)
                                .with_rules_left_out(left_out.iter().copied())
                                .with_cuts(cuts.clone())
                                .with_public_suffix_list(crate::psl::rules_list()),
                        )
                    });
                    // Its build is refused then, but this reads its feeds as they are now.
                    let loses = effects.is_some_and(|effects| {
                        let stands =
                            |i: usize| !matches!(effects.get(i), Some(BadfilterEffect::Removed { .. }));
                        past.cuts()
                            || matcher.as_ref().is_some_and(|m: &Arc<BundleMatcher>| {
                                let mut lost = m.patterns_over_budget();
                                lost.extend(m.patterns_too_large());
                                lost.into_iter().any(stands)
                            })
                    });
                    if loses {
                        tracing::warn!(
                            bundle,
                            "a limit leaves rules out of a lookup scope bundle; no call is made for names it could exclude"
                        );
                    }
                    (!loses).then(|| Patterns {
                        rules: p.into(),
                        feeds: feeds.into(),
                        past,
                        local,
                        left_out,
                        cuts,
                        matcher,
                        bytes,
                        regex_bytes: AtomicUsize::new(0),
                    })
                }
                Err(n) => {
                    tracing::warn!(
                        bundle,
                        cap = n,
                        "a lookup scope bundle has too many pattern rules to decide; no call is made for names it could exclude"
                    );
                    None
                }
            };
            // Cached past the cap too, so a name retried soon doesn't read the rules again.
            let p = Arc::new(p);
            if let Ok(mut q) = cache().lock() {
                q.retain(|(k, _)| !k.starts_with(&format!("{bundle}|")));
                if q.len() >= CACHED {
                    q.pop_front();
                }
                q.push_back((key.clone(), p.clone()));
                trim(&mut q, &key, CACHED_BYTES);
            }
            p
        }
    };
    let Some(patterns) = &*cached else {
        return Ok(undecided);
    };
    // No key rule at any suffix of the name: the patterns alone decide (the cached matcher).
    let held = if keyed.is_empty() {
        let Some(m) = &patterns.matcher else {
            return Ok(false);
        };
        let held = holds(m, name);
        let regexes = m.regex_cache_stats().0;
        if patterns.regex_bytes.fetch_max(regexes, Ordering::Relaxed) < regexes
            && let Ok(mut q) = cache().lock()
        {
            trim(&mut q, &key, CACHED_BYTES);
        }
        held
    } else {
        let mut left_out = patterns.past.left_out(spec.purpose, &keyed);
        let mut cut = patterns
            .local
            .as_ref()
            .map(|l| cuts(l, &keyed))
            .unwrap_or_default();
        // The patterns follow the keyed rules.
        let at = |i: &usize| keyed.len().saturating_add(*i);
        left_out.extend(patterns.left_out.iter().map(at));
        cut.extend(patterns.cuts.iter().map(|(i, text)| (at(i), text.clone())));
        let (mut feeds, mut rules): (Vec<u32>, Vec<Rule>) =
            keyed.into_iter().map(|r| (r.order.position, r.rule)).unzip();
        rules.extend(patterns.rules.iter().cloned());
        feeds.extend(patterns.feeds.iter());
        let m = matcher_by_feed(spec.purpose, rules, &feeds)
            .with_regex_budget(spec.pattern_budget)
            .with_rules_left_out(left_out)
            .with_cuts(cut)
            .with_public_suffix_list(crate::psl::rules_list());
        holds(&m, name)
    };
    Ok(held.unwrap_or(undecided))
}

/// Whether `m` holds `name`. `None` when the order of its rewrites or the query decides ([`in_bundle`]).
fn holds(m: &BundleMatcher, name: &str) -> Option<bool> {
    let held = |r: &picket_rules::MatchResult| {
        let holds = matches!(
            r.outcome,
            Outcome::Block
                | Outcome::Rewrite(_)
                | Outcome::HostMapping(_)
                | Outcome::Allow
                | Outcome::InScope
        );
        (!order_decides(m, r, name)).then_some(holds)
    };
    let a = QueryCtx {
        qtype: 1,
        ..QueryCtx::default()
    };
    match m.match_bounds(name, &a) {
        Ok(r) => held(&r),
        Err(bounds) => {
            let mut matches = bounds.iter().flat_map(|r| &r.matches);
            if matches.any(|x| m.rules().get(x.rule).is_some_and(|r| r.spec.dnsrewrite.is_some())) {
                return None;
            }
            let [most, least] = &*bounds;
            held(most).filter(|h| held(least) == Some(*h))
        }
    }
}

/// True when only the bundle's order of its `$dnsrewrite` rules says whether `r`, `m`'s answer for `name`,
/// holds the name. Any rewrite that answers does, whichever it is, but one of the name to itself. And
/// one of two different exceptions can cancel the other, so that a rewrite stays.
fn order_decides(m: &BundleMatcher, r: &picket_rules::MatchResult, name: &str) -> bool {
    // As the matcher reads it: a record can name it with its last dot.
    let name = name.trim_end_matches('.');
    let (mut exceptions, mut rewritten, mut to_itself) = (HashSet::new(), false, false);
    for matched in &r.matches {
        let Some(rule) = m.rules().get(matched.rule) else {
            continue;
        };
        match &rule.spec.dnsrewrite {
            Some(rewrite) if rule.is_exception() => {
                exceptions.insert((rule.is_important(), rewrite));
            }
            Some(rewrite) => {
                rewritten = true;
                to_itself |= rewrite
                    .cname
                    .as_deref()
                    .is_some_and(|to| to.eq_ignore_ascii_case(name));
            }
            None => {}
        }
    }
    (to_itself || rewritten && exceptions.len() > 1) && rewrite_order_decides(m, r)
}

/// Each exclusion of a block bundle: the entity (`lookup_provider` or `profile`), its id, the field
/// and the bundle.
fn block_exclusions(m: &Model) -> Vec<(&'static str, &str, &'static str, &str)> {
    let providers = m.lookup_providers.values().flat_map(|p| {
        let list = &p.settings.scope.exclude_bundles;
        list.iter().map(move |b| {
            (
                "lookup_provider",
                p.id.as_str(),
                "scope.exclude_bundles",
                b.as_str(),
            )
        })
    });
    let profiles = m.profiles.values().flat_map(|p| {
        p.edge.lookup_providers.iter().flat_map(move |a| {
            a.exclude_bundles.iter().map(move |b| {
                (
                    "profile",
                    p.id.as_str(),
                    "lookup_providers.exclude_bundles",
                    b.as_str(),
                )
            })
        })
    });
    providers
        .chain(profiles)
        .filter(|(.., b)| m.bundles.get(*b).is_some_and(|d| spec::isolates_feeds(d.purpose)))
        .collect()
}

/// True when a lookup exclusion names block bundle `bundle`.
pub fn excludes(c: &rusqlite::Connection, bundle: &str) -> anyhow::Result<bool> {
    let m = crate::config::store::load_selected(c, None, &Default::default())?;
    Ok(block_exclusions(&m).iter().any(|(.., b)| *b == bundle))
}

/// The errors of a change from `before` to `after` that excludes from lookups the names of a block
/// bundle whose current version, or one an edge still runs, couldn't apply an exception or a block
/// (`docs/decisions/0310-feed-local-exceptions.md`): names its feeds don't block would go unchecked,
/// or names they do would be sent to the provider. Later versions are the build's to refuse.
pub fn exclusion_issues(
    c: &rusqlite::Connection,
    before: &Model,
    after: &Model,
) -> anyhow::Result<Vec<Issue>> {
    let had = block_exclusions(before);
    let added: Vec<_> = block_exclusions(after)
        .into_iter()
        .filter(|x| !had.contains(x))
        .collect();
    if added.is_empty() {
        return Ok(Vec::new());
    }
    let running = crate::compiler::retention::reported_heads(c)?;
    let mut st = c.prepare(
        "SELECT v.head_id, EXISTS (SELECT 1 FROM bundle_heads b
             WHERE b.bundle_id = v.bundle_id AND b.head_id = v.head_id)
         FROM bundle_versions v WHERE v.bundle_id = ?1 AND v.left_out > 0",
    )?;
    let mut out = Vec::new();
    for (entity, id, field, bundle) in added {
        let lossy: Vec<(String, bool)> = st
            .query_map([bundle], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?;
        let in_use = |head: &str| {
            running
                .get(bundle)
                .is_some_and(|hs| hs.iter().any(|h| !h.is_empty() && head.starts_with(h.as_str())))
        };
        if lossy.iter().any(|(head, current)| *current || in_use(head)) {
            out.push(Issue {
                severity: Severity::Error,
                entity: entity.into(),
                id: id.into(),
                field: Some(field.into()),
                code: "scope_bundle_incomplete".into(),
                message: format!(
                    "{bundle:?} leaves out rules or exceptions of its feeds, as its alerts say: names the rules block could be sent to the lookup provider, and names the exceptions allow would never be looked up. If only exceptions are left out, use a lookup scope bundle of the same feeds"
                ),
            });
        }
    }
    Ok(out)
}

/// True when `name` is in the provider's and the attachment's scope (module docs).
pub fn in_scope(
    c: &rusqlite::Connection,
    entries: &Entries,
    model: &Model,
    p: &LookupProviderDef,
    att: &LookupAttachment,
    name: &str,
) -> crate::entries::Result<bool> {
    for b in p
        .settings
        .scope
        .exclude_bundles
        .iter()
        .chain(att.exclude_bundles.iter())
    {
        if in_bundle(c, entries, model, b, name, true)? {
            return Ok(false);
        }
    }
    for list in [&p.settings.scope.include_bundles, &att.include_bundles] {
        if list.is_empty() {
            continue;
        }
        let mut any = false;
        for b in list {
            if in_bundle(c, entries, model, b, name, false)? {
                any = true;
                break;
            }
        }
        if !any {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Why no call is made for `name` on behalf of `profiles` (core.md §7 Sources (b): "within the
/// attachment's and the provider's scope"; edge.md §10 Scope): `not_attached` when none of them
/// attaches the provider any more, `out_of_scope` when every attachment's or the provider's scope
/// keeps the name out. `None`: one of them attaches it and the name is in scope.
pub fn call_skip(
    c: &rusqlite::Connection,
    entries: &Entries,
    model: &Model,
    provider: &str,
    p: &LookupProviderDef,
    profiles: &[String],
    name: &str,
) -> crate::entries::Result<Option<&'static str>> {
    let mut why = "not_attached";
    for pid in profiles {
        let Some(att) = model
            .profiles
            .get(pid)
            .and_then(|prof| prof.edge.lookup_providers.iter().find(|a| a.provider == provider))
        else {
            continue;
        };
        if in_scope(c, entries, model, p, att, name)? {
            return Ok(None);
        }
        why = "out_of_scope";
    }
    Ok(Some(why))
}

/// True when the provider calls for a query of `qtype` (`scope.qtypes`; edge.md §10: an empty list
/// calls for none).
pub fn calls_for(p: &LookupProviderDef, qtype: &str) -> bool {
    p.settings
        .scope
        .qtypes
        .iter()
        .any(|t| t.eq_ignore_ascii_case(qtype))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cached(key: &str, bytes: usize, regex_bytes: usize) -> Cached {
        let p = Patterns {
            rules: Arc::new([]),
            feeds: Arc::new([]),
            past: LeftOutRules::default(),
            local: None,
            left_out: HashSet::new(),
            cuts: HashMap::new(),
            matcher: None,
            bytes,
            regex_bytes: AtomicUsize::new(regex_bytes),
        };
        (key.into(), Arc::new(Some(p)))
    }

    /// The cached bundles stay within their bytes, regexes included: the heaviest go first, and the
    /// one in use stays even alone past the bound.
    #[test]
    fn cached_patterns_stay_within_their_bytes() {
        let all = || {
            VecDeque::from([
                cached("small", 10, 0),
                cached("large", 10, 50),
                cached("larger", 60, 10),
                ("past".to_string(), Arc::new(None)),
            ])
        };
        for (keep, max, left) in [
            ("small", 140, &["small", "large", "larger", "past"][..]),
            ("small", 139, &["small", "large", "past"]),
            ("larger", 139, &["small", "larger", "past"]),
            ("larger", 5, &["larger", "past"]),
        ] {
            let mut q = all();
            trim(&mut q, keep, max);
            let keys: Vec<&str> = q.iter().map(|(k, _)| k.as_str()).collect();
            assert_eq!(keys, left, "{keep} within {max}");
        }
    }
}
