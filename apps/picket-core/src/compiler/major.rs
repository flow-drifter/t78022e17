//! The warning that a feed of a block bundle blocks a major site ([`SITES`]).
//!
//! The comparison with reference bundles ([`super::warn`]) reads the keys a feed blocks, so it misses
//! wildcards and regexes. This check asks what a query would get: each site's name is decided by the
//! reference matcher from the rules of one feed that the bundle holds, after the feed's `$badfilter`
//! rules and exceptions, and without what the build leaves out. Only a plain block counts, for a query
//! of type A from a client without a name or a tag. Which of several `$dnsrewrite` rules on one name
//! answers can depend on rules this check doesn't read; that decides about a block only when one of
//! them names the site itself as its target.
//!
//! It runs in every build for every feed, since one feed's edit can push another's pattern out of the
//! budget, and in [`super::warn::ResolveJob`] when `safety_checks.major_sites` is turned on. What it finds
//! is one open alert for a bundle and feed, whose text follows each check. It changes no decision.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};

use picket_rules::matcher::{Outcome, PatternRegex, RegexProvider, pattern_places};
use picket_rules::name::reverse_dotted;
use picket_rules::{QueryCtx, Rule};
use rusqlite::{Connection, params};
use serde_json::json;

use super::assemble::{ADMIT_PER_STEP, Admitting, CostedAdmission};
use super::compile::{LeftOutRules, admission_digest};
use super::guard::aggregate_key;
use super::source::{LocalByFeed, OrderKey, Row, View, badfilter_effects, cuts, matcher_by_feed};
use super::{BuildCx, Compiler};
use crate::alerts::{Alerts, Changes, RaiseSpec, Severity, names};

/// The bytes of a rule's text the alert keeps.
const RULE_BYTES: usize = 200;
/// The sites the alert's title names.
const TITLE_SITES: usize = 3;
/// The bytes a regex's search cache keeps beyond those of a fresh one.
const CACHE_GROWTH: usize = 4096;
/// Labels that stand for any name below a delivery domain.
const MADE_UP: [&str; 2] = ["picket-probe", "probe-picket"];

/// A major site: `google.com` for the name itself, `*.gstatic.com` for the names below it in general.
struct Site {
    text: &'static str,
    /// The names that are all blocked when the site is.
    names: Vec<String>,
}

/// The sites of `major_sites.txt`.
static SITES: LazyLock<Vec<Site>> = LazyLock::new(|| {
    include_str!("major_sites.txt")
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|text| Site {
            text,
            names: match text.strip_prefix("*.") {
                Some(name) => MADE_UP.iter().map(|label| format!("{label}.{name}")).collect(),
                None => vec![text.to_string()],
            },
        })
        .collect()
});

/// A site a feed blocks, and a rule that does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hit {
    pub site: &'static str,
    pub rule: String,
    pub line: Option<i64>,
}

/// The sites each feed blocks; no feed without one.
pub type Found = BTreeMap<String, Vec<Hit>>;

/// What the feeds of `view`'s block bundle block. `local`: their exceptions. `None` when the bundle has
/// more patterns than a build takes. It reads the keys at and above the sites and the bundle's patterns.
pub fn check(
    view: &View<'_>,
    c: &Connection,
    compiler: &Compiler,
    local: Option<&LocalByFeed>,
) -> anyhow::Result<Option<Found>> {
    let mut bad = 0u64;
    let Ok(patterns) = view.patterns_and_exceptions(c, view.pattern_cap(), &mut bad)? else {
        return Ok(None);
    };
    // The build remembers its admission by the patterns without these.
    let (exceptions, patterns): (Vec<Row>, Vec<Row>) = patterns.into_iter().partition(|r| view.is_carried(r));
    let past = past_budget(view, compiler, &patterns);
    let past: HashSet<OrderKey> = past.into_iter().map(|i| patterns[i].order.clone()).collect();
    let mut rows = patterns;
    rows.extend(exceptions);
    let keys: BTreeSet<String> = SITES
        .iter()
        .flat_map(|site| &site.names)
        .flat_map(|name| {
            name.match_indices('.')
                .map(|(i, _)| &name[i + 1..])
                .chain([name.as_str()])
        })
        .map(reverse_dotted)
        .collect();
    for key in &keys {
        rows.extend(view.key_rules(c, key, &mut bad)?);
    }
    // Which of several rewrites answers depends on their order.
    rows.sort_by(|a, b| a.order.cmp(&b.order));
    let mut left_out = LeftOutRules::of(view, c, local)?.left_out(view.spec.purpose, &rows);
    left_out.extend((0..rows.len()).filter(|&i| past.contains(&rows[i].order)));
    let mut cut = local.map(|l| cuts(l, &rows)).unwrap_or_default();
    let mut by_feed: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (i, row) in rows.iter().enumerate() {
        by_feed.entry(&row.feed).or_default().push(i);
    }
    let regexes: Arc<dyn RegexProvider> = Arc::new(Regexes::default());
    let ctx = QueryCtx {
        qtype: 1,
        ..QueryCtx::default()
    };
    let mut found = Found::new();
    for (feed, own) in by_feed {
        let blocks = |i: &usize| {
            let rule = &rows[*i].rule;
            !rule.is_exception() && !rule.is_badfilter() && !left_out.contains(i)
        };
        if !own.iter().any(blocks) {
            continue;
        }
        let rules: Vec<Rule> = own.iter().map(|&i| rows[i].rule.clone()).collect();
        let place = |i: usize| own.binary_search(&i).ok();
        let own_cut: HashMap<usize, String> = own
            .iter()
            .enumerate()
            .filter_map(|(at, i)| cut.remove(i).map(|name| (at, name)))
            .collect();
        let matcher = matcher_by_feed(view.spec.purpose, rules, &vec![(); own.len()])
            .with_rules_left_out(left_out.iter().filter_map(|&i| place(i)))
            .with_cuts(own_cut)
            .with_public_suffix_list(crate::psl::rules_list())
            .with_regex_provider(regexes.clone());
        for site in SITES.iter() {
            let mut rule = None;
            let blocked = site.names.iter().all(|name| {
                let r = matcher.match_dotted(name, &ctx);
                rule = rule.or_else(|| r.decisive().next().map(|m| m.rule));
                r.outcome == Outcome::Block
            });
            let Some(row) = rule.filter(|_| blocked).map(|at| &rows[own[at]]) else {
                continue;
            };
            let (raw, line) = view
                .raw_of(c, row)?
                .unwrap_or_else(|| (row.order.key.clone(), None));
            found.entry(feed.to_string()).or_default().push(Hit {
                site: site.text,
                rule: crate::util::sanitize_for_message(&raw, RULE_BYTES),
                line,
            });
        }
    }
    Ok(Some(found))
}

/// The regexes a check has built: equal patterns of several feeds share one, built when a site's name
/// holds its shortcut. Those admitted fit the bundle's pattern budget, so all are kept until the check ends.
#[derive(Default)]
struct Regexes(Mutex<HashMap<String, Option<PatternRegex>>>);

impl RegexProvider for Regexes {
    fn is_match(&self, source: &str, haystack: &str) -> bool {
        let mut built = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let regex = built
            .entry(source.to_string())
            .or_insert_with(|| PatternRegex::build(source));
        regex.as_ref().is_some_and(|regex| {
            let hit = regex.is_match(haystack);
            // The budget counts a fresh cache.
            if regex.growth() > CACHE_GROWTH {
                regex.reset_cache();
            }
            hit
        })
    }
}

/// The indices of `patterns`, the bundle's in bundle order, that its build leaves out as over the pattern
/// budget or too large: from the admission the last build remembered, or worked out when there is none.
fn past_budget(view: &View<'_>, compiler: &Compiler, patterns: &[Row]) -> HashSet<usize> {
    let spec = view.spec;
    let (purpose, isolates) = (spec.rules_action(), spec.isolates_feeds());
    let digest = admission_digest(purpose, isolates, patterns, spec.pattern_budget);
    let admission = compiler.admission(&spec.id, &digest).unwrap_or_else(|| {
        let effects = badfilter_effects(isolates, patterns);
        let places = pattern_places(purpose, isolates, patterns.iter().map(|r| &r.rule), &effects);
        let mut admitting = Admitting::new(purpose, spec.pattern_budget);
        while !admitting.step_by(patterns.len(), |i| &patterns[i].rule, &places, ADMIT_PER_STEP) {}
        let admission = CostedAdmission::of(admitting, &places.copies);
        compiler.remember_admission(&spec.id, digest, admission.clone());
        admission
    });
    let admission = admission.admission();
    admission
        .over_budget
        .iter()
        .chain(&admission.too_large)
        .copied()
        .chain(admission.past_limits.iter().map(|p| p.0))
        .collect()
}

/// The dedupe key of the alert about `feed` in `bundle`.
fn key(bundle: &str, feed: &str) -> String {
    aggregate_key(bundle, &format!("major_site:{feed}"))
}

fn alert(bundle: &str, feed: &str, hits: &[Hit]) -> RaiseSpec {
    let named: Vec<&str> = hits.iter().take(TITLE_SITES).map(|h| h.site).collect();
    let more = match hits.len().saturating_sub(TITLE_SITES) {
        0 => String::new(),
        n => format!(" and {n} more"),
    };
    let title = format!(
        "Feed {} in bundle {} blocks major sites: {}{more}",
        names::feed(feed),
        names::bundle(bundle),
        named.join(", ")
    );
    let sites: Vec<_> = hits
        .iter()
        .map(|h| json!({"name": h.site, "rule": h.rule, "line": h.line}))
        .collect();
    let details = json!({
        "bundle": bundle, "warning": "major_site", "feed": feed, "count": hits.len(), "sites": sites,
    });
    let key = key(bundle, feed);
    RaiseSpec::new("bundle_guardrail", Severity::Warning, key, title, details)
        .bundle(bundle.to_string())
        .feed(feed.to_string())
}

/// Brings `bundle`'s alerts to what a check found: raised, refreshed while open, and resolved for the
/// feeds that block none, or are no longer in the bundle. One resolved by hand is raised again for a site
/// it didn't show. What a check found counts only while the
/// bundle exists and the check is on, since either may have changed meanwhile.
pub fn apply(
    tx: &rusqlite::Transaction<'_>,
    alerts: &Alerts,
    bundle: &str,
    found: &Found,
    now: &str,
    ch: &mut Changes,
) -> anyhow::Result<()> {
    let none = Found::new();
    let stands = super::store::incarnation(tx, bundle)?.is_some()
        && crate::settings::load(tx)?.settings.safety_checks.major_sites;
    let found = if stands { found } else { &none };
    for (feed, hits) in found {
        let spec = alert(bundle, feed, hits);
        if !Alerts::stays_resolved_in(tx, &spec, "sites", "count", false)? {
            alerts.raise_or_refresh_in(tx, &spec, ch)?;
        }
    }
    Ok(resolve_others(
        tx,
        alerts,
        Some(bundle),
        found,
        &json!({"cleared": now}),
        ch,
    )?)
}

/// Resolves the alerts of a bundle without a build.
pub fn retire(
    tx: &rusqlite::Transaction<'_>,
    alerts: &Alerts,
    bundle: &str,
    detail: &serde_json::Value,
    ch: &mut Changes,
) -> rusqlite::Result<()> {
    resolve_others(tx, alerts, Some(bundle), &Found::new(), detail, ch)
}

/// Resolves the alerts of `bundle`, or of every bundle, about feeds that `found` doesn't have.
fn resolve_others(
    tx: &rusqlite::Transaction<'_>,
    alerts: &Alerts,
    bundle: Option<&str>,
    found: &Found,
    detail: &serde_json::Value,
    ch: &mut Changes,
) -> rusqlite::Result<()> {
    let known: Vec<(String, String, String)> = tx
        .prepare(
            "SELECT dedupe_key, bundle_id, feed_id FROM alerts
             WHERE kind = 'bundle_guardrail' AND bundle_id IS NOT NULL AND feed_id IS NOT NULL
               AND (?1 IS NULL OR bundle_id = ?1) AND (state = 'open' OR resolved_by_hand = 1)",
        )?
        .query_map(params![bundle], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
        .collect::<rusqlite::Result<_>>()?;
    for (dedupe_key, bundle, feed) in known {
        if dedupe_key == key(&bundle, &feed) && !found.contains_key(&feed) {
            alerts.resolve_in(tx, &dedupe_key, Some(detail), ch)?;
        }
    }
    Ok(())
}

/// Resolves every alert of the check, which was turned off.
pub fn turned_off(
    tx: &rusqlite::Transaction<'_>,
    alerts: &Alerts,
    now: &str,
    ch: &mut Changes,
) -> rusqlite::Result<()> {
    resolve_others(tx, alerts, None, &Found::new(), &json!({"turned_off": now}), ch)
}

/// Checks `bundle` as it stands, outside a build; one that is gone, blocks nothing or isn't checked has
/// no alerts.
pub async fn recheck(cx: &BuildCx, bundle: &str) -> anyhow::Result<()> {
    let model = cx.config.model().await?;
    let spec = model
        .bundles
        .get(bundle)
        .map(|def| super::spec::Spec::of(def, &model))
        .filter(|s| model.settings.safety_checks.major_sites && s.isolates_feeds());
    let found = match spec {
        Some(spec) => {
            let (entries, compiler) = (cx.entries.clone(), cx.compiler.clone());
            cx.db
                .read(move |c| {
                    let snapshot = super::spec::snapshot(&entries, &spec);
                    let view = View::new(&entries, &spec, &snapshot.runs)?;
                    let local = view.local_exceptions(c, &mut 0)?.map(|(l, _)| l);
                    check(&view, c, &compiler, local.as_ref())
                })
                .await?
        }
        None => Some(Found::new()),
    };
    let Some(found) = found else { return Ok(()) };
    let (alerts, clock, bundle) = (cx.alerts.clone(), cx.clock.clone(), bundle.to_string());
    let ch = cx
        .db
        .write(move |c| {
            let tx = c.transaction()?;
            let mut ch = Changes::default();
            apply(&tx, &alerts, &bundle, &found, &clock.now_ts(), &mut ch)?;
            tx.commit()?;
            alerts.committed(&ch);
            Ok::<_, anyhow::Error>(ch)
        })
        .await?;
    cx.alerts.announce(ch);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_sites_are_names_of_their_own() {
        assert_eq!(SITES.len(), 95);
        let texts: BTreeSet<&str> = SITES.iter().map(|s| s.text).collect();
        assert_eq!(texts.len(), 95);
        for site in SITES.iter() {
            for name in &site.names {
                let parsed = picket_rules::RuleName::parse(name).unwrap();
                assert_eq!(parsed.as_str(), name);
            }
        }
    }
}
