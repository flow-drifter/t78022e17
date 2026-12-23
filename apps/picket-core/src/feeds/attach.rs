//! The review of a change that puts a feed where its rules let something through: an allow bundle,
//! or a bundle that a lookup provider leaves out. A feed that reads bare names with their
//! subdomains, or `$all`, `$document` and `$popup` rules in DNS too, covers names its list never gave DNS, which blocks too
//! much in a block bundle but allows or skips a check here. Such a save is refused until it says
//! that this is meant ([`SaveOpts::accept_subdomains`]), or the feed reads lines as they are. What a
//! save accepts are the feeds and places a refusal named: one that opens others is refused again.
//! `bare_ips` and `literal_punycode` add only the addresses and names that lines give.
//!
//! Compared are the feeds' places before and after the change, whatever kind of entity it edits, so
//! the order of the edits doesn't matter: the feed into the bundle, the bundle into a provider's or
//! a profile's exclusions, or another purpose for the bundle. An edit of a feed that is in such a
//! place already is not refused: its changed rules wait for approval ([`super::replay`]), unless the
//! feed has none yet to show what they would be.
//!
//! [`SaveOpts::accept_subdomains`]: crate::config::SaveOpts::accept_subdomains

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::Connection;
use schemars::JsonSchema;
use serde::Serialize;
use serde_json::json;

use super::store;
use super::types::{AllRules, BareNames};
use crate::config::layers::{digest, parse_revision, revision_hex};
use crate::config::model::{BundleDef, BundlePurpose, Model, ReachOption, RuleType};
use crate::error::{CoreError, CoreResult};
use crate::web::error::{ApiError, ApiResult};

/// Feeds a review names; its total counts them all.
const REVIEW_FEEDS: usize = 20;

/// The feeds a change would let more through with, as `error.details` of `409 subdomains_review`
/// gives them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct SubdomainsReview {
    pub total: usize,
    /// `accept_subdomains` for the same save: it accepts these feeds, places and options, those not
    /// listed included, and no others.
    pub accept: String,
    /// The first [`REVIEW_FEEDS`] of them.
    pub feeds: Vec<WideFeed>,
}

/// A feed whose rules reach further than their lines, and its new places.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct WideFeed {
    pub feed: String,
    pub places: Vec<Place>,
    /// The options that make them.
    pub options: BTreeSet<ReachOption>,
    /// `domains_as`: the bare names of the file its entries are from; null before its first run.
    pub names: Option<BareNames>,
    /// `all_as_dns` and `important_all_as_dns`: that file's `||name^` rules with `$all`, `$document` or
    /// `$popup`; null before its first run.
    pub all_rules: Option<AllRules>,
}

/// Where a feed's rules let something through.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, JsonSchema)]
#[serde(tag = "role", rename_all = "snake_case")]
pub enum Place {
    /// An allow bundle: a name its rules match is allowed.
    Allow { bundle: String },
    /// A lookup provider leaves the bundle out, in its own scope or in one profile's: a name its
    /// rules match is not looked up there.
    LookupExclusion {
        bundle: String,
        provider: String,
        profile: Option<String>,
    },
}

/// Every feed with DNS rules in such a place.
fn places(m: &Model) -> BTreeMap<&str, BTreeSet<Place>> {
    let mut out: BTreeMap<&str, BTreeSet<Place>> = BTreeMap::new();
    let mut put = |bundle: &BundleDef, place: Place| {
        for f in &bundle.feeds {
            if m.feeds.contains_key(&f.feed)
                && f.rule_types.as_ref().is_none_or(|t| t.contains(&RuleType::Dns))
                && let Some((id, _)) = m.feeds.get_key_value(&f.feed)
            {
                out.entry(id.as_str()).or_default().insert(place.clone());
            }
        }
    };
    for b in m.bundles.values().filter(|b| b.purpose == BundlePurpose::Allow) {
        put(b, Place::Allow { bundle: b.id.clone() });
    }
    let own = m
        .lookup_providers
        .values()
        .map(|p| (&p.id, None, &p.settings.scope.exclude_bundles));
    let attached = m.profiles.values().flat_map(|p| {
        let of = move |a: &'_ picket_api::edge_config::LookupAttachment| {
            (a.provider.clone(), a.exclude_bundles.clone())
        };
        p.edge
            .lookup_providers
            .iter()
            .map(of)
            .map(move |a| (a, p.id.clone()))
    });
    for (provider, profile, bundles) in own
        .map(|(p, _, b): (_, Option<String>, _)| (p.clone(), None, b.clone()))
        .chain(attached.map(|((provider, b), profile)| (provider, Some(profile), b)))
    {
        for b in bundles.iter().filter_map(|b| m.bundles.get(b)) {
            let place = Place::LookupExclusion {
                bundle: b.id.clone(),
                provider: provider.clone(),
                profile: profile.clone(),
            };
            put(b, place);
        }
    }
    out
}

/// What a save says about the feeds it lets more through with.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Accept {
    /// Refuse the save and name them.
    #[default]
    None,
    /// [`SubdomainsReview::accept`] of a refusal.
    Named([u8; 16]),
    /// The caller reviews the whole request itself, or saves nothing.
    Unchecked,
}

impl Accept {
    pub fn parse(v: Option<&str>) -> ApiResult<Accept> {
        v.map_or(Ok(Accept::None), |v| {
            parse_revision(v).map(Accept::Named).ok_or_else(|| {
                ApiError::bad_request("accept_subdomains: `accept` of a `subdomains_review` answer's details")
            })
        })
    }
}

/// Refuses a change that lets more through than `accept` says.
pub fn check(c: &Connection, before: &Model, after: &Model, accept: Accept) -> CoreResult<()> {
    if accept == Accept::Unchecked {
        return Ok(());
    }
    match review(c, before, after)? {
        Some(found) if accept != Accept::Named(found.1) => {
            Err(CoreError::SubdomainsReview(Box::new(found.0)))
        }
        _ => Ok(()),
    }
}

fn reaching(m: &Model, feed: &str) -> BTreeSet<ReachOption> {
    let def = m.feeds.get(feed);
    def.map(|f| f.format_options.reaching(f.format))
        .unwrap_or_default()
}

/// The feeds whose rules reach further than their lines, by their settings or by those their
/// entries still have, and that `after` has in a place `before` doesn't; or whose edit makes them
/// such feeds before they have any entries.
pub(super) fn review(
    c: &Connection,
    before: &Model,
    after: &Model,
) -> anyhow::Result<Option<(SubdomainsReview, [u8; 16])>> {
    if before.feeds == after.feeds
        && before.bundles == after.bundles
        && before.lookup_providers == after.lookup_providers
        && before.profiles == after.profiles
    {
        return Ok(None);
    }
    let had = places(before);
    let mut feeds = Vec::new();
    let mut named = Vec::new();
    for (id, now) in places(after) {
        let set = reaching(after, id);
        let more = !set.is_subset(&reaching(before, id));
        let same = BTreeSet::new();
        let old = had.get(id).unwrap_or(&same);
        if now.is_subset(old) && !more {
            continue;
        }
        // While a deleted feed with this id is purged, the runs are that feed's.
        let (run, has_file) = match store::purge_pending(c, id)? {
            true => (None, false),
            false => (store::latest_applied(c, id)?, store::has_applied(c, id)?),
        };
        let mut options = set;
        if let Some(read) = run.as_ref().and_then(|r| r.params.as_ref()) {
            options.extend(read.reaching());
        }
        if options.is_empty() {
            continue;
        }
        // Without a file there is nothing to read again and show, only what comes next.
        let edited = more && !has_file;
        let new: Vec<Place> = now.into_iter().filter(|p| edited || !old.contains(p)).collect();
        if new.is_empty() {
            continue;
        }
        // An id can pass to another file's feed.
        let source = after.feeds.get(id).map(|f| (&f.provider, &f.file));
        named.push(json!([id, source, new, options]));
        if feeds.len() < REVIEW_FEEDS {
            let parse = run.map(|r| r.parse.unwrap_or_default());
            let (names, all_rules) = parse.map(|p| (p.bare_names, p.all_rules)).unzip();
            feeds.push(WideFeed {
                feed: id.to_string(),
                places: new,
                names: names.filter(|_| options.contains(&ReachOption::DomainsAs)),
                all_rules: all_rules.filter(|_| {
                    options.contains(&ReachOption::AllAsDns)
                        || options.contains(&ReachOption::ImportantAllAsDns)
                }),
                options,
            });
        }
    }
    if named.is_empty() {
        return Ok(None);
    }
    let accept = digest(&json!(named));
    let out = SubdomainsReview {
        total: named.len(),
        accept: revision_hex(accept),
        feeds,
    };
    Ok(Some((out, accept)))
}
