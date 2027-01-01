//! What uses a feed, by effect: whom its rules block or allow for, and the lookup providers its
//! names are sent to or kept from. It tells whoever edits the feed what the edit reaches, and
//! counts only what takes effect: the rule types the feed keeps and a bundle takes from it, trials
//! apart from blocks, and a provider's own scope only where a profile attaches the provider.
//!
//! A feed that is off still counts: its bundles keep the entries it has.

use std::collections::BTreeSet;

use picket_rules::RuleType;
use schemars::JsonSchema;
use serde::Serialize;

use super::types::TypeCounts;
use crate::compiler::spec::{Spec, rule_type};
use crate::config::applies::format_info;
use crate::config::model::{BundlePurpose, FeedDef, Mode, Model, ProfileDef};

/// `GET feeds/{id}/uses`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, JsonSchema)]
pub struct FeedUses {
    /// Profiles that block what the feed's rules match.
    pub blocks: Vec<ProfileUse>,
    /// Profiles that have the feed on trial: matches are counted, nothing is blocked.
    pub trials: Vec<ProfileUse>,
    /// Profiles that allow what its rules match.
    pub allows: Vec<ProfileUse>,
    /// Lookup providers limited to bundles that hold the feed: a name it matches can be sent to
    /// them, unless a list decides it first or another limit leaves it out.
    pub sent_to: Vec<ProviderUse>,
    /// Lookup providers that leave out a bundle that holds the feed: a name it matches is not
    /// looked up there, also where it is in a bundle of `sent_to`.
    pub kept_from: Vec<ProviderUse>,
    /// Block bundles that leave out of their feeds from a provider what the feed lists.
    pub ignored_in: Vec<String>,
    /// The other bundles that hold the feed: reference data, rules files, and those no profile uses
    /// or that take none of its rules.
    pub other_bundles: Vec<String>,
}

/// A profile and the bundles through which the feed acts on it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct ProfileUse {
    pub profile: String,
    pub bundles: Vec<String>,
}

/// A lookup provider, the profiles that attach it so, and the bundles its scope or theirs names.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct ProviderUse {
    pub provider: String,
    pub profiles: Vec<String>,
    pub bundles: Vec<String>,
}

/// The rule types whose entries the feed keeps, and those it still has some of (`open`): an edit that
/// drops a type can wait or fail, and an import leaves the entries that are there.
fn kept(def: &FeedDef, open: &TypeCounts) -> BTreeSet<RuleType> {
    let modes = &def.modes;
    let types = format_info(def.format).produces.into_iter().map(rule_type);
    let produced = types.filter(|t| {
        let mode = match t {
            RuleType::Dns => modes.dns.mode,
            RuleType::Ip => modes.ip.mode,
            RuleType::Browser => modes.browser.mode,
        };
        mode != Mode::Drop
    });
    let left = RuleType::ALL.into_iter().filter(|t| open.get(*t) > 0);
    produced.chain(left).collect()
}

fn add(uses: &mut Vec<ProviderUse>, provider: &str, profile: &str, bundles: Vec<String>) {
    match uses.iter_mut().find(|u| u.provider == provider) {
        Some(u) => {
            u.profiles.push(profile.to_string());
            u.bundles.extend(bundles);
            u.bundles.sort();
            u.bundles.dedup();
        }
        None => uses.push(ProviderUse {
            provider: provider.to_string(),
            profiles: vec![profile.to_string()],
            bundles,
        }),
    }
}

/// `open`: the feed's open entries per type.
pub fn of(m: &Model, def: &FeedDef, open: &TypeCounts) -> FeedUses {
    let kept = kept(def, open);
    let mut held = Vec::new();
    // Bundles with a rule of the feed, those with one for DNS, which is what a trial counts, and
    // those with one for names, which is what is looked up.
    let (mut acting, mut compiled, mut naming) = (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
    for b in m.bundles.values() {
        let spec = Spec::of(b, m);
        let Some(member) = spec.member(&def.id) else {
            continue;
        };
        held.push(b.id.clone());
        let acts = matches!(b.purpose, BundlePurpose::Block | BundlePurpose::Allow);
        if acts && member.types.iter().any(|t| kept.contains(t)) {
            acting.insert(b.id.as_str());
        }
        let types: Vec<RuleType> = spec.compiled_types(member);
        if acts && types.iter().any(|t| kept.contains(t)) {
            compiled.insert(b.id.as_str());
        }
        if kept.contains(&RuleType::Dns) && types.contains(&RuleType::Dns) {
            naming.insert(b.id.as_str());
        }
    }
    let within = |set: &BTreeSet<&str>, bundles: &mut dyn Iterator<Item = &String>| -> Vec<String> {
        let found: BTreeSet<&String> = bundles.filter(|b| set.contains(b.as_str())).collect();
        found.into_iter().cloned().collect()
    };
    let by_profile = |set: &BTreeSet<&str>, list: fn(&ProfileDef) -> &Vec<String>| -> Vec<ProfileUse> {
        let uses = m.profiles.values().map(|p| ProfileUse {
            profile: p.id.clone(),
            bundles: within(set, &mut list(p).iter()),
        });
        uses.filter(|u| !u.bundles.is_empty()).collect()
    };
    let ignores = m.bundles.values().filter(|b| {
        let ignored = m.ignore_bundle(b).into_iter().flat_map(|i| &i.feeds);
        ignored.map(|f| &f.feed).any(|f| *f == def.id)
    });
    let mut out = FeedUses {
        ignored_in: ignores.map(|b| b.id.clone()).collect(),
        blocks: by_profile(&acting, |p| &p.edge.block),
        trials: by_profile(&compiled, |p| &p.trial_bundles),
        allows: by_profile(&acting, |p| &p.edge.allow),
        ..FeedUses::default()
    };
    for p in m.profiles.values() {
        for a in &p.edge.lookup_providers {
            let Some(provider) = m.lookup_providers.get(&a.provider) else {
                continue;
            };
            let scope = &provider.settings.scope;
            let (included, excluded) = (&scope.include_bundles, &scope.exclude_bundles);
            for (uses, bundles) in [
                (&mut out.sent_to, included.iter().chain(&a.include_bundles)),
                (&mut out.kept_from, excluded.iter().chain(&a.exclude_bundles)),
            ] {
                let bundles = within(&naming, &mut { bundles });
                if !bundles.is_empty() {
                    add(uses, &a.provider, &p.id, bundles);
                }
            }
        }
    }
    let profiles = [&out.blocks, &out.trials, &out.allows];
    let named: BTreeSet<&String> = profiles
        .into_iter()
        .flatten()
        .flat_map(|u| &u.bundles)
        .chain(out.sent_to.iter().chain(&out.kept_from).flat_map(|u| &u.bundles))
        .collect();
    out.other_bundles = held.iter().filter(|b| !named.contains(b)).cloned().collect();
    out
}
