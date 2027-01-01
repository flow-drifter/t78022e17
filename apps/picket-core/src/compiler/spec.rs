//! What a build compiles (bundles.md §1–§2): the bundle definition as the compiler reads it, its
//! definition hash, and the feed runs a build snapshots.
//!
//! **Members:** each feed entry of the definition, in definition order (its `position` is the
//! bundle order's first key, bundles.md §2 "Determinism"), with the rule types the bundle takes
//! from it (`rule_types`, default every type the feed stores) and its tier.
//!
//! **Definition hash:** the BLAKE3 of the canonical JSON of what changes compiled output: the
//! purpose, the members (feed, rule types, tier), `max_shard_keys`, `hot_max_mib`, the bundle file
//! format and [`COMPILER_VERSION`]. The feeds of its ignore bundle aren't in it: a build compares what they held
//! at the last build with what they hold, whichever they are ([`super::ignore`]). A changed hash makes the next build recompute every key
//! (bundles.md §2 "After a definition change"); a changed format rebuilds every shard (§4).
//!
//! **Snapshot:** a build reads each member feed as it stood at that feed's newest run that
//! changed entries (`applied` or `expired`, tombstoned `#` ids never match a member), through the
//! replay predicate `first_run ≤ r < removed_run` (storage.md §3). Reads between heavy steps then
//! see one consistent state even when a feed run lands in between: its additions have a newer
//! `first_run`, and the rows it closes a newer `removed_run`.

use std::collections::BTreeMap;

use picket_rules::RuleType;
use serde_json::json;

use crate::config::model::{BundleDef, BundlePurpose, FeedDef, Model, Tier};
use crate::entries::{Entries, Snapshot};

/// Included in every definition hash. Version 4 resolves `$badfilter` within each feed of a block
/// bundle; version 6 gives a block the own name of an `@@||name^|` above it as its exclusion; version
/// 7 applies exceptions for IPv6 addresses, and those with a pattern block's own text; version 8
/// files a line read as a browser and a DNS rule once in urlfilter's rewrite order; version 9
/// holds a pattern that several feeds list once; version 10 counts combinations of rules with
/// conditions for their limit; version 11 holds text and wildcard rules without an automaton, at their
/// own cost; version 12 checks blocks against reference and allow bundles with any number of names;
/// version 13 counts combinations of an exclusion and a condition for the limit of version 10; version 14
/// looks for hostname globs by the longest text between their stars; version 15 doesn't count a pattern
/// as one that can match an address if the address had to hold both a dot and a hex letter or a colon;
/// version 16 applies no more than 1,024 wildcard exceptions to a block of one name; version 17 keeps
/// public suffixes and names of one label out of the cold part; version 18 charges and builds a regex for
/// ASCII text alone, and writes one star for a run of them in an exclusion; version 19 keeps no sets of
/// conditions for bundles without an edge bundle; version 20 limits the patterns that one text makes a
/// lookup run; version 21 counts them by a longer start, and none in a lookup scope;
/// version 22 leaves out those past the most that a bundle holds; version 23 charges a regex that is only a text
/// as one, and builds no lookup scope that loses rules.
pub const COMPILER_VERSION: u32 = 23;

/// One feed of a bundle, as the compiler reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Member {
    pub feed: String,
    /// The feed's place in the definition (bundle order).
    pub position: u32,
    /// The rule types the bundle takes from it.
    pub types: Vec<RuleType>,
    pub tier: Tier,
    /// A downloaded (not manual) feed: its allows raise `broad_allow`, it counts for allow
    /// overrides, and its rules can be ignored ([`super::ignore`]).
    pub downloaded: bool,
}

impl Member {
    pub fn takes(&self, t: RuleType) -> bool {
        self.types.contains(&t)
    }
}

/// A bundle as one build compiles it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Spec {
    pub id: String,
    pub purpose: BundlePurpose,
    pub members: Vec<Member>,
    /// The feeds of its ignore bundle ([`super::ignore`]).
    pub ignores: Vec<String>,
    pub max_shard_keys: u64,
    pub hot_max_mib: Option<u32>,
    pub pattern_budget: usize,
    pub def_hash: String,
}

impl Spec {
    /// The compiler's view of `def` within `model` (feeds the model doesn't hold are left out: a
    /// definition naming a deleted feed is refused on save, and a stale snapshot just skips it).
    pub fn of(def: &BundleDef, model: &Model) -> Spec {
        let mut members = Vec::new();
        for (i, f) in def.feeds.iter().enumerate() {
            let feed = model.feeds.get(&f.feed);
            let types: Vec<RuleType> = match &f.rule_types {
                Some(ts) => {
                    let mut v: Vec<RuleType> = ts.iter().map(|t| rule_type(*t)).collect();
                    v.sort();
                    v.dedup();
                    v
                }
                None => RuleType::ALL.to_vec(),
            };
            members.push(Member {
                feed: f.feed.clone(),
                position: u32::try_from(i).unwrap_or(u32::MAX),
                types,
                tier: if def.purpose == BundlePurpose::Block {
                    f.tier.unwrap_or(Tier::Hot)
                } else {
                    Tier::Hot
                },
                downloaded: feed.is_some_and(|f| !f.is_manual()),
            });
        }
        let mut s = Spec {
            id: def.id.clone(),
            purpose: def.purpose,
            members,
            ignores: model
                .ignore_bundle(def)
                .map(|b| {
                    // A provider's list could let names through.
                    let manual = |f: &&String| model.feeds.get(*f).is_some_and(FeedDef::is_manual);
                    b.feeds.iter().map(|f| &f.feed).filter(manual).cloned().collect()
                })
                .unwrap_or_default(),
            max_shard_keys: def.max_shard_keys,
            pattern_budget: (def.pattern_budget_mib as usize) << 20,
            hot_max_mib: if def.purpose == BundlePurpose::Block {
                def.hot_max_mib
            } else {
                None
            },
            def_hash: String::new(),
        };
        s.def_hash = s.hash();
        s
    }

    fn hash(&self) -> String {
        self.hash_with(COMPILER_VERSION)
    }

    /// The definition hash as compiler version `compiler` computes it.
    fn hash_with(&self, compiler: u32) -> String {
        let feeds: Vec<serde_json::Value> = self
            .members
            .iter()
            .map(|m| {
                json!({
                    "feed": m.feed,
                    "types": m.types.iter().map(|t| t.as_str()).collect::<Vec<_>>(),
                    "tier": m.tier.as_str(),
                })
            })
            .collect();
        let v = json!({
            "purpose": self.purpose.as_str(),
            "feeds": feeds,
            "max_shard_keys": self.max_shard_keys,
            "hot_max_mib": self.hot_max_mib,
            "pattern_budget": self.pattern_budget,
            "format": picket_bundle::FORMAT,
            "compiler": compiler,
        });
        picket_api::ids::object_id(&picket_api::ids::canonical_json(&v))
    }

    /// This spec with each member's tier from `tier_of` and `hot_max_mib` replaced, its
    /// definition hash recomputed: the split a build applies while a proposed one waits for its
    /// dry run (bundles.md §2 Tiering, [`super::tier::effective_spec`]).
    pub fn with_tiering(&self, tier_of: impl Fn(&str) -> Tier, hot_max_mib: Option<u32>) -> Spec {
        let mut s = self.clone();
        if s.purpose == BundlePurpose::Block {
            for m in &mut s.members {
                m.tier = tier_of(&m.feed);
            }
            s.hot_max_mib = hot_max_mib;
        }
        s.def_hash = s.hash();
        s
    }

    /// Every feed that a build reads: the members, and those of the ignore bundle.
    pub fn feeds(&self) -> impl Iterator<Item = &str> {
        let members = self.members.iter().map(|m| m.feed.as_str());
        members.chain(self.ignores.iter().map(String::as_str))
    }

    /// The member for a feed id.
    pub fn member(&self, feed: &str) -> Option<&Member> {
        self.members.iter().find(|m| m.feed == feed)
    }

    /// The rule types this bundle's edge (or core-only) compiled form takes: `scope` bundles count
    /// only `dns` rules (bundles.md §1), browser rules never reach a compiled bundle, and an `ids`
    /// bundle compiles none (it only serves its rules file), nor does an `ignore` bundle.
    pub fn compiled_types(&self, m: &Member) -> Vec<RuleType> {
        m.types
            .iter()
            .copied()
            .filter(|t| {
                *t != RuleType::Browser && !matches!(self.purpose, BundlePurpose::Ids | BundlePurpose::Ignore)
            })
            .filter(|t| self.purpose != BundlePurpose::LookupScope || *t == RuleType::Dns)
            .collect()
    }

    /// True when the bundle has an edge bundle: not a warn, IDS or ignore bundle. One without `dns` and `ip`
    /// rules has an empty one, so that an edge can tell it from one that isn't built yet: a lookup scope
    /// that names the latter is held back (#2496).
    pub fn has_edge_bundle(&self) -> bool {
        !matches!(
            self.purpose,
            BundlePurpose::Reference | BundlePurpose::Ids | BundlePurpose::Ignore
        )
    }

    /// True when the bundle compiles keys at all (warn bundles do, for warning checks, but
    /// publish no head).
    pub fn compiles(&self) -> bool {
        self.members.iter().any(|m| !self.compiled_types(m).is_empty())
    }

    /// True when some member's `browser` rules make a browser list (bundles.md §8).
    pub fn has_browser_list(&self) -> bool {
        matches!(self.purpose, BundlePurpose::Block | BundlePurpose::Allow)
            && self.members.iter().any(|m| m.takes(RuleType::Browser))
    }

    /// Each member feed's tier.
    pub fn tiers(&self) -> BTreeMap<String, Tier> {
        self.members.iter().map(|m| (m.feed.clone(), m.tier)).collect()
    }

    /// A block bundle with a cold part possible (bundles.md §1 Tiers).
    pub fn cold_capable(&self) -> bool {
        self.purpose == BundlePurpose::Block
            && self.members.iter().any(|m| match m.tier {
                Tier::Cold => true,
                Tier::Auto => self.hot_max_mib.is_some(),
                Tier::Hot => false,
            })
    }

    /// A hit can promote a cold key only when this split can place an auto key cold.
    pub fn can_promote(&self) -> bool {
        self.purpose == BundlePurpose::Block
            && self.hot_max_mib.is_some()
            && self.members.iter().any(|m| m.tier == Tier::Auto)
    }

    /// picket-rules' purpose for the reference semantics.
    pub fn rules_action(&self) -> picket_rules::BundlePurpose {
        rules_action(self.purpose)
    }

    /// True when each member feed's `$badfilter` rules cancel only its own rules.
    pub fn isolates_feeds(&self) -> bool {
        isolates_feeds(self.purpose)
    }
}

/// True for a block bundle, whose feeds may come from providers that don't know of each other: a
/// `$badfilter` rule cancels rules of its own feed only. The feeds of every other bundle act as
/// one list.
pub fn isolates_feeds(a: BundlePurpose) -> bool {
    a == BundlePurpose::Block
}

/// picket-rules' bundle purpose for a config purpose (warn and scope bundles match like block ones:
/// a name is "in" them when a rule would block it).
pub fn rules_action(a: BundlePurpose) -> picket_rules::BundlePurpose {
    match a {
        BundlePurpose::Allow => picket_rules::BundlePurpose::Allow,
        BundlePurpose::LookupScope => picket_rules::BundlePurpose::LookupScope,
        BundlePurpose::Block | BundlePurpose::Reference | BundlePurpose::Ids | BundlePurpose::Ignore => {
            picket_rules::BundlePurpose::Block
        }
    }
}

pub fn rule_type(t: crate::config::model::RuleType) -> RuleType {
    match t {
        crate::config::model::RuleType::Dns => RuleType::Dns,
        crate::config::model::RuleType::Ip => RuleType::Ip,
        crate::config::model::RuleType::Browser => RuleType::Browser,
    }
}

/// Feed id → the run a build reads it at.
pub type Runs = BTreeMap<String, i64>;

/// The run to read each of the spec's feeds at now ([`Entries::snapshot`]), with the pin that keeps
/// those runs readable: hold it for as long as the runs are read.
pub fn snapshot(entries: &Entries, spec: &Spec) -> Snapshot {
    entries.snapshot(spec.feeds())
}

/// Member feeds in `changed` that have newer entry changes than `built` (or are absent from
/// `built`). Sorted by feed id because `Runs` is a `BTreeMap`.
pub fn behind_feeds(built: &Runs, changed: &Runs) -> Vec<String> {
    changed
        .iter()
        .filter(|(f, ch)| built.get(*f).is_none_or(|&r| r < **ch))
        .map(|(f, _)| f.clone())
        .collect()
}

/// True when `built` covers the same member feed set as `changed` and every member's recorded
/// run is at or past its latest entry-changing run.
pub fn feeds_up_to_date(built: &Runs, changed: &Runs) -> bool {
    built.len() == changed.len()
        && changed
            .iter()
            .all(|(f, ch)| built.get(f).is_some_and(|&r| r >= *ch))
}

/// Parses a stored `{feed: run}` object (`feed_runs_json`).
pub fn parse_runs(s: &str) -> Runs {
    serde_json::from_str::<BTreeMap<String, serde_json::Value>>(s)
        .map(|m| {
            m.into_iter()
                .filter_map(|(k, v)| v.as_i64().map(|r| (k, r)))
                .collect()
        })
        .unwrap_or_default()
}

/// The `{feed: run}` JSON stored with a build and a version.
pub fn runs_json(r: &Runs) -> String {
    serde_json::to_string(r).unwrap_or_else(|_| "{}".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::model::{BundleFeed, FeedDef, RuleType as CRuleType};

    fn model() -> Model {
        let mut m = Model::default();
        for f in ["a", "b"] {
            m.feeds.insert(
                f.into(),
                FeedDef {
                    id: f.into(),
                    provider: Some("lists".into()),
                    file: Some(format!("{f}.txt")),
                    ..Default::default()
                },
            );
        }
        m
    }

    #[test]
    fn hash_follows_what_changes_output() {
        let m = model();
        let mut def = BundleDef {
            id: "b".into(),
            name: "B".into(),
            feeds: vec![
                BundleFeed {
                    feed: "a".into(),
                    ..Default::default()
                },
                BundleFeed {
                    feed: "b".into(),
                    rule_types: Some(vec![CRuleType::Ip, CRuleType::Dns]),
                    tier: Some(Tier::Cold),
                },
            ],
            ..Default::default()
        };
        let s1 = Spec::of(&def, &m);
        assert_eq!(s1.members[1].types, vec![RuleType::Dns, RuleType::Ip]);
        assert!(s1.cold_capable());
        def.name = "renamed".into();
        assert_eq!(
            Spec::of(&def, &m).def_hash,
            s1.def_hash,
            "a name changes no output"
        );
        def.feeds.swap(0, 1);
        assert_ne!(
            Spec::of(&def, &m).def_hash,
            s1.def_hash,
            "feed order is bundle order"
        );
        def.feeds.swap(0, 1);
        def.max_shard_keys = 5;
        assert_ne!(Spec::of(&def, &m).def_hash, s1.def_hash);
        // A bundle built by compiler 1, which skipped restricted rules with an empty pattern, is
        // behind: its next build is a full one.
        assert_ne!(s1.hash_with(1), s1.def_hash);
    }

    #[test]
    fn scope_takes_dns_only_and_warn_has_no_edge_bundle() {
        let m = model();
        let mut def = BundleDef {
            id: "s".into(),
            purpose: BundlePurpose::LookupScope,
            feeds: vec![BundleFeed {
                feed: "a".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let s = Spec::of(&def, &m);
        assert_eq!(s.compiled_types(&s.members[0]), vec![RuleType::Dns]);
        assert!(s.has_edge_bundle() && !s.has_browser_list());
        def.feeds.clear();
        assert!(Spec::of(&def, &m).has_edge_bundle(), "an empty one");
        def.feeds = vec![BundleFeed {
            feed: "a".into(),
            ..Default::default()
        }];
        def.purpose = BundlePurpose::Reference;
        let w = Spec::of(&def, &m);
        assert!(!w.has_edge_bundle() && w.compiles());
        // An IDS bundle only serves its rules file (#316): nothing compiles, nothing reaches an
        // edge, no browser list.
        def.purpose = BundlePurpose::Ids;
        let i = Spec::of(&def, &m);
        assert!(i.compiled_types(&i.members[0]).is_empty());
        assert!(!i.has_edge_bundle() && !i.compiles() && !i.has_browser_list());
        assert_eq!(
            parse_runs(&runs_json(&Runs::from([("a".into(), 7)]))),
            Runs::from([("a".into(), 7)])
        );
    }
}
