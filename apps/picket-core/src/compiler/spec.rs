//! What a build compiles (bundles.md §1–§2): the bundle definition as the compiler reads it, its
//! definition hash, and the feed runs a build snapshots.
//!
//! **Members:** each feed entry of the definition, in definition order (its `position` is the
//! bundle order's first key, bundles.md §2 "Determinism"), with the rule types the bundle takes
//! from it (`rule_types`, default every type the feed stores) and its tier.
//!
//! **Definition hash:** the BLAKE3 of the canonical JSON of what changes compiled output: the
//! purpose, the members (feed, rule types, tier), `max_shard_keys`, `hot_max_mib`, the bundle file
//! format and [`COMPILER_VERSION`]. A changed hash makes the next build recompute every key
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

use crate::config::model::{BundleDef, BundlePurpose, Model, Tier};
use crate::entries::{Entries, Snapshot};

/// Bumped when the compiler's output for the same inputs changes: it is in every definition hash,
/// so each bundle's next build after an upgrade is a full one (bundles.md §2 "After a definition
/// change"). 2: rules whose pattern is empty with a restriction (`$client=…`, `$dnstype=A`) read
/// back from storage, which version 1 skipped.
pub const COMPILER_VERSION: u32 = 2;

/// One feed of a bundle, as the compiler reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Member {
    pub feed: String,
    /// The feed's place in the definition (bundle order).
    pub position: u32,
    /// The rule types the bundle takes from it.
    pub types: Vec<RuleType>,
    pub tier: Tier,
    /// A downloaded (not manual) feed: its allows raise `broad_allow`, and it counts for allow
    /// overrides (bundles.md §2–§3).
    pub downloaded: bool,
    /// The feed's category is `security` etc. (alerts name it).
    pub safety_check_against: Vec<String>,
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
    pub max_shard_keys: u64,
    pub hot_max_mib: Option<u32>,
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
                safety_check_against: feed
                    .map(|f| f.effective_safety_check_against())
                    .unwrap_or_default(),
            });
        }
        let mut s = Spec {
            id: def.id.clone(),
            purpose: def.purpose,
            members,
            max_shard_keys: def.max_shard_keys,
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

    /// True when `old` and `now` declare the exact same compiler-visible bundle fields (ignoring
    /// display `name`, `system`, and non-block `tier`/`hot_max_mib`, and normalizing rule types),
    /// without allocating JSON or hashing.
    pub fn same_bundle_def(old: &BundleDef, now: &BundleDef) -> bool {
        if old.id != now.id
            || old.purpose != now.purpose
            || old.max_shard_keys != now.max_shard_keys
            || (old.purpose == BundlePurpose::Block && old.hot_max_mib != now.hot_max_mib)
            || old.feeds.len() != now.feeds.len()
        {
            return false;
        }
        let is_block = old.purpose == BundlePurpose::Block;
        old.feeds.iter().zip(&now.feeds).all(|(o, n)| {
            o.feed == n.feed
                && rule_types_mask(o.rule_types.as_deref()) == rule_types_mask(n.rule_types.as_deref())
                && (!is_block || o.tier.unwrap_or(Tier::Hot) == n.tier.unwrap_or(Tier::Hot))
        })
    }

    /// True when [`Spec::of(old, before)`] and [`Spec::of(now, after)`] would be equal, without
    /// allocating JSON or computing BLAKE3 definition hashes.
    pub fn same_inputs(old: &BundleDef, before: &Model, now: &BundleDef, after: &Model) -> bool {
        Self::same_bundle_def(old, now) && old.feeds.iter().all(|f| same_feed_meta(before, after, &f.feed))
    }

    /// The member for a feed id.
    pub fn member(&self, feed: &str) -> Option<&Member> {
        self.members.iter().find(|m| m.feed == feed)
    }

    /// The rule types this bundle's edge (or core-only) compiled form takes: `scope` bundles count
    /// only `dns` rules (bundles.md §1), browser rules never reach a compiled bundle.
    pub fn compiled_types(&self, m: &Member) -> Vec<RuleType> {
        m.types
            .iter()
            .copied()
            .filter(|t| *t != RuleType::Browser)
            .filter(|t| self.purpose != BundlePurpose::LookupScope || *t == RuleType::Dns)
            .collect()
    }

    /// True when the bundle has an edge bundle (bundles.md §1): not a warn bundle, and at least
    /// one member takes `dns` or `ip` rules.
    pub fn has_edge_bundle(&self) -> bool {
        self.purpose != BundlePurpose::Reference
            && self.members.iter().any(|m| !self.compiled_types(m).is_empty())
    }

    /// True when the bundle compiles keys at all (warn bundles do, for warning checks, but
    /// publish no head).
    pub fn compiles(&self) -> bool {
        self.members.iter().any(|m| !self.compiled_types(m).is_empty())
    }

    /// True when some member's `browser` rules make a browser list (bundles.md §8).
    pub fn has_browser_list(&self) -> bool {
        self.purpose != BundlePurpose::Reference
            && self.purpose != BundlePurpose::LookupScope
            && self.members.iter().any(|m| m.takes(RuleType::Browser))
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
}

/// picket-rules' bundle purpose for a config purpose (warn and scope bundles match like block ones:
/// a name is "in" them when a rule would block it).
pub fn rules_action(a: BundlePurpose) -> picket_rules::BundlePurpose {
    match a {
        BundlePurpose::Allow => picket_rules::BundlePurpose::Allow,
        BundlePurpose::LookupScope => picket_rules::BundlePurpose::LookupScope,
        BundlePurpose::Block | BundlePurpose::Reference => picket_rules::BundlePurpose::Block,
    }
}

const DEFAULT_SECURITY_SAFETY: &[&str] = &["warn-common"];

/// True when `feed_id`'s compiler-visible metadata (`is_manual`, `effective_safety_check_against`)
/// is identical between `before` and `after`, without allocating.
pub fn same_feed_meta(before: &Model, after: &Model, feed_id: &str) -> bool {
    let b = before.feeds.get(feed_id);
    let a = after.feeds.get(feed_id);
    if b.is_some_and(|f| !f.is_manual()) != a.is_some_and(|f| !f.is_manual()) {
        return false;
    }
    fn safety(f: Option<&crate::config::model::FeedDef>) -> Result<&[String], &'static [&'static str]> {
        match f {
            Some(f) => match f.safety_check_against.as_deref() {
                Some(w) => Ok(w),
                None if f.category == crate::config::model::Category::Security => {
                    Err(DEFAULT_SECURITY_SAFETY)
                }
                None => Err(&[]),
            },
            None => Err(&[]),
        }
    }
    match (safety(b), safety(a)) {
        (Ok(x), Ok(y)) => x == y,
        (Err(x), Err(y)) => x == y,
        (Ok(x), Err(y)) | (Err(y), Ok(x)) => x.len() == y.len() && x.iter().zip(y).all(|(s, t)| s == *t),
    }
}

fn rule_types_mask(ts: Option<&[crate::config::model::RuleType]>) -> u8 {
    match ts {
        None => 0b111,
        Some(ts) => ts.iter().fold(0u8, |mask, t| {
            mask | match t {
                crate::config::model::RuleType::Dns => 1,
                crate::config::model::RuleType::Ip => 2,
                crate::config::model::RuleType::Browser => 4,
            }
        }),
    }
}

fn rule_type(t: crate::config::model::RuleType) -> RuleType {
    match t {
        crate::config::model::RuleType::Dns => RuleType::Dns,
        crate::config::model::RuleType::Ip => RuleType::Ip,
        crate::config::model::RuleType::Browser => RuleType::Browser,
    }
}

/// Feed id → the run a build reads it at.
pub type Runs = BTreeMap<String, i64>;

/// The run to read each member feed at now ([`Entries::snapshot`]), with the pin that keeps
/// those runs readable: hold it for as long as the runs are read.
pub fn snapshot(entries: &Entries, spec: &Spec) -> Snapshot {
    entries.snapshot(spec.members.iter().map(|m| m.feed.as_str()))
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
        def.purpose = BundlePurpose::Reference;
        let w = Spec::of(&def, &m);
        assert!(!w.has_edge_bundle() && w.compiles());
        assert_eq!(
            parse_runs(&runs_json(&Runs::from([("a".into(), 7)]))),
            Runs::from([("a".into(), 7)])
        );
    }

    #[test]
    fn same_inputs_matches_spec_of_equality() {
        use crate::config::model::Category;

        let base_model = model();
        let base_def = BundleDef {
            id: "b".into(),
            name: "One".into(),
            purpose: BundlePurpose::Block,
            max_shard_keys: 100,
            hot_max_mib: Some(64),
            feeds: vec![
                BundleFeed {
                    feed: "a".into(),
                    rule_types: None,
                    tier: None,
                },
                BundleFeed {
                    feed: "b".into(),
                    rule_types: Some(vec![CRuleType::Ip, CRuleType::Dns]),
                    tier: Some(Tier::Cold),
                },
            ],
            ..Default::default()
        };
        let check = |old: &BundleDef, before: &Model, now: &BundleDef, after: &Model| {
            let expected = Spec::of(old, before) == Spec::of(now, after);
            assert_eq!(
                Spec::same_inputs(old, before, now, after),
                expected,
                "same_inputs diverged from Spec::of equality"
            );
        };

        // Display name / system / normalized rule_types / explicit Hot default on block bundles.
        let mut cosmetic = base_def.clone();
        cosmetic.name = "Renamed".into();
        cosmetic.system = true;
        cosmetic.feeds[0].rule_types = Some(vec![CRuleType::Browser, CRuleType::Dns, CRuleType::Ip]);
        cosmetic.feeds[0].tier = Some(Tier::Hot);
        cosmetic.feeds[1].rule_types = Some(vec![CRuleType::Dns, CRuleType::Ip, CRuleType::Dns]);
        check(&base_def, &base_model, &cosmetic, &base_model);
        assert!(Spec::same_inputs(&base_def, &base_model, &cosmetic, &base_model));

        // Non-block bundles ignore `hot_max_mib` and per-feed `tier`.
        let mut allow_a = base_def.clone();
        allow_a.purpose = BundlePurpose::Allow;
        let mut allow_b = allow_a.clone();
        allow_b.hot_max_mib = Some(128);
        allow_b.feeds[1].tier = Some(Tier::Auto);
        check(&allow_a, &base_model, &allow_b, &base_model);
        assert!(Spec::same_inputs(&allow_a, &base_model, &allow_b, &base_model));

        // Block bundle changes to tier, hot_max_mib, max_shard_keys, rule_types, feed order.
        let mut tier_diff = base_def.clone();
        tier_diff.feeds[0].tier = Some(Tier::Cold);
        check(&base_def, &base_model, &tier_diff, &base_model);
        assert!(!Spec::same_inputs(
            &base_def,
            &base_model,
            &tier_diff,
            &base_model
        ));

        let mut mib_diff = base_def.clone();
        mib_diff.hot_max_mib = Some(32);
        check(&base_def, &base_model, &mib_diff, &base_model);

        let mut shard_diff = base_def.clone();
        shard_diff.max_shard_keys = 200;
        check(&base_def, &base_model, &shard_diff, &base_model);

        let mut type_diff = base_def.clone();
        type_diff.feeds[1].rule_types = Some(vec![CRuleType::Dns]);
        check(&base_def, &base_model, &type_diff, &base_model);

        // Feed metadata: downloaded (manual vs provider), category default vs explicit safety_check_against,
        // and absent feed vs manual feed with empty safety_check_against.
        let mut manual_model = base_model.clone();
        manual_model.feeds.get_mut("a").unwrap().provider = None;
        check(&base_def, &base_model, &base_def, &manual_model);
        assert!(!Spec::same_inputs(
            &base_def,
            &base_model,
            &base_def,
            &manual_model
        ));

        let mut sec_default = base_model.clone();
        sec_default.feeds.get_mut("a").unwrap().category = Category::Security;
        sec_default.feeds.get_mut("a").unwrap().safety_check_against = None;
        let mut explicit_same = base_model.clone();
        explicit_same.feeds.get_mut("a").unwrap().category = Category::Privacy;
        explicit_same.feeds.get_mut("a").unwrap().safety_check_against = Some(vec!["warn-common".into()]);
        check(&base_def, &sec_default, &base_def, &explicit_same);
        assert!(Spec::same_inputs(
            &base_def,
            &sec_default,
            &base_def,
            &explicit_same
        ));

        let mut explicit_empty = base_model.clone();
        explicit_empty.feeds.get_mut("a").unwrap().safety_check_against = Some(vec![]);
        check(&base_def, &sec_default, &base_def, &explicit_empty);
        assert!(!Spec::same_inputs(
            &base_def,
            &sec_default,
            &base_def,
            &explicit_empty
        ));

        let mut missing_feed = manual_model.clone();
        missing_feed.feeds.remove("a");
        let mut manual_empty = manual_model.clone();
        manual_empty.feeds.get_mut("a").unwrap().category = Category::Privacy;
        manual_empty.feeds.get_mut("a").unwrap().safety_check_against = Some(vec![]);
        check(&base_def, &missing_feed, &base_def, &manual_empty);
        assert!(Spec::same_inputs(
            &base_def,
            &missing_feed,
            &base_def,
            &manual_empty
        ));
    }
}
