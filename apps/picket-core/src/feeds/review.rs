//! What a run that reads a feed with another parser version changes: a few of the rules it adds
//! and closes, for the reader, and the ones that would let more through
//! (docs/decisions/0300-parser-replay.md, Approval).
//!
//! Letting more through is judged from the bundles that hold the feed ([`Scope`]). An added rule
//! counts unless the run closes the same rule with at least its coverage. It is not compared with
//! other rules that may cover it already: a hold too many costs a click, a missed one a check.

use picket_rules::browser::{BrowserRule, parse_browser};
use picket_rules::name::reverse_dotted;
use picket_rules::{Flags, Kind, RuleType};
use rusqlite::Connection;

use super::types::{ReplayScope as Scope, ReplaySummary, RuleChange};
use crate::config::model::{BundlePurpose, Model};
use crate::store::record::{Rec, has_dnsrewrite, type_code};
use crate::store::run::{Changed, Joined};

/// Rules of each kind of change a summary quotes.
const SAMPLES: usize = 10;
/// Changed rules under one key compared with each other; past it each counts by itself.
const GROUP: usize = 64;

impl Scope {
    /// What the feed's bundles let through because of its rules. `parser`: for rules another parser
    /// made of the same lines. Else for ones an admin's own edit makes, whose exceptions in a block
    /// bundle and whose entries in an ignore bundle are what the edit asks for: only allow bundles and lookup
    /// exclusions count.
    pub fn of(model: &Model, feed: &str, parser: bool) -> Scope {
        let excluded = |bundle: &String| {
            let mut attachments = model.profiles.values().flat_map(|p| &p.edge.lookup_providers);
            attachments.any(|a| a.exclude_bundles.contains(bundle))
                || model
                    .lookup_providers
                    .values()
                    .any(|p| p.settings.scope.exclude_bundles.contains(bundle))
        };
        let mut out = Scope::default();
        let mut blocks = Vec::new();
        for def in model.bundles.values() {
            let spec = crate::compiler::spec::Spec::of(def, model);
            let Some(member) = spec.member(feed) else { continue };
            // A block bundle can be a lookup exclusion too; in an allow bundle every rule counts.
            let named: Vec<String> = match excluded(&def.id) && def.purpose != BundlePurpose::Allow {
                true => spec.compiled_types(member),
                false => vec![],
            }
            .iter()
            .map(|t| t.as_str().to_string())
            .collect();
            let excludes = !named.is_empty();
            out.excludes.extend(named);
            let types = match def.purpose {
                BundlePurpose::Allow => &mut out.allows,
                // Its entries end blocks. One that is a browser rule ignores nothing.
                BundlePurpose::Ignore if parser => {
                    let types = member.types.iter().filter(|t| **t != RuleType::Browser);
                    out.ignores.extend(types.map(|t| t.as_str().to_string()));
                    out.bundles.push(def.id.clone());
                    continue;
                }
                BundlePurpose::Block if parser => &mut out.blocks,
                _ if excludes => {
                    out.bundles.push(def.id.clone());
                    continue;
                }
                _ => continue,
            };
            types.extend(member.types.iter().map(|t| t.as_str().to_string()));
            match def.purpose == BundlePurpose::Allow || excludes {
                true => out.bundles.push(def.id.clone()),
                false => blocks.push(def.id.clone()),
            }
        }
        out.bundles.extend(blocks);
        for types in [
            &mut out.allows,
            &mut out.ignores,
            &mut out.blocks,
            &mut out.excludes,
        ] {
            types.sort();
            types.dedup();
        }
        out
    }

    /// [`Self::of`] from the configuration as `c` has it.
    pub fn read(
        c: &Connection,
        modules: &crate::modules::Catalogues,
        feed: &str,
        parser: bool,
    ) -> anyhow::Result<Scope> {
        let model = crate::config::store::load_selected(c, None, modules)?;
        Ok(Self::of(&model, feed, parser))
    }

    /// True when some change of the feed could let more through.
    pub fn any(&self) -> bool {
        *self != Scope::default()
    }

    /// True when adding (`added`) or closing `rec` lets more through.
    fn widened_by(&self, rec: &Rec, added: bool) -> bool {
        let browser = rec.rule_type == RuleType::Browser;
        let (exception, cancels) = match (browser, Flags(rec.flags).intersects(Flags::ALL_ALLOW)) {
            // What an exported list writes is the rule's key.
            (true, _) => match parse_browser(&rec.key) {
                BrowserRule::Network(n) => (n.exception, n.is_badfilter()),
                BrowserRule::Cosmetic(c) => (c.exception, false),
            },
            (false, exception) => (exception, rec.kind == Kind::Badfilter),
        };
        let holds = |types: &[String]| types.iter().any(|t| t == rec.rule_type.as_str());
        let lets_through = |cancels: bool| {
            // An exception, or the cancellation of a rule that is none.
            let opens = exception != cancels;
            // Every rule of an allow bundle allows, and its cancellation does not. A browser list
            // carries a cancellation as it stands, against the rules of every list. Every rule of an ignore
            // bundle counts likewise.
            let allows = (holds(&self.allows) || holds(&self.ignores))
                && match browser && cancels {
                    true => opens == added,
                    false => cancels != added,
                };
            // Only names are looked up, and a plain address or range matches none.
            let excludes = holds(&self.excludes) && rec.kind != Kind::IpRange && opens != added;
            let blocks = holds(&self.blocks) && (exception || cancels) && opens == added;
            allows || excludes || blocks
        };
        // A cancellation with a rewrite is a rewrite too.
        lets_through(cancels) || (cancels && has_dnsrewrite(&rec.value_json) && lets_through(false))
    }
}

/// True when every match of `a` is one of `b`: the same rule with no coverage or level `b` lacks.
fn covered_by(a: &Rec, b: &Rec) -> bool {
    a.value_json == b.value_json && a.flags & !b.flags == 0
}

fn change(rec: &Rec) -> RuleChange {
    let flags = Flags(rec.flags);
    let exact = flags.intersects(Flags::B_EXACT | Flags::IMP_B_EXACT | Flags::A_EXACT | Flags::IMP_A_EXACT);
    let subs = flags.intersects(Flags::B_SUBS | Flags::IMP_B_SUBS | Flags::A_SUBS | Flags::IMP_A_SUBS);
    let named = matches!(rec.kind, Kind::Name | Kind::HostMapping);
    RuleChange {
        rule_type: rec.rule_type.as_str().into(),
        line: crate::util::sanitize_for_message(&rec.raw, 300),
        value: crate::util::sanitize_for_message(
            &if named {
                reverse_dotted(&rec.key)
            } else {
                rec.key.clone()
            },
            300,
        ),
        matches: match rec.kind {
            Kind::Name | Kind::HostMapping => match (exact, subs) {
                (true, true) => "name_and_subdomains",
                (false, true) => "subdomains",
                _ => "name",
            },
            k => k.as_str(),
        }
        .into(),
    }
}

/// A pass over the records a join wrote.
pub(super) struct Review {
    changed: Changed,
    scope: Scope,
    group: Vec<(Rec, bool)>,
    out: ReplaySummary,
}

impl Review {
    pub fn start(joined: &Joined, scope: Scope) -> crate::store::Result<Review> {
        Ok(Review {
            changed: joined.changed()?,
            scope,
            group: Vec::new(),
            out: ReplaySummary::default(),
        })
    }

    /// Reads up to `max` more records; the summary once all are read.
    pub fn step(&mut self, max: usize) -> crate::store::Result<Option<ReplaySummary>> {
        for _ in 0..max.max(1) {
            let Some((rec, added)) = self.changed.pull()? else {
                self.flush();
                self.out.scope.clone_from(&self.scope);
                return Ok(Some(std::mem::take(&mut self.out)));
            };
            let same_key = self.group.first().is_some_and(|(r, _)| {
                (type_code(r.rule_type), r.kind, &r.key) == (type_code(rec.rule_type), rec.kind, &rec.key)
            });
            // A rewrite that moved is closed and added again: the two count as no change.
            let moved = added
                && self
                    .group
                    .last()
                    .is_some_and(|(r, a)| !a && r.ident() == rec.ident());
            if !same_key || (self.group.len() >= GROUP && !moved) {
                self.flush();
            }
            self.group.push((rec, added));
        }
        Ok(None)
    }

    fn flush(&mut self) {
        let group = std::mem::take(&mut self.group);
        for (rec, added) in &group {
            // Browser rules take part in no DNS decision: a few of them must not fill the lists.
            if rec.rule_type != RuleType::Browser {
                let list = if *added {
                    &mut self.out.added
                } else {
                    &mut self.out.removed
                };
                if list.len() < SAMPLES {
                    list.push(change(rec));
                }
            }
            // An added rule the closed one covered lets nothing new through, nor does a closed
            // one that the added one covers.
            let replaced = group.iter().any(|(o, a)| a != added && covered_by(rec, o));
            if self.scope.widened_by(rec, *added) && !replaced {
                self.out.widened += 1;
                if self.out.widened_samples.len() < SAMPLES {
                    self.out.widened_samples.push(change(rec));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::record::RunRef;

    fn rec(kind: Kind, host: &str, flags: Flags) -> Rec {
        Rec {
            kind,
            flags: flags.0,
            ..super::super::testkit::name(1, host, RunRef { id: 1, at: 1 })
        }
    }

    fn scope(allows: bool, blocks: bool, excludes: bool) -> Scope {
        let dns = |on: bool| on.then(|| "dns".to_string()).into_iter().collect();
        Scope {
            allows: dns(allows),
            blocks: dns(blocks),
            excludes: dns(excludes),
            ..Scope::default()
        }
    }

    #[test]
    fn what_lets_more_through_follows_from_the_bundles() {
        let block = rec(Kind::Name, "a.example", Flags::B_EXACT);
        let except = rec(Kind::Name, "a.example", Flags::A_EXACT);
        let cancel = rec(Kind::Badfilter, "a.example", Flags::B_EXACT);
        let uncancel = rec(Kind::Badfilter, "a.example", Flags::A_EXACT);
        let widened = |s: &Scope| {
            [&block, &except, &cancel, &uncancel].map(|r| (s.widened_by(r, true), s.widened_by(r, false)))
        };
        let (add, close, never) = ((true, false), (false, true), (false, false));
        assert_eq!(
            widened(&scope(true, false, false)),
            [add, add, close, close],
            "allow bundle"
        );
        assert_eq!(
            widened(&scope(false, true, false)),
            [never, add, add, close],
            "block bundle"
        );
        assert_eq!(
            widened(&scope(false, false, true)),
            [add, close, close, add],
            "lookup exclusion"
        );
        let rewrite = Rec {
            value_json: r#"{"dnsrewrite":{}}"#.into(),
            ..cancel.clone()
        };
        let allow = scope(true, false, false);
        assert!(allow.widened_by(&rewrite, true), "it allows, as a rewrite");
        assert!(
            allow.widened_by(&rewrite, false),
            "and it cancelled a rule that allows"
        );
        let page = Rec {
            rule_type: RuleType::Browser,
            kind: Kind::Network,
            key: "@@||a.example/x".into(),
            ..block.clone()
        };
        let lists = Scope {
            blocks: vec!["browser".into()],
            ..Scope::default()
        };
        assert!(lists.widened_by(&page, true) && !lists.widened_by(&page, false));
        let cancel = |key: &str| Rec {
            key: key.into(),
            ..page.clone()
        };
        assert!(lists.widened_by(&cancel("||a.example/x$script,badfilter"), true));
        assert!(lists.widened_by(&cancel("@@||a.example/x$badfilter"), false));
        assert_eq!(widened(&Scope::default()), [never; 4]);
        let ips = Scope {
            excludes: vec!["ip".into()],
            ..Scope::default()
        };
        for (kind, key, names) in [
            (Kind::IpLiteral, "192.0.2.1", true),
            (Kind::Pattern, "||192.0.2.1", true),
            (Kind::IpRange, "192.0.2.1", false),
        ] {
            let address = Rec {
                rule_type: RuleType::Ip,
                kind,
                key: key.into(),
                ..block.clone()
            };
            assert_eq!(ips.widened_by(&address, true), names, "{key}");
            assert!(!scope(false, false, true).widened_by(&address, true));
        }
    }

    #[test]
    fn a_block_bundle_can_be_a_lookup_exclusion() {
        use crate::config::model::{BundleDef, BundleFeed, FeedDef, ProfileDef};
        let mut model = Model::default();
        model.feeds.insert(
            "f".into(),
            FeedDef {
                id: "f".into(),
                ..FeedDef::default()
            },
        );
        let bundle = BundleDef {
            id: "b".into(),
            feeds: vec![BundleFeed {
                feed: "f".into(),
                rule_types: Some(vec![crate::config::model::RuleType::Dns]),
                ..BundleFeed::default()
            }],
            ..BundleDef::default()
        };
        model.bundles.insert("b".into(), bundle);
        let blocks = Scope::of(&model, "f", true);
        assert!(!Scope::of(&model, "f", false).any());
        assert_eq!(
            (&blocks.blocks[..], &blocks.excludes[..]),
            (&["dns".to_string()][..], &[][..])
        );
        let mut profile = ProfileDef::default();
        profile
            .edge
            .lookup_providers
            .push(picket_api::edge_config::LookupAttachment {
                exclude_bundles: vec!["b".into()],
                ..Default::default()
            });
        model.profiles.insert("p".into(), profile);
        assert_eq!(
            Scope::of(&model, "f", true),
            Scope {
                excludes: vec!["dns".into()],
                ..blocks
            }
        );
        let edited = Scope::of(&model, "f", false);
        assert!(edited.excludes == ["dns"] && edited.blocks.is_empty() && edited.bundles == ["b"]);
        assert_eq!(Scope::of(&model, "g", true), Scope::default());
    }

    /// An entry of an ignore bundle lets names through, but not as a browser rule. What an admin's own edit
    /// ignores is what it asks for.
    #[test]
    fn an_ignore_bundle_lets_through_what_another_parser_reads_as_entries() {
        use crate::config::model::{BundleDef, BundleFeed, FeedDef};
        let mut model = Model::default();
        model.feeds.insert("f".into(), FeedDef::default());
        let bundle = BundleDef {
            id: "ig".into(),
            purpose: BundlePurpose::Ignore,
            feeds: vec![BundleFeed {
                feed: "f".into(),
                ..BundleFeed::default()
            }],
            ..BundleDef::default()
        };
        model.bundles.insert("ig".into(), bundle);
        let wanted = Scope {
            ignores: vec!["dns".into(), "ip".into()],
            bundles: vec!["ig".into()],
            ..Scope::default()
        };
        assert_eq!(Scope::of(&model, "f", true), wanted);
        assert_eq!(Scope::of(&model, "f", false), Scope::default());
        let entry = rec(Kind::Name, "a.example", Flags::B_EXACT);
        assert!(wanted.widened_by(&entry, true) && !wanted.widened_by(&entry, false));
        // An approval for this use is none for an allow bundle of the same name.
        model.bundles.get_mut("ig").unwrap().purpose = BundlePurpose::Allow;
        assert_ne!(Scope::of(&model, "f", true), wanted);
        // A scope without one is stored as an earlier release does.
        let stored = serde_json::to_value(scope(true, false, false)).unwrap();
        assert_eq!(stored.get("ignores"), None);
    }

    /// A moved rewrite is closed and added again, which changes nothing, also where the changes under
    /// one name are more than are compared with each other.
    #[test]
    fn a_moved_rewrite_lets_nothing_more_through() {
        use crate::feeds::testkit;
        use crate::store::run::{Join, Listing, Mode, Plan, Stage, Staged};

        let c = crate::store::control::tests::db();
        let entries = testkit::memory(&c).unwrap();
        let reg = entries.registry();
        let rewrite = |id: u64| Rec {
            value_json: format!(r#"{{"dnsrewrite":"192.0.2.{}"}}"#, 100 + id),
            ..testkit::name(id, "a.example", RunRef { id: 1, at: 1 })
        };
        let count = GROUP as u64;
        testkit::seed(&c, reg, "f", Some(1), (0..count).map(rewrite).collect()).unwrap();

        // The file has them the other way round, without the first, which leaves an odd number of
        // changes: a full group ends between the two halves of a move.
        let mut stage = Stage::new(reg.fs(), &reg.staging());
        for (id, line) in (1..count).rev().zip(1u64..) {
            let r = rewrite(id);
            stage
                .push(&Staged {
                    rule_type: r.rule_type,
                    kind: r.kind,
                    key: r.key,
                    flags: r.flags,
                    value_json: r.value_json,
                    raw: r.raw,
                    line_no: Some(line),
                    first_seen: 2,
                    addr: None,
                    redirect: true,
                    seq: 0,
                    observed: None,
                })
                .unwrap();
        }
        let staged = stage.finish().unwrap().step(usize::MAX).unwrap().unwrap();
        let plan = Plan {
            run: RunRef { id: 2, at: 2 },
            modes: [Mode::Replace; 3],
            listing: Listing::Full { replace_all: false },
            replayed_replacement: None,
            replayed_listing: None,
            policy_drops: Box::new(|_| false),
            stored_line: None,
            wrong_after: i64::MAX,
        };
        let view = reg.live("f").unwrap();
        let mut join = Join::start(reg.fs(), &reg.staging(), view, Some(&staged), plan).unwrap();
        let joined = join.step(usize::MAX).unwrap().unwrap();
        // All but one of those that stay move.
        assert_eq!(
            (joined.changes.added[0], joined.changes.removed[0]),
            (count - 2, count - 1)
        );

        // In an allow bundle every added rule would let more through.
        let mut review = Review::start(&joined, scope(true, false, false)).unwrap();
        let summary = review.step(usize::MAX).unwrap().unwrap();
        assert_eq!(summary.widened, 0, "{:?}", summary.widened_samples);
    }

    #[test]
    fn a_narrower_rule_of_the_same_name_is_covered() {
        let wide = rec(Kind::Name, "a.example", Flags::B_EXACT | Flags::B_SUBS);
        let subs = rec(Kind::Name, "a.example", Flags::B_SUBS);
        assert!(covered_by(&subs, &wide));
        assert!(!covered_by(&wide, &subs));
        assert_eq!(change(&wide).matches, "name_and_subdomains");
        assert_eq!(
            (change(&subs).value.as_str(), change(&subs).matches.as_str()),
            ("a.example", "subdomains")
        );
    }
}
