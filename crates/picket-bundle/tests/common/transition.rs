//! Reproducible block-bundle transitions and the reference decisions for their query corpus.

use std::collections::BTreeSet;

use picket_bundle::{Bundle, PageReader};
use picket_rules::Flags;
use picket_rules::compile::Part;
use picket_rules::matcher::{BundleMatcher, Outcome};
use picket_rules::name::reverse_dotted;

use super::query::{Query, Rng, Target, bundle_decision, decision, reference_outcome};

pub struct Revision {
    pub rules: Vec<String>,
    cold: BTreeSet<String>,
}

impl Revision {
    pub fn part(&self, key: &str, _: Flags) -> Part {
        if self.cold.contains(key) {
            Part::Cold
        } else {
            Part::Hot
        }
    }
}

/// A name of the pool: half start differently and spread over the shards, half start alike
/// (`test.fee`) and crowd into the eight directory slots of one start.
fn pool_name(i: usize) -> String {
    if i.is_multiple_of(2) {
        format!("n{i}.test")
    } else {
        format!("n{i}.feed.test")
    }
}

/// Adds rules of names above and below one another, and a pattern or an address: the rule that covers one moves to
/// another part while both revisions block it.
fn moving_rules(
    rng: &mut Rng,
    rules: &mut Vec<String>,
    cold: &mut BTreeSet<String>,
    names: &mut BTreeSet<String>,
) {
    for i in 0..8 {
        let top = format!("m{i}.move.test");
        let (sub, deep) = (format!("a.{top}"), format!("b.a.{top}"));
        let rule = match rng.below(8) {
            0 => String::new(),
            1 | 2 => format!("||{top}^"),
            3 | 4 => format!("||{sub}^"),
            5 => format!("|{sub}^"),
            6 => format!("||{deep}^"),
            _ => format!("/^(b\\.)?a\\.m{i}\\.move\\.test$/"),
        };
        if let Some(name) = rule.trim_matches('|').strip_suffix('^')
            && rng.below(3) == 0
        {
            cold.insert(reverse_dotted(name));
        }
        rules.push(rule);
        names.extend([top, sub, deep]);
    }
    rules.push(rng.pick(&["||198.51.100.1^", "/^198\\.51\\.100\\./"]).to_string());
    rules.retain(|r| !r.is_empty());
}

pub struct Transition {
    pub old: Revision,
    pub new: Revision,
    pub cap: u64,
    pub queries: Queries,
}

impl Transition {
    /// A block-only transition (#153 step 1): every exception is in both revisions.
    pub fn new(seed: u64) -> Self {
        Self::generate(seed, false)
    }

    /// A transition whose exceptions change too (#153 step 5): each revision adds `@@` rules, plain,
    /// `$important` or with a modifier, for random names of the pool, and may drop
    /// `@@||safe.except.test^`.
    pub fn with_exceptions(seed: u64) -> Self {
        Self::generate(seed, true)
    }

    fn generate(seed: u64, exceptions: bool) -> Self {
        let mut rng = Rng(seed);
        let cap = 1 + rng.next() % 64;
        let mut names = BTreeSet::new();
        let mut revision = || {
            let mut rules = vec!["||192.0.2.1^".to_owned(), "||2001:db8::1^".to_owned()];
            let mut cold = BTreeSet::new();
            for (name, form) in [
                ("except.test", "||D^"),
                ("safe.except.test", "@@||D^"),
                ("important.test", "||D^$important"),
                ("typed.test", "||D^$dnstype=AAAA"),
                ("client.test", "||D^$client=kid"),
                ("tag.test", "||D^$ctag=device_phone"),
                ("deny.test", "||D^$denyallow=safe.D"),
                ("anchor.test", "||D^"),
            ] {
                names.insert(name.to_owned());
                if exceptions && name == "safe.except.test" && rng.below(3) == 0 {
                    continue;
                }
                rules.push(form.replace('D', name));
                // Every initial layout has a cold shard to receive subsequent deltas.
                if name == "anchor.test" || rng.below(2) == 0 {
                    cold.insert(reverse_dotted(name));
                }
            }
            for i in 0..32 {
                let name = pool_name(i);
                let form = rng.pick(&[
                    "",
                    "",
                    "|D^",
                    "|D^",
                    "||D^",
                    "||D^",
                    "||D^",
                    "||D^$dnstype=AAAA",
                    "||D^$important",
                    "||D^$client=192.168.1.0/24",
                    "||D^$ctag=device_phone",
                    "||D^$denyallow=safe.D",
                ]);
                if !form.is_empty() {
                    names.insert(name.clone());
                    rules.push(form.replace('D', &name));
                    if rng.below(2) == 0 {
                        cold.insert(reverse_dotted(&name));
                    }
                }
            }
            moving_rules(&mut rng, &mut rules, &mut cold, &mut names);
            if exceptions {
                // Exceptions over the pool's names, their subdomains and the fixed names: a
                // block and the exception overriding it often land in different parts.
                for _ in 0..12 {
                    let name = match rng.below(4) {
                        0 => rng
                            .pick(&[
                                "except.test",
                                "important.test",
                                "typed.test",
                                "client.test",
                                "tag.test",
                            ])
                            .to_string(),
                        1 => format!("sub.{}", pool_name(rng.below(32))),
                        _ => pool_name(rng.below(32)),
                    };
                    let form = rng.pick(&[
                        "@@||D^",
                        "@@||D^",
                        "@@||D^",
                        "@@|D^",
                        "@@||D^$important",
                        "@@||D^$dnstype=AAAA",
                        "@@||D^$client=kid",
                        "@@||D^$ctag=device_phone",
                    ]);
                    names.insert(name.clone());
                    rules.push(form.replace('D', &name));
                }
            }
            Revision { rules, cold }
        };
        let old = revision();
        let new = revision();
        let mut probes = BTreeSet::from(["a.safe.except.test".to_owned()]);
        for n in &names {
            probes.extend([
                n.clone(),
                format!("sub.{n}"),
                format!("near{n}"),
                format!("safe.{n}"),
                n[..n.len() - 1].to_owned(),
            ]);
            probes.extend(n.match_indices('.').map(|(i, _)| n[i + 1..].to_owned()));
        }
        let mut queries = Queries::new(probes.iter().map(|n| Query::name(n)));
        for name in names {
            let q = Query::name(&name);
            queries.extend([
                Query {
                    qtype: 28,
                    ..q.clone()
                },
                Query {
                    client_name: Some("kid".into()),
                    ..q.clone()
                },
                Query {
                    client_ip: Some([192, 168, 1, 42].into()),
                    ..q.clone()
                },
                Query {
                    tags: vec!["device_phone".into()],
                    ..q
                },
            ]);
        }
        queries.extend(
            [
                "192.0.2.1",
                "192.0.2.2",
                "198.51.100.1",
                "2001:db8::1",
                "2001:db8::2",
            ]
            .map(|ip| Query::ip(ip.parse().unwrap())),
        );
        Self {
            old,
            new,
            cap,
            queries,
        }
    }
}

#[derive(Debug)]
pub struct Queries(Vec<Query>);

fn blocks(outcome: &Outcome) -> bool {
    matches!(
        outcome,
        Outcome::Block | Outcome::Rewrite(_) | Outcome::HostMapping(_)
    )
}

impl Queries {
    pub fn new(queries: impl IntoIterator<Item = Query>) -> Self {
        Self(queries.into_iter().collect())
    }

    pub fn extend(&mut self, queries: impl IntoIterator<Item = Query>) {
        self.0.extend(queries);
    }

    pub fn reference(&self, matcher: &BundleMatcher) -> Vec<Outcome> {
        self.0.iter().map(|q| reference_outcome(matcher, q)).collect()
    }

    pub fn published(&self, bundle: Option<&Bundle>, pages: &dyn PageReader) -> Vec<Outcome> {
        self.0
            .iter()
            .map(|q| bundle.map_or(Outcome::None, |b| bundle_decision(b, pages, q).outcome))
            .collect()
    }

    fn describe(&self, i: usize) -> String {
        let q = &self.0[i];
        let target = match &q.target {
            Target::Name(labels) => labels
                .iter()
                .map(|l| String::from_utf8_lossy(l))
                .collect::<Vec<_>>()
                .join("."),
            Target::Ip(ip) => ip.to_string(),
        };
        format!(
            "{target} qtype={} client={:?}/{:?} tags={:?}",
            q.qtype, q.client_ip, q.client_name, q.tags
        )
    }

    /// The queries every revision holds in the bundle's scope (a lookup scope's sense, edge.md
    /// §10: any match but an exception) that `actual` leaves out of it, described: an exclusion
    /// both revisions apply that this publication lifts.
    pub fn left_scope(&self, revisions: &[&[Outcome]], actual: &[Outcome]) -> Vec<String> {
        let in_scope = |o: &Outcome| !matches!(o, Outcome::None | Outcome::Exception);
        actual
            .iter()
            .enumerate()
            .filter(|(i, o)| !in_scope(o) && revisions.iter().all(|r| r.get(*i).is_some_and(in_scope)))
            .map(|(i, _)| self.describe(i))
            .collect()
    }

    pub fn check_unblocked(&self, revisions: &[&[Outcome]], actual: &[Outcome], phase: &str) {
        assert!(!revisions.is_empty(), "{phase}: need a complete revision");
        assert_eq!(actual.len(), self.0.len(), "{phase}: observed query count");
        for revision in revisions {
            assert_eq!(revision.len(), self.0.len(), "{phase}: reference query count");
        }
        for (i, outcome) in actual.iter().enumerate() {
            if blocks(outcome) && revisions.iter().all(|r| !blocks(&r[i])) {
                panic!(
                    "{phase}: {} unexpectedly returned {}",
                    self.describe(i),
                    decision(outcome)
                );
            }
        }
    }

    /// In a block-only transition, tier moves must also keep serving a block that every
    /// participating revision requires. Initial loads include the empty revision.
    pub fn check_block_transition(&self, revisions: &[&[Outcome]], actual: &[Outcome], phase: &str) {
        self.check_unblocked(revisions, actual, phase);
        for (i, observed) in actual.iter().enumerate() {
            if observed != &Outcome::Block && revisions.iter().all(|r| r[i] == Outcome::Block) {
                panic!(
                    "{phase}: {} lost its block, got {}",
                    self.describe(i),
                    decision(observed)
                );
            }
        }
    }

    /// Every answer (a rewrite or a host mapping) is one of the participating revisions' answers
    /// for that query (#153 §3.11 "rewrites are gated").
    pub fn check_answers(&self, revisions: &[&[Outcome]], actual: &[Outcome], phase: &str) {
        for (i, outcome) in actual.iter().enumerate() {
            if matches!(outcome, Outcome::Rewrite(_) | Outcome::HostMapping(_))
                && revisions.iter().all(|r| r[i] != *outcome)
            {
                panic!(
                    "{phase}: {} answered {}, which no revision does",
                    self.describe(i),
                    decision(outcome)
                );
            }
        }
    }

    pub fn check_complete(&self, expected: &[Outcome], actual: &[Outcome], phase: &str) {
        assert_eq!(expected.len(), self.0.len(), "{phase}: reference query count");
        assert_eq!(actual.len(), self.0.len(), "{phase}: observed query count");
        for (i, (want, got)) in expected.iter().zip(actual).enumerate() {
            if want != got {
                panic!(
                    "{phase}: {} expected {}, got {}",
                    self.describe(i),
                    decision(want),
                    decision(got)
                );
            }
        }
    }
}
