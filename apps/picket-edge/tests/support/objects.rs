//! The object-level parity gate (#153 §3.11, step 6): random old and new objects (allow and
//! block bundles, each profile's allow and block lists and response checks, the client table, and
//! the lookup provider and verdict set the profiles attach) whose every publication runs a corpus
//! of queries through the DNS pipeline, from the clients the table names.
//!
//! The reference for a complete revision is what an edge started fresh on it answers: the
//! within-bundle gates hold a full load to `picket_rules`' matcher, so this gate holds the
//! intermediate publications, the revert and the completed state to those answers.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use serde_json::{Value, json};
use tokio::sync::mpsc;

use picket_api::logs::Proto;
use picket_bundle::compile::{BuildOptions, BuiltBundle, CompileOptions, build, compile_rules};
use picket_bundle::verdict::{VerdictHead, VerdictKind};
use picket_edge::bundles::PublicationObserver;
use picket_edge::dns::pipeline::{self, Admitted, Inbound};
use picket_edge::edge::{ActiveState, Edge};
use picket_rules::QueryCtx;
use picket_rules::compile::Part;
use picket_rules::matcher::{BundleMatcher, BundlePurpose, Outcome};
use picket_rules::name::reverse_dotted;

use crate::bundlekit::Store;
use crate::dnsh::{Act, Ans, Msg, a, cname};

/// What a client got for a query.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Seen {
    /// The profile's block response (NXDOMAIN with EDE 15).
    Blocked,
    /// An answer, its addresses sorted: the upstream's, a host mapping's or a rewrite's.
    Answer(Vec<IpAddr>),
    /// Anything else, by rcode.
    Rcode(u16),
}

/// One query: a name from a client address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectQuery {
    pub client: IpAddr,
    pub name: String,
}

/// The names queries ask.
pub const NAMES: [&str; 10] = [
    "q.demo",
    "ads.demo",
    "img.ads.demo",
    "track.demo",
    "kids.demo",
    "game.demo",
    "safe.demo",
    "map.demo",
    "shop.demo",
    "news.demo",
];

/// The names whose upstream answer is a CNAME chain through the matching [`VIA`] alias: a rule
/// for the alias decides at the response stage (rules.md §5 step 5), which the gate holds too.
pub const CNAMED: [&str; 2] = ["shop.demo", "game.demo"];

/// The alias each [`CNAMED`] name's answer goes through, in the same order. Rules are written for
/// these as for any other name, but no query asks them.
pub const VIA: [&str; 2] = ["via-shop.demo", "via-game.demo"];

/// The alias `name`'s upstream answer goes through, when it has one.
pub fn via_of(name: &str) -> Option<&'static str> {
    CNAMED.iter().position(|c| *c == name).map(|i| VIA[i])
}

/// Every name a revision writes rules for: the queried names whose answers are their own, and
/// the aliases of those that go through a chain. A [`CNAMED`] name gets no rule of its own, so
/// only the response stage can decide it, and a block of one is that stage's work.
fn rule_names() -> impl Iterator<Item = &'static str> {
    NAMES.into_iter().filter(|n| via_of(n).is_none()).chain(VIA)
}

/// The allow bundles and the block bundles a revision may hold.
pub const ALLOW: [&str; 2] = ["w", "x"];
pub const BLOCK: [&str; 3] = ["a", "b", "c"];
pub const PROFILES: [&str; 3] = ["default", "home", "kids"];

/// The client table's entries: (name, range, tags). Each revision gives each a profile, or none;
/// `$client` rules match the name, `$ctag` rules the tags (edge.md §5; rules.md §4).
pub const CLIENTS: [(&str, &str, &[&str]); 4] = [
    ("tablet", "10.0.0.1", &["kids"]),
    ("laptop", "10.0.0.2", &["adults"]),
    ("lab", "10.0.1.0/24", &["lab"]),
    ("lab-pi", "10.0.1.7", &["lab", "kids"]),
];

/// The client `$client` rules name, and the tag `$ctag` rules ask for: the two traits that tell
/// one client of a profile from another ([`client_differs`]).
pub const CLIENT_NAMED: &str = "laptop";
pub const CLIENT_TAG: &str = "kids";

/// The addresses queries come from: each entry's, one inside the range only, and one no entry
/// names (the default profile, and no client name or tag).
pub const SOURCES: [&str; 5] = ["10.0.0.1", "10.0.0.2", "10.0.1.5", "10.0.1.7", "192.168.9.9"];

/// The lookup provider a revision runs, and the generation of its verdict set (providers.md §4).
pub const PROVIDER: &str = "vp";
pub const GENERATION: &str = "0123456789abcdef";

/// The names the verdict set holds in every revision, so the set — never the edge's RAM tier —
/// decides them. Only a name the set lacks reaches the module, and the Clean it caches in RAM
/// would outlive a set change and differ from what a fresh edge answers.
pub const VERDICT_NAMES: [&str; 2] = ["map.demo", "news.demo"];

/// The draws [`ObjectRevision::pad`] takes `p` from: three, so a revision's differs from those
/// of the two before it.
pub const PAD_DRAWS: u64 = 3;

/// `n` names no query asks, as block rules, a fresh draw.
fn names(rng: &mut Rng, name: &str, n: u64) -> Vec<String> {
    let mut x = rng.next();
    (0..n)
        .map(|i| {
            x = x
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            format!("||p{i}-{:012x}.pad-{name}.demo^", x >> 16)
        })
        .collect()
}

/// One bundle of a revision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BundleSpec {
    pub purpose: BundlePurpose,
    pub rules: Vec<String>,
    /// Keys (reversed names) placed in the cold part.
    pub cold: BTreeSet<String>,
    pub cap: u64,
    /// The queried names and aliases this bundle writes a rule for (its exceptions, host
    /// mappings and `$dnsrewrite` rules included), whatever the rule's conditions: the names it
    /// can decide. Padding, which no query asks, is left out.
    pub decides: BTreeSet<String>,
}

/// One profile of a revision.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProfileSpec {
    /// The allow bundles, in order (ladder step 2).
    pub allow: Vec<String>,
    /// The block bundles, in order (ladder step 3).
    pub block: Vec<String>,
    /// `response_checks: all`, so the response stage runs even after an allow (rules.md §5).
    pub checks_all: bool,
    /// The scope lists of this profile's attachment, when it attaches the provider
    /// `before_answer` (#153 §3.3).
    pub attach: Option<(Vec<String>, Vec<String>)>,
}

impl ProfileSpec {
    /// Every bundle the profile reads: its ladder and its attachment's scope lists.
    fn bundles(&self) -> impl Iterator<Item = &String> {
        self.allow
            .iter()
            .chain(&self.block)
            .chain(self.attach.iter().flat_map(|(i, e)| i.iter().chain(e)))
    }
}

/// The lookup provider a revision runs, with the verdict set it reads (#153 §3.3: a tainted
/// profile stages the units of the providers it attaches `before_answer`, a staged unit stages
/// its changing scope bundles, and a verdict-set head change stages the unit).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProviderSpec {
    /// The verdict its set gives each [`VERDICT_NAMES`] entry.
    pub verdicts: [VerdictKind; VERDICT_NAMES.len()],
    /// The bundles in the provider's own `scope` lists. A profile's attachment has lists of its
    /// own ([`ProfileSpec::attach`]): both decide whether the provider runs for a name, but only
    /// these are global, so a change to them stages the unit for every profile that attaches it.
    pub include: Vec<String>,
    pub exclude: Vec<String>,
}

impl ProviderSpec {
    /// The verdict set's head and blobs: one record per [`VERDICT_NAMES`] entry.
    pub fn verdict_set(&self) -> (VerdictHead, Store) {
        let records: Vec<(&str, VerdictKind)> = VERDICT_NAMES
            .iter()
            .zip(self.verdicts)
            .map(|(n, v)| (*n, v))
            .collect();
        crate::bundlekit::verdict_set(PROVIDER, GENERATION, &records)
    }

    /// The bundles in a scope role for the provider itself.
    fn scope(&self) -> impl Iterator<Item = &String> {
        self.include.iter().chain(&self.exclude)
    }
}

/// One revision of the object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectRevision {
    pub bundles: BTreeMap<String, BundleSpec>,
    pub profiles: BTreeMap<String, ProfileSpec>,
    /// Each client entry's profile.
    pub clients: Vec<Option<String>>,
    /// The lookup provider the config runs. One is enough for the gate: taint and closure work
    /// per provider unit (#153 §3.3), so a second would repeat the first's paths.
    pub provider: Option<ProviderSpec>,
}

/// A splitmix64 generator: reproducible from the seed.
pub struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    pub fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    pub fn pick<'a, T>(&mut self, v: &'a [T]) -> &'a T {
        &v[usize::try_from(self.below(v.len() as u64)).unwrap()]
    }
}

impl ObjectRevision {
    /// A random revision. `like`: a revision to start from, each part of it changed with some
    /// probability (an object's next revision changes some of it, rarely all).
    pub fn random(rng: &mut Rng, like: Option<&ObjectRevision>) -> Self {
        let mut bundles = BTreeMap::new();
        for (i, name) in ALLOW.iter().chain(BLOCK.iter()).enumerate() {
            let purpose = if ALLOW.contains(name) {
                BundlePurpose::Allow
            } else {
                BundlePurpose::Block
            };
            if let Some(prev) = like.and_then(|l| l.bundles.get(*name))
                && rng.below(3) == 0
            {
                bundles.insert((*name).to_owned(), prev.clone());
                continue;
            }
            if rng.below(8) == 0 {
                continue;
            }
            let mut rules = vec![format!("||filler-{name}.demo^")];
            let mut cold = BTreeSet::new();
            let mut decides = BTreeSet::new();
            for (j, n) in rule_names().enumerate() {
                let form = if purpose == BundlePurpose::Allow {
                    *rng.pick(&["", "", "", "||D^", "||D^", "@@||D^"])
                } else if *name == "c" {
                    // Answers only in `c`: a head holding one attaches no layer (§3.2), and the
                    // other block bundles' layers are what the gate is for.
                    *rng.pick(&["", "", "||D^", "@@||D^", "HOST D", "||D^$dnsrewrite=10.8.I.J"])
                } else {
                    // `$client` and `$ctag` rules decide by client, so two sources on one profile
                    // get different answers (rules.md §4; `rich.json`).
                    *rng.pick(&[
                        "",
                        "",
                        "",
                        "||D^",
                        "||D^",
                        "||D^",
                        "@@||D^",
                        "@@||D^",
                        "||D^$important",
                        "@@||D^$important",
                        "||D^$ctag=T",
                        "@@||D^$ctag=T",
                        "||D^$client=C",
                        "@@||D^$client=C",
                    ])
                };
                if form.is_empty() {
                    continue;
                }
                rules.push(
                    form.replace("HOST", &format!("10.9.{i}.{j}"))
                        .replace('T', CLIENT_TAG)
                        .replace('C', CLIENT_NAMED)
                        .replace('I', &i.to_string())
                        .replace('J', &j.to_string())
                        .replace('D', n),
                );
                decides.insert(n.to_owned());
                if rng.below(3) == 0 {
                    cold.insert(reverse_dotted(n));
                }
            }
            bundles.insert(
                (*name).to_owned(),
                BundleSpec {
                    purpose,
                    rules,
                    cold,
                    cap: 1 + rng.below(4),
                    decides,
                },
            );
        }
        // The provider and its verdict set: kept as it was, drawn again, or none. Its scope names
        // only bundles this revision holds.
        let here = |of: &[String], bundles: &BTreeMap<String, BundleSpec>| -> Vec<String> {
            of.iter().filter(|b| bundles.contains_key(*b)).cloned().collect()
        };
        let provider = match like.and_then(|l| l.provider.as_ref()) {
            Some(prev) if rng.below(3) == 0 => Some(ProviderSpec {
                verdicts: prev.verdicts,
                include: here(&prev.include, &bundles),
                exclude: here(&prev.exclude, &bundles),
            }),
            _ if rng.below(4) == 0 => None,
            _ => {
                let scope = |rng: &mut Rng| -> Vec<String> {
                    let mut out = Vec::new();
                    for b in BLOCK.iter().chain(ALLOW.iter()) {
                        // An allow bundle in a scope role stages (§3.3), so it is drawn rarely.
                        let odds = if ALLOW.contains(b) { 16 } else { 4 };
                        if bundles.contains_key(*b) && rng.below(odds) == 0 {
                            out.push((*b).to_owned());
                        }
                    }
                    out
                };
                Some(ProviderSpec {
                    verdicts: VERDICT_NAMES.map(|_| {
                        if rng.below(2) == 0 {
                            VerdictKind::Block
                        } else {
                            VerdictKind::Clean
                        }
                    }),
                    include: scope(rng),
                    exclude: scope(rng),
                })
            }
        };
        let mut profiles = BTreeMap::new();
        for p in PROFILES {
            if let Some(prev) = like.and_then(|l| l.profiles.get(p))
                && rng.below(2) == 0
            {
                profiles.insert(
                    p.to_owned(),
                    ProfileSpec {
                        allow: here(&prev.allow, &bundles),
                        block: here(&prev.block, &bundles),
                        checks_all: prev.checks_all,
                        attach: prev
                            .attach
                            .as_ref()
                            .map(|(i, e)| (here(i, &bundles), here(e, &bundles))),
                    },
                );
                continue;
            }
            let pick = |rng: &mut Rng, of: &[&str]| -> Vec<String> {
                let mut out = Vec::new();
                for b in of {
                    if bundles.contains_key(*b) && rng.below(3) != 0 {
                        out.push((*b).to_owned());
                    }
                }
                out
            };
            let allow = pick(rng, &ALLOW);
            let mut block = pick(rng, &BLOCK);
            if rng.below(2) == 0 {
                block.reverse();
            }
            let checks_all = rng.below(3) == 0;
            // Scope lists are drawn sparsely: an `exclude_bundles` naming most block bundles
            // keeps the set's names from ever reaching the provider, and an `include_bundles`
            // naming one that already blocks them at step 3 does the same.
            let scope = |rng: &mut Rng| -> Vec<String> {
                BLOCK
                    .iter()
                    .filter(|b| bundles.contains_key(**b) && rng.below(6) == 0)
                    .map(|b| (*b).to_owned())
                    .collect()
            };
            let attach = (rng.below(2) == 0).then(|| (scope(rng), scope(rng)));
            profiles.insert(
                p.to_owned(),
                ProfileSpec {
                    allow,
                    block,
                    checks_all,
                    attach,
                },
            );
        }
        // An attachment without a provider to attach is no config at all.
        if provider.is_none() {
            for s in profiles.values_mut() {
                s.attach = None;
            }
        }
        let clients = CLIENTS
            .iter()
            .enumerate()
            .map(|(i, _)| match like {
                Some(l) if rng.below(2) == 0 => l.clients[i].clone(),
                _ => rng
                    .pick(&[None, Some("home"), Some("kids"), Some("default")])
                    .map(str::to_owned),
            })
            .collect();
        ObjectRevision {
            bundles,
            profiles,
            clients,
            provider,
        }
    }

    /// Pads the block bundles `a` and `b` with 20k to 45k names no query asks, a fresh draw each,
    /// in shards of an eighth to a twelfth of them: about 30 to 110 KiB a shard, up to about
    /// 1.7 MiB a transition, so a budget in MiB leaves random headroom for the gate's random
    /// batches (#153 §3.11). One padded already (kept from the revision before) keeps its
    /// padding; one the revision lacks is added, holding only padding, which no profile reads.
    /// Each fresh draw sizes its own shards, so the padded bundles' shard maps change, and they
    /// stage.
    ///
    /// Adds the block bundle `p`, which only the profile `pad` reads (no client is on it): 64,000
    /// names no query asks, in sixteen hot shards of about 80 KiB, one of [`PAD_DRAWS`] draws
    /// (so the gate builds each once a run), not the one any revision in `after` holds. Every
    /// draw gets the same shard map (about 4,000 keys a shard, under the cap of 6,500, so none
    /// splits again, and 8,000 a pair, over it), so a transition swaps each shard on its own and
    /// the planner batches them by headroom with no staged group to split.
    pub fn pad(&mut self, rng: &mut Rng, after: &[&ObjectRevision]) {
        if !self.bundles.contains_key("p") {
            let first = rng.below(PAD_DRAWS);
            let draw = |k: u64, n: u64| names(&mut Rng(0x7061_642d_7000 + k), "p", n);
            let k = (0..PAD_DRAWS)
                .map(|i| (first + i) % PAD_DRAWS)
                .find(|k| {
                    let head = draw(*k, 1);
                    after
                        .iter()
                        .all(|r| r.bundles.get("p").is_none_or(|s| s.rules.get(1) != head.first()))
                })
                .unwrap_or(first);
            let mut rules = vec!["||filler-p.demo^".to_owned()];
            rules.extend(draw(k, 64_000));
            self.bundles.insert(
                "p".to_owned(),
                BundleSpec {
                    purpose: BundlePurpose::Block,
                    rules,
                    cold: BTreeSet::new(),
                    cap: 6_500,
                    decides: BTreeSet::new(),
                },
            );
            self.profiles.insert(
                "pad".to_owned(),
                ProfileSpec {
                    block: vec!["p".to_owned()],
                    ..ProfileSpec::default()
                },
            );
        }
        for name in ["a", "b"] {
            let spec = self.bundles.entry(name.to_owned()).or_insert_with(|| BundleSpec {
                purpose: BundlePurpose::Block,
                rules: vec![format!("||filler-{name}.demo^")],
                cold: BTreeSet::new(),
                cap: 1,
                decides: BTreeSet::new(),
            });
            if spec.rules.iter().any(|r| r.contains(".pad-")) {
                continue;
            }
            let n = 20_000 + rng.below(25_001);
            spec.rules.extend(names(rng, name, n));
            spec.cap = n / (8 + rng.below(5));
        }
    }

    /// Drops the lookup provider and every attachment of it.
    pub fn without_provider(&mut self) {
        self.provider = None;
        for s in self.profiles.values_mut() {
            s.attach = None;
        }
    }

    /// Some profile attaches the provider `before_answer`. One the config runs but no profile
    /// attaches is stripped before a plan is made (`keep_required_providers`), set and all.
    pub fn attaches(&self) -> bool {
        self.provider.is_some() && self.profiles.values().any(|s| s.attach.is_some())
    }

    /// Some bundle holds a scope role: in the provider's own lists, or in an attachment's
    /// (#153 §3.3, the taint table's include and exclude roles).
    pub fn scoped(&self) -> bool {
        self.provider.as_ref().is_some_and(|p| p.scope().next().is_some())
            || self.profiles.values().any(|s| {
                s.attach
                    .as_ref()
                    .is_some_and(|(i, e)| !i.is_empty() || !e.is_empty())
            })
    }

    /// The bundle built from scratch as core would, its keys placed as the spec says.
    pub fn build(&self, name: &str) -> BuiltBundle {
        let spec = &self.bundles[name];
        let refs: Vec<&str> = spec.rules.iter().map(String::as_str).collect();
        let place = |k: &str, _: picket_rules::Flags| {
            if spec.cold.contains(k) {
                Part::Cold
            } else {
                Part::Hot
            }
        };
        let mut o = BuildOptions::new(name, spec.purpose);
        o.max_shard_keys = spec.cap;
        o.part_of = Some(&place);
        build(
            &compile_rules(
                &crate::bundlekit::parse_rules(&refs),
                &CompileOptions::new(spec.purpose, None),
            ),
            &o,
        )
        .unwrap()
    }

    /// The edge config of this revision, its bundles at `heads` and its verdict set at `sets`
    /// (empty when it runs no provider).
    pub fn config(
        &self,
        up: &crate::dnsh::FakeUpstream,
        heads: &BTreeMap<String, String>,
        sets: &BTreeMap<String, String>,
    ) -> Value {
        let profiles: serde_json::Map<String, Value> = self
            .profiles
            .iter()
            .map(|(p, s)| {
                let attached: Vec<Value> = s
                    .attach
                    .iter()
                    .map(|(include, exclude)| {
                        json!({
                            "provider": PROVIDER,
                            "timing": "before_answer",
                            "include_bundles": include,
                            "exclude_bundles": exclude,
                        })
                    })
                    .collect();
                (
                    p.clone(),
                    json!({
                        "upstream_group": "g",
                        "allow": s.allow,
                        "block": s.block,
                        "block_response": {"type": "nxdomain", "ttl": 10},
                        "response_checks": if s.checks_all { "all" } else { "skip_after_allow" },
                        "lookup_providers": attached,
                        "before_answer_budget_ms": 5000,
                        // No query records: one per query per publication is thousands a seed,
                        // and a full log buffer drops the events the gate reads.
                        "query_log": "none",
                    }),
                )
            })
            .collect();
        let clients: Vec<Value> = CLIENTS
            .iter()
            .zip(&self.clients)
            .map(|((name, range, tags), p)| {
                json!({"name": name, "source_ips": [range], "tags": tags, "profile": p})
            })
            .collect();
        let providers = match &self.provider {
            Some(pr) => json!({PROVIDER: {
                "module": "scripted",
                "config": {},
                "cache_generation": GENERATION,
                "before_answer_timeout_ms": 5000,
                "after_answer_timeout_ms": 5000,
                "fail_mode": "open",
                "retries": false,
                "cache": {"max_mib": 0},
                "limits": {"rps": 1000000, "burst": 1000000},
                "scope": {
                    "include_bundles": pr.include,
                    "exclude_bundles": pr.exclude,
                    "qtypes": ["A", "AAAA"],
                },
            }}),
            None => json!({}),
        };
        json!({
            "edge": {"id": "e-01", "name": "test-edge", "platform": "debian"},
            "listeners": [{"id": "lan-dns", "proto": "dns", "bind": "127.0.0.1:0"}],
            "default_profile": "default",
            "clients": clients,
            "profiles": profiles,
            "upstreams": {"up1": crate::dnsh::plain_upstream(up, "udp")},
            "upstream_groups": {"g": {"upstreams": ["up1"], "strategy": "failover"}},
            "bundles": heads,
            "lookup_providers": providers,
            "verdict_sets": sets,
            "limits": {"client_qps": 1_000_000, "client_inflight": 10_000},
            "logging": {"spool_after_s": 1},
        })
    }
}

/// The name [`shield_by_transitional_lists`] gives the case the transitional runtime is for: a
/// queried name with an answer of its own and no other queried name under it.
pub const SHIELDED: &str = "track.demo";

/// Rewrites `old` and `new` into the case only the transitional runtime keeps unblocked (#120,
/// #153 §3.9): the target's `default` profile adds the allow bundle `x`, which allows
/// [`SHIELDED`] and is the same in both revisions, while the block bundle `a`, first in
/// `default`'s block list in both, blocks it in the target only. The list change taints
/// `default`, so `a` stages, and a degraded split swaps it part by part: once its part holding
/// the name is the target's, only `x` in the served allow list keeps the name unblocked while
/// the running client table still sends a client to `default`. No other bundle of either
/// revision writes a rule for the name, so each revision leaves it unblocked (the target by
/// `x`), and the source no client entry holds is on `default` in both. `a` holds no scope role,
/// so the split swaps it under a layer or the fast path. The rest of both revisions is as drawn.
pub fn shield_by_transitional_lists(old: &mut ObjectRevision, new: &mut ObjectRevision) {
    let rule = format!("||{SHIELDED}^");
    let drop_name = |spec: &mut BundleSpec| {
        spec.rules
            .retain(|r| !(r.contains(&format!("||{SHIELDED}^")) || r.ends_with(&format!(" {SHIELDED}"))));
        spec.decides.remove(SHIELDED);
        spec.cold.remove(&reverse_dotted(SHIELDED));
    };
    for rev in [&mut *old, &mut *new] {
        rev.bundles.values_mut().for_each(drop_name);
    }
    let blank = |name: &str, purpose| BundleSpec {
        purpose,
        rules: vec![format!("||filler-{name}.demo^")],
        cold: BTreeSet::new(),
        cap: 1,
        decides: BTreeSet::new(),
    };
    // `x`: one spec in both revisions, allowing the name.
    let mut x = new
        .bundles
        .get("x")
        .or_else(|| old.bundles.get("x"))
        .cloned()
        .unwrap_or_else(|| blank("x", BundlePurpose::Allow));
    x.rules.push(rule.clone());
    x.decides.insert(SHIELDED.to_owned());
    // `a`: the running version without a rule for the name, the target's blocking it.
    let base = old
        .bundles
        .get("a")
        .or_else(|| new.bundles.get("a"))
        .cloned()
        .unwrap_or_else(|| blank("a", BundlePurpose::Block));
    let mut a = new.bundles.get("a").cloned().unwrap_or_else(|| base.clone());
    a.rules.push(rule);
    a.decides.insert(SHIELDED.to_owned());
    old.bundles.insert("a".to_owned(), base);
    new.bundles.insert("a".to_owned(), a);
    for rev in [&mut *old, &mut *new] {
        rev.bundles.insert("x".to_owned(), x.clone());
        // `a` in a block role only: in an exclude scope a split gives it union mode, and in an
        // include scope it would decide whether the provider runs (§3.3, `split_mode`).
        for s in rev.profiles.values_mut() {
            if let Some((include, exclude)) = s.attach.as_mut() {
                include.retain(|b| b != "a");
                exclude.retain(|b| b != "a");
            }
        }
        if let Some(pr) = rev.provider.as_mut() {
            pr.include.retain(|b| b != "a");
            pr.exclude.retain(|b| b != "a");
        }
        let p = rev.profiles.entry(PROFILES[0].to_owned()).or_default();
        p.block.retain(|b| b != "a");
        p.block.insert(0, "a".to_owned());
    }
    if let Some(p) = old.profiles.get_mut(PROFILES[0]) {
        p.allow.retain(|b| b != "x");
    }
    if let Some(p) = new.profiles.get_mut(PROFILES[0])
        && !p.allow.iter().any(|b| b == "x")
    {
        p.allow.push("x".to_owned());
    }
}

/// The upstream the gate's edges share: an address for every name, and for a [`CNAMED`] name a
/// chain through its alias, so the response stage has a name of its own to decide.
pub fn upstream() -> impl Fn(&Msg, &[u8]) -> Act + Send + Sync + 'static {
    |m: &Msg, _q: &[u8]| {
        let name = m.qname.trim_end_matches('.');
        if m.qtype != 1 {
            return Act::Answer(Ans::records(vec![]));
        }
        match via_of(name) {
            Some(via) => Act::Answer(Ans::records(vec![
                cname(name, via, 300),
                a(via, "93.184.216.34", 300),
            ])),
            None => Act::Answer(Ans::records(vec![a(name, "93.184.216.34", 300)])),
        }
    }
}

/// Every source asking every name, a subdomain of it and a near miss.
pub fn corpus() -> Vec<ObjectQuery> {
    let mut out = Vec::new();
    for s in SOURCES {
        let client: IpAddr = s.parse().unwrap();
        for n in NAMES {
            for name in [n.to_owned(), format!("sub.{n}"), format!("near{n}")] {
                out.push(ObjectQuery {
                    client,
                    name: name.clone(),
                });
            }
        }
    }
    out
}

/// What `edge` answers each query, from the state it serves now.
pub async fn evaluate(edge: &Edge, queries: &[ObjectQuery]) -> Vec<Seen> {
    let mut out = Vec::with_capacity(queries.len());
    for (i, q) in queries.iter().enumerate() {
        let mut msg = crate::dnsh::Q::new(&q.name, 1).bytes();
        msg[..2].copy_from_slice(&u16::try_from(i % 65_536).unwrap().to_be_bytes());
        let inb = Inbound {
            msg: &msg,
            client: SocketAddr::new(q.client, 53_000),
            ingress: None,
            local: None,
            listener: "lan-dns",
            udp_payload: 1232,
            proto: Proto::Udp,
            named_profile: None,
            extension: false,
            internal: false,
            admitted: Admitted::Here,
        };
        let reply = pipeline::serve(edge, inb).await.reply.expect("a reply");
        let m = crate::dnsh::parse(&reply);
        out.push(if m.rcode == 3 && m.ede_codes().contains(&15) {
            Seen::Blocked
        } else if m.rcode == 0 {
            let mut ips = m.ips();
            ips.sort();
            Seen::Answer(ips)
        } else {
            Seen::Rcode(m.rcode)
        });
    }
    out
}

/// One publication as the queries saw it.
#[derive(Debug)]
pub struct ObjectPublication {
    pub object: Option<String>,
    /// Each bundle's version: a revert's last publication equals O's (#153 §3.11).
    pub versions: BTreeMap<String, picket_api::logs::BundleVersion>,
    pub seen: Vec<Seen>,
    /// Bundles holding an activation layer.
    pub layered: usize,
    /// Bundles in union mode: they retain the version they ran until phase 3 (#153 §3.5).
    pub unions: usize,
    /// Each profile's allow list as it served: the transitional runtime's while a degraded
    /// transition is under way (#153 §3.9), the config's otherwise.
    pub allow: BTreeMap<String, Vec<String>>,
    /// The attempt's record as the publication went out, its own entry last (#261 items 20, 22).
    pub executed: picket_edge::bundles::executed::Executed,
}

/// Runs the corpus at every publication, on the publisher's thread while activation holds its
/// lock: the state just stored is the one each query loads.
#[derive(Debug)]
pub struct ObjectObserver {
    pub queries: Arc<Vec<ObjectQuery>>,
    pub send: mpsc::UnboundedSender<ObjectPublication>,
}

impl PublicationObserver for ObjectObserver {
    fn published(&self, edge: &Edge, state: &ActiveState) {
        let Some(rt) = state.dns.as_ref() else {
            return;
        };
        let allow = rt
            .profiles
            .iter()
            .map(|(p, r)| (p.clone(), r.cfg.allow.clone()))
            .collect();
        let seen = tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(evaluate(edge, &self.queries))
        });
        #[expect(
            clippy::let_underscore_must_use,
            reason = "test synchronization channel where peer may already have exited"
        )]
        let _ = self.send.send(ObjectPublication {
            object: state.object_id.clone(),
            versions: state
                .versions
                .as_ref()
                .map(|v| v.bundles.clone())
                .unwrap_or_default(),
            seen,
            layered: state
                .bundles
                .bundles
                .values()
                .filter(|b| !b.layer().is_empty())
                .count(),
            unions: state
                .bundles
                .bundles
                .values()
                .filter(|b| b.previous().is_some())
                .count(),
            allow,
            executed: edge.bundles.executed(),
        });
    }
}

/// The profile serving a query from `source` under `rev` (edge.md §5): the first profile of the
/// client entries whose ranges hold it, most specific first (ties to the first listed), else the
/// default profile. Every profile admits every client here.
pub fn profile_of(rev: &ObjectRevision, source: IpAddr) -> String {
    let IpAddr::V4(src) = source else {
        return PROFILES[0].to_owned();
    };
    let mut holding: Vec<(u32, usize, &String)> = Vec::new();
    for (i, ((_, range, _), p)) in CLIENTS.iter().zip(&rev.clients).enumerate() {
        let bits: u32 = range.split_once('/').map_or(32, |(_, b)| b.parse().unwrap());
        if holds(range, IpAddr::V4(src))
            && let Some(p) = p
        {
            holding.push((bits, i, p));
        }
    }
    holding.sort_by_key(|(bits, i, _)| (std::cmp::Reverse(*bits), *i));
    holding
        .first()
        .map_or_else(|| PROFILES[0].to_owned(), |(_, _, p)| (*p).clone())
}

/// True when `spec` writes a rule that bears on `name`: one for the name itself, for a parent of
/// it, or for the alias its upstream answer goes through (the response stage decides that alias
/// as a name of its own). A bundle with no such rule matches nothing of this query in any state
/// of a split: a split moves keys between shards and can't invent one.
fn decides(spec: &BundleSpec, name: &str) -> bool {
    let under = |q: &str| {
        spec.decides
            .iter()
            .any(|d| q == d.as_str() || q.strip_suffix(d.as_str()).is_some_and(|p| p.ends_with('.')))
    };
    under(name) || via_of(name).is_some_and(under)
}

/// Every bundle `profiles` read under `rev`: each profile's ladder and attachment lists, and,
/// where a profile attaches the provider, the provider's own scope lists.
fn read_by(rev: &ObjectRevision, profiles: &BTreeSet<String>) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for p in profiles {
        let Some(s) = rev.profiles.get(p) else { continue };
        out.extend(s.bundles().cloned());
        if s.attach.is_some()
            && let Some(pr) = &rev.provider
        {
            out.extend(pr.scope().cloned());
        }
    }
    out
}

/// The bundles `profiles` read under `rev` in a role union mode doesn't cover (#86): a block list
/// (ladder step 3, which the response stage also runs on an alias) or an include scope, the
/// attachment's or the provider's own. A bundle in union mode keeps every part it replaces until
/// phase 3, and the edge reads the retained parts in two places only: an allow list (step 2) and
/// an exclude scope (`filter::excluded_by`). A degraded split gives union mode to an
/// exclude-role bundle and to an allow bundle in an include scope (`split_mode`), so if a profile
/// also reads such a bundle in one of these roles, its parts swap there with no protection, as
/// §3.9 allows a bundle with two role kinds to.
fn read_unshielded(rev: &ObjectRevision, profiles: &BTreeSet<String>) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for p in profiles {
        let Some(s) = rev.profiles.get(p) else { continue };
        out.extend(s.block.iter().cloned());
        if let Some((include, _)) = &s.attach {
            out.extend(include.iter().cloned());
            if let Some(pr) = &rev.provider {
                out.extend(pr.include.iter().cloned());
            }
        }
    }
    out
}

/// The naming client supplies rule names and tags even when another entry supplies the profile.
/// The most specific matching range wins, with ties going to the first listed entry.
/// `None`: no entry, so no client name or tag.
fn entry_of(rev: &ObjectRevision, source: IpAddr) -> Option<usize> {
    let mut holding: Vec<(u32, usize)> = CLIENTS
        .iter()
        .zip(&rev.clients)
        .enumerate()
        .filter(|(_, ((_, range, _), _))| holds(range, source))
        .map(|(i, ((_, range, _), _))| (range.split_once('/').map_or(32, |(_, b)| b.parse().unwrap()), i))
        .collect();
    holding.sort_by_key(|(bits, i)| (std::cmp::Reverse(*bits), *i));
    holding.first().map(|(_, i)| *i)
}

/// What `spec`'s rules decide for `name` asked by client entry `entry` (an A query), by
/// `picket_rules`' matcher, the reference the within-bundle gates hold a full load to: the
/// gate's expectation of a rule's effect comes from the rules, not from the edge.
fn outcome_of(spec: &BundleSpec, name: &str, entry: Option<usize>) -> Outcome {
    let refs: Vec<&str> = spec.rules.iter().map(String::as_str).collect();
    let m = BundleMatcher::new(spec.purpose, crate::bundlekit::parse_rules(&refs));
    let (names, tags): (Vec<&str>, Vec<&str>) = match entry {
        Some(i) => (vec![CLIENTS[i].0], CLIENTS[i].2.to_vec()),
        None => (Vec::new(), Vec::new()),
    };
    let ctx = QueryCtx {
        qtype: 1,
        client_ip: None,
        client_names: &names,
        client_tags: &tags,
    };
    m.match_dotted(name, &ctx).outcome
}

/// The queries a degraded transition's intermediate assertion holds (#153 §3.9), as
/// [`untouched`] gives them.
#[derive(Debug)]
pub struct Untouched {
    /// Every query held.
    pub all: Vec<bool>,
    /// Those held only because union mode keeps them unblocked (#86).
    pub unions: Vec<bool>,
    /// Those held only because the transitional runtime's allow lists keep them unblocked
    /// (#120): a split bundle that swaps under a layer or the fast path decides them, and an
    /// allow bundle the transitional lists add allows them.
    pub transitional: Vec<bool>,
    /// Of `transitional`, the candidates the lists are what keeps unblocked, by the rules: the
    /// split bundle named here, in the running profile's block list, blocks the name for the
    /// client asking in its target version and decides nothing of it in the running one, while
    /// nothing before it in that ladder can decide the query ([`shield_of`]). Whether a
    /// publication serves that bundle at its target, where the name would then be blocked
    /// without the lists, is the publication's to say.
    pub shielded: Vec<Option<String>>,
}

/// The queries a degraded transition leaves alone (#153 §3.9): those union mode keeps unblocked,
/// those the transitional runtime keeps unblocked, and those no unprotected split bundle can
/// decide. `split` is the staged group the transition splits part by part and `modes` each
/// bundle's mode in the plan, both from the attempt's record.
///
/// A split bundle can decide a query when a profile serving it ([`profile_of`] each revision)
/// reads that bundle — in its ladder, in its attachment's scope lists or, for an attached
/// provider, in the provider's own — and the bundle writes a rule bearing on the query's name
/// ([`decides`]). A bundle with no such rule matches nothing of the query in any state of a
/// split, which moves keys between shards and can't invent one. The split leaves a query alone
/// unless such a bundle swaps unprotected for it: one in union mode protects it, because the
/// edge reads the parts it replaced beside the new ones, unless a serving profile also reads it
/// in a role union mode doesn't cover ([`read_unshielded`]). Those queries are held, and they
/// hold union mode itself to the assertion; `Untouched::unions` marks them.
///
/// The transitional runtime protects a query too (#120). Until the config swap the edge serves
/// the running revision's client table, so the profile `p` the running revision gives the client,
/// with `p`'s running allow list followed by the bundles only the target's `p` lists (§3.9). An
/// allow match at ladder step 2 answers before step 3 and turns the lookup off, so a query an
/// allow bundle of that list allows is unblocked whatever the block bundles' parts are. That
/// holds for an added allow bundle whose rules are the same in both revisions, or which the
/// running revision lacks (loaded whole before the transitional runtime is published): its
/// state is then one the rules decide, by [`outcome_of`]. A query is held this way where such a
/// bundle allows it and every split bundle deciding it swaps under a layer or the fast path,
/// which keep each of its own names to an answer of one revision or the other; the profile list
/// is then the only difference the split exposes. `Untouched::transitional` marks them.
///
/// That union mode and the transitional lists protect an allow list relies on what this
/// generator writes. A step-2 allow isn't monotone in general: under `response_checks: all` it
/// takes a query past a step-3 answer to the response stage, where a block on the alias or an
/// address can block it, and a union's retained parts or the transitional allow lists can grow
/// step 2 in a state neither revision has. Here no bundle writes a rule for a [`CNAMED`] name or
/// an address, and the provider fails open, so that can't happen. A generator that writes such
/// rules needs this to drop a query whose serving profile checks every response beside a block
/// bundle with an answer, wherever step 2 can grow.
///
/// Before #54 a query was dropped as soon as a serving profile listed any split bundle, which
/// dropped every query of a profile whose ladder held one. Until #86, every query a split bundle
/// in union mode decided was dropped too, and until #120 every one a split block bundle decided.
pub fn untouched(
    old: &ObjectRevision,
    new: &ObjectRevision,
    split: &[String],
    modes: &BTreeMap<String, String>,
    queries: &[ObjectQuery],
) -> Untouched {
    // Which split bundles run in union mode, and which swap under a layer or the fast path.
    let union = |b: &String| modes.get(b).is_some_and(|m| m.starts_with("Union"));
    let kept = |b: &String| {
        modes
            .get(b)
            .is_some_and(|m| m == "FastPath" || m.starts_with("Layer("))
    };
    // The corpus asks every name from each of five addresses, so the profiles serving an address
    // and the split bundles they read are settled once per address.
    // Each split bundle they read, and whether union mode protects every role they read it in.
    let mut read: BTreeMap<IpAddr, Vec<(&String, bool)>> = BTreeMap::new();
    for q in queries {
        if read.contains_key(&q.client) {
            continue;
        }
        let profiles = BTreeSet::from([profile_of(old, q.client), profile_of(new, q.client)]);
        let reach: BTreeSet<String> = read_by(old, &profiles)
            .union(&read_by(new, &profiles))
            .cloned()
            .collect();
        let unshielded: BTreeSet<String> = read_unshielded(old, &profiles)
            .union(&read_unshielded(new, &profiles))
            .cloned()
            .collect();
        read.insert(
            q.client,
            split
                .iter()
                .filter(|b| reach.contains(*b))
                .map(|b| (b, union(b) && !unshielded.contains(b)))
                .collect(),
        );
    }
    let decided = |b: &String, name: &str| {
        [old, new]
            .iter()
            .any(|rev| rev.bundles.get(b).is_some_and(|s| decides(s, name)))
    };
    // The allow bundles the transitional lists add to each profile the running revision has and
    // the target keeps, with a state the rules decide: the same in both revisions, or new.
    let added: BTreeMap<&String, Vec<&BundleSpec>> = old
        .profiles
        .iter()
        .filter_map(|(p, s)| {
            let t = new.profiles.get(p)?;
            let specs = t
                .allow
                .iter()
                .filter(|b| !s.allow.contains(b))
                .filter_map(|b| {
                    let spec = new.bundles.get(b)?;
                    old.bundles.get(b).is_none_or(|o| o == spec).then_some(spec)
                })
                .collect();
            Some((p, specs))
        })
        .collect();
    // Whether a bundle's rules allow a name, settled once per (bundle, name): allow bundles hold
    // no client-dependent rule.
    let mut allowed: BTreeMap<(*const BundleSpec, String), bool> = BTreeMap::new();
    let mut allows = |spec: &BundleSpec, name: &str| -> bool {
        *allowed
            .entry((std::ptr::from_ref(spec), name.to_owned()))
            .or_insert_with(|| outcome_of(spec, name, None) == Outcome::Allow)
    };
    let mut out = Untouched {
        all: Vec::with_capacity(queries.len()),
        unions: Vec::with_capacity(queries.len()),
        transitional: Vec::with_capacity(queries.len()),
        shielded: Vec::with_capacity(queries.len()),
    };
    for q in queries {
        let deciding: Vec<(&String, bool)> = read[&q.client]
            .iter()
            .filter(|(b, _)| decided(b, &q.name))
            .map(|(b, shielded)| (*b, *shielded))
            .collect();
        let by_unions = deciding.iter().all(|(_, s)| *s);
        let p = profile_of(old, q.client);
        let by_lists = !by_unions
            && deciding.iter().all(|(b, _)| kept(b))
            && added
                .get(&p)
                .is_some_and(|specs| specs.iter().any(|s| allows(s, &q.name)));
        let shielded = by_lists
            .then(|| shield_of(old, new, &p, split, modes, q, &mut allows))
            .flatten();
        out.all.push(by_unions || by_lists);
        out.unions.push(by_unions && !deciding.is_empty());
        out.transitional.push(by_lists);
        out.shielded.push(shielded);
    }
    out
}

/// The split bundle that, by the rules, blocks query `q` in its target version once the running
/// profile `p`'s ladder reaches it with the transitional allow lists absent (#120): the first
/// terminal decision of that ladder as the running config orders it, for the naming client
/// ([`entry_of`]). `None` when the ladder can end elsewhere first.
///
/// Step 2, the running allow list: no bundle of it may allow the name in some state. A bundle
/// the same in both revisions decides as its rules do; a changing one may serve parts of each
/// (union mode retains the old beside the new), so it must write no rule bearing on the name.
/// Step 3, the running block list in order: a bundle before the candidate must be unable to end
/// the ladder (a block, a rewrite or a host mapping) in either revision, and one that can mix
/// beyond them (union mode, unprotected) must write no rule bearing on the name; under a layer
/// or the fast path, as a whole step or unchanged, its state blocks nothing both versions leave
/// unblocked and answers as both do (§3.2). The candidate is split, swaps under a layer or the
/// fast path, decides nothing of the name in the running version and blocks it in the target's:
/// with every part at the target's, its layer holds no allow item of the running version for the
/// name, so the target's block decides.
fn shield_of(
    old: &ObjectRevision,
    new: &ObjectRevision,
    p: &str,
    split: &[String],
    modes: &BTreeMap<String, String>,
    q: &ObjectQuery,
    allows: &mut impl FnMut(&BundleSpec, &str) -> bool,
) -> Option<String> {
    let running = old.profiles.get(p)?;
    let entry = entry_of(old, q.client);
    let versions =
        |b: &String| -> Vec<&BundleSpec> { [old, new].iter().filter_map(|r| r.bundles.get(b)).collect() };
    let bears = |b: &String| versions(b).iter().any(|s| decides(s, &q.name));
    for b in &running.allow {
        let v = versions(b);
        let fixed = v.windows(2).all(|w| w[0] == w[1]);
        if (fixed && v.iter().any(|s| allows(s, &q.name))) || (!fixed && bears(b)) {
            return None;
        }
    }
    let mode = |b: &String| modes.get(b).map_or("", String::as_str);
    for b in &running.block {
        let kept = mode(b) == "FastPath" || mode(b).starts_with("Layer(");
        let outcome = |r: &ObjectRevision| r.bundles.get(b).map(|s| outcome_of(s, &q.name, entry));
        if split.contains(b)
            && kept
            && outcome(old) == Some(Outcome::None)
            && outcome(new) == Some(Outcome::Block)
        {
            return Some(b.clone());
        }
        let terminal = [old, new]
            .iter()
            .filter_map(|r| outcome(r))
            .any(|o| !matches!(o, Outcome::None | Outcome::Exception));
        let mixes = mode(b).starts_with("Union") || mode(b).starts_with("Unprotected");
        if terminal || (mixes && bears(b)) {
            return None;
        }
    }
    None
}

/// True when `rev` blocks a CNAMED query although no bundle its profile reads writes a rule for
/// the name itself: the response stage decided it, on the alias the answer goes through
/// (rules.md §5 step 5). `reference` is what an edge started fresh on `rev` answered.
pub fn cname_stage_block(rev: &ObjectRevision, reference: &[Seen], queries: &[ObjectQuery]) -> bool {
    queries.iter().zip(reference).any(|(q, s)| {
        let Some(via) = via_of(&q.name) else {
            return false;
        };
        if *s != Seen::Blocked {
            return false;
        }
        // The response stage runs the profile's ladder, so only a bundle of that ladder can have
        // blocked the alias; one in a scope role decides whether the provider runs, not this.
        let Some(profile) = rev.profiles.get(&profile_of(rev, q.client)) else {
            return false;
        };
        let wrote = |name: &str| {
            profile
                .allow
                .iter()
                .chain(&profile.block)
                .any(|b| rev.bundles.get(b).is_some_and(|sp| sp.decides.contains(name)))
        };
        wrote(via) && !wrote(&q.name)
    })
}

/// True when `rev`'s verdict set blocked a query no bundle of the profile's ladder writes a rule
/// for: the lookup decided it at step 4, after the ladder passed it (`reference` is what an edge
/// started fresh on `rev` answered).
pub fn verdict_set_blocked(rev: &ObjectRevision, reference: &[Seen], queries: &[ObjectQuery]) -> bool {
    queries.iter().zip(reference).any(|(q, s)| {
        if *s != Seen::Blocked || !VERDICT_NAMES.contains(&q.name.as_str()) {
            return false;
        }
        let Some(profile) = rev.profiles.get(&profile_of(rev, q.client)) else {
            return false;
        };
        !profile
            .allow
            .iter()
            .chain(&profile.block)
            .any(|b| rev.bundles.get(b).is_some_and(|sp| sp.decides.contains(&q.name)))
    })
}

/// Whether some name answers two ways under `rev` to two clients of one profile that differ only
/// in the `$client` rules' name, and whether to two that differ only in the `kids` tag. With the
/// same profile and the same bundles, only a `$client` rule can decide the first pair apart and
/// only a `$ctag` rule the second, so each stands for its own modifier (`reference` is what an
/// edge started fresh on `rev` answered).
pub fn client_differs(rev: &ObjectRevision, reference: &[Seen], queries: &[ObjectQuery]) -> (bool, bool) {
    let named = |ip: IpAddr| {
        CLIENTS
            .iter()
            .zip(&rev.clients)
            .any(|((name, range, _), _)| *name == CLIENT_NAMED && holds(range, ip))
    };
    let tagged = |ip: IpAddr| {
        CLIENTS
            .iter()
            .zip(&rev.clients)
            .any(|((_, range, tags), _)| tags.contains(&CLIENT_TAG) && holds(range, ip))
    };
    // By (profile, name): what each client saw, with the two traits that can tell them apart.
    /// (named by `$client`, carrying the `$ctag` tag, what it saw).
    type Saw<'a> = (bool, bool, &'a Seen);
    let mut by: BTreeMap<(String, &str), Vec<Saw<'_>>> = BTreeMap::new();
    for (q, s) in queries.iter().zip(reference) {
        by.entry((profile_of(rev, q.client), q.name.as_str()))
            .or_default()
            .push((named(q.client), tagged(q.client), s));
    }
    let mut differs = (false, false);
    for seen in by.values() {
        for a in seen {
            for b in seen {
                if a.2 == b.2 {
                    continue;
                }
                differs.0 |= a.0 != b.0 && a.1 == b.1;
                differs.1 |= a.1 != b.1 && a.0 == b.0;
            }
        }
    }
    differs
}

/// True when the address range `range` holds `ip`.
fn holds(range: &str, ip: IpAddr) -> bool {
    let (IpAddr::V4(ip), Some((addr, bits))) = (ip, range.split_once('/').or(Some((range, "32")))) else {
        return false;
    };
    let (Ok(addr), Ok(bits)) = (addr.parse::<std::net::Ipv4Addr>(), bits.parse::<u32>()) else {
        return false;
    };
    let mask = u32::MAX.checked_shl(32 - bits).unwrap_or(0);
    u32::from(ip) & mask == u32::from(addr) & mask
}

/// Violations of the gate, gathered over every seed so a failing run names them all.
#[derive(Debug, Default)]
pub struct Violations(pub Vec<String>);

impl Violations {
    /// The violations grouped by seed and phase, each group's count and first example.
    pub fn summary(&self) -> String {
        let mut groups: BTreeMap<&str, (usize, &str)> = BTreeMap::new();
        for v in &self.0 {
            let key = v.split(':').next().unwrap_or(v);
            groups.entry(key).or_insert((0, v)).0 += 1;
        }
        groups
            .iter()
            .map(|(k, (n, first))| format!("{k}: {n}, e.g. {first}"))
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// The intermediate assertion (#153 §3.11): a query every participating complete revision
    /// leaves unblocked isn't blocked, and an answer is one of theirs or the upstream's. Only the
    /// queries `held` marks are held to it.
    pub fn intermediate(
        &mut self,
        phase: &str,
        queries: &[ObjectQuery],
        revisions: &[&[Seen]],
        seen: &[Seen],
        upstream: &Seen,
        held: &[bool],
    ) {
        for (i, s) in seen.iter().enumerate() {
            if !held[i] {
                continue;
            }
            let all_unblocked = revisions.iter().all(|r| r[i] != Seen::Blocked);
            if !all_unblocked {
                continue;
            }
            let ok = match s {
                Seen::Blocked => false,
                Seen::Answer(_) => s == upstream || revisions.iter().any(|r| r[i] == *s),
                Seen::Rcode(_) => revisions.iter().any(|r| r[i] == *s),
            };
            if !ok {
                self.0.push(format!(
                    "{phase}: {} from {} got {s:?}, the revisions {:?}",
                    queries[i].name,
                    queries[i].client,
                    revisions.iter().map(|r| &r[i]).collect::<Vec<_>>()
                ));
            }
        }
    }

    /// A complete revision equals its reference.
    pub fn complete(&mut self, phase: &str, queries: &[ObjectQuery], expected: &[Seen], seen: &[Seen]) {
        for (i, (e, s)) in expected.iter().zip(seen).enumerate() {
            if e != s {
                self.0.push(format!(
                    "{phase} (complete): {} from {} got {s:?}, expected {e:?}",
                    queries[i].name, queries[i].client
                ));
            }
        }
    }
}
