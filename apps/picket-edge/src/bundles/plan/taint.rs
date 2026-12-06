//! Taint and closure (#153 §3.3, §3.4; step 4b): which profiles are tainted, which changing
//! bundles stage, and which provider units stage, from the running config, the target and what
//! each changing bundle's heads say ([`BundleFacts`]).
//!
//! - **Roles** ([`roles`]): the `allow` list, the `block` list, include (a provider's
//!   `scope.include_bundles`, an attachment's `include_bundles`) and exclude (the two
//!   `exclude_bundles`), from both configs.
//! - **The safe class** (§3.3's table, [`table`]): a change swaps part by part only in a block list
//!   (block bundles), an allow list (allow bundles, in union mode) or include lists (block and
//!   scope bundles, single-list, the provider unit not staged). Everything else stages.
//! - **Taint** (§3.4 rules 1–6) and the **closure** (rule 7, [`closure`]): the fixed point of a
//!   tainted profile staging its changing ladder bundles and the units of the providers it
//!   attaches `before_answer`, a staged bundle tainting the profiles that have it in a ladder role
//!   and staging the units of the providers that have it in a scope role, and a staged unit
//!   staging its changing scope bundles. The closure runs only through changing bundles.

use std::collections::{BTreeMap, BTreeSet};

use picket_api::edge_config::{EdgeConfig, LookupTiming, Profile};
use serde_json::{Map, Value};

/// A role kind a bundle holds (#153 §3.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Role {
    Allow,
    Block,
    Include,
    Exclude,
}

/// Why a changing bundle stages (#153 §3.3, §3.4).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum StageReason {
    /// Its `action` (purpose) changes.
    Action,
    /// Its `hash_seed` changes, or it is another bundle under the same id: loaded whole.
    HashSeed,
    /// The target's shard map isn't one the parts can reach by single shards and split or merge
    /// groups (§3.2's placement purity).
    Placement(String),
    /// A head of `V` has no record of its overrides (§3.8).
    NoMetadata(String),
    /// Its answers change: `answers_digest` differs across `V`.
    Answers,
    /// Its layer passes the pattern and entity budget (§5.2; rule 6).
    LayerBudget(String),
    /// A layer would be refused for another reason (a head of `V` holds answers in a scope role).
    LayerRefused(String),
    /// The running config names it but it isn't loaded: it loads with the config.
    NotLoaded,
    /// No role in either config (no profile reads it; staging is the default).
    NoRole,
    /// Two role kinds across the configs.
    TwoRoles,
    /// An exclude list names it.
    Exclude,
    /// An allow bundle in a scope role.
    AllowInScope,
    /// A list its action doesn't belong in (validation refuses it; staged all the same).
    WrongList,
    /// Changing include-role bundles of this provider sit in both include lists of one of its
    /// attachments.
    MultiList(String),
    /// Closure: a tainted profile has it in a ladder role.
    Profile(String),
    /// Closure: a staged provider unit has it in a scope role.
    Unit(String),
}

impl StageReason {
    /// The reason as events name it (`activation_unstaged`'s `taint`): its kind in snake case,
    /// and what it names after a colon.
    pub fn label(&self) -> String {
        let named = |kind: &str, what: &str| format!("{kind}: {}", crate::diag::cap(what));
        match self {
            StageReason::Action => "action".into(),
            StageReason::HashSeed => "hash_seed".into(),
            StageReason::Placement(w) => named("placement", w),
            StageReason::NoMetadata(h) => named("no_metadata", h),
            StageReason::Answers => "answers".into(),
            StageReason::LayerBudget(w) => named("layer_budget", w),
            StageReason::LayerRefused(w) => named("layer_refused", w),
            StageReason::NotLoaded => "not_loaded".into(),
            StageReason::NoRole => "no_role".into(),
            StageReason::TwoRoles => "two_roles".into(),
            StageReason::Exclude => "exclude".into(),
            StageReason::AllowInScope => "allow_in_scope".into(),
            StageReason::WrongList => "wrong_list".into(),
            StageReason::MultiList(p) => named("multi_list", p),
            StageReason::Profile(p) => named("profile", p),
            StageReason::Unit(p) => named("unit", p),
        }
    }
}

/// Why a profile is tainted (#153 §3.4).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Taint {
    /// Rule 1: a global field changed (its name).
    Global(String),
    /// Rule 2: one of its own fields changed.
    Field(String),
    /// Rule 3: an upstream it reaches changed (the group or zone).
    Upstream(String),
    /// Rule 4: a changing bundle in its ladder is outside the safe class.
    BundleClass(String),
    /// Rule 5, the answer rule: `allow` has an allow change and `answers` holds answers.
    AnswerRule { allow: String, answers: String },
    /// Rule 6: a changing bundle in its ladder needs a layer over the pattern and entity budget.
    PatternBudget(String),
    /// Rule 7, closure: a changing bundle in its ladder is staged because of another profile or
    /// a provider unit.
    Closure(String),
}

/// Why a provider unit stages (#153 §3.3).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum UnitTrigger {
    /// Its settings changed (added or removed included). The secrets they reference aren't
    /// members: their values reach the running clients apart from activations (0131), and a
    /// changed reference is a settings change.
    Settings,
    /// Its verdict-set head changed.
    Set,
    /// A member scope bundle stages.
    Bundle(String),
    /// A tainted profile attaches it `before_answer`.
    Profile(String),
}

/// What the taint reads of one bundle (every bundle either config names).
#[derive(Clone, Debug, Default)]
pub struct BundleFacts {
    /// Its target differs from what runs.
    pub changing: bool,
    /// The bundle's purpose in the target (`None`: the target doesn't name it).
    pub allow_purpose: bool,
    /// Reasons its own change stages whatever its roles (action, seed, placement, metadata,
    /// answers, the layer's budget).
    pub outside: Vec<StageReason>,
    /// An allow change across its participating heads `V` (rule 5): a block bundle whose
    /// `overrides` blob id differs across `V`, an allow bundle whose head id does.
    pub allow_change: bool,
    /// Some head of `V` holds answers.
    pub has_answers: bool,
}

/// The outcome of taint and closure.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Tainted {
    /// Tainted profiles, each with why.
    pub profiles: BTreeMap<String, Vec<Taint>>,
    /// Staged bundles, each with why.
    pub bundles: BTreeMap<String, Vec<StageReason>>,
    /// Staged provider units, each with why.
    pub units: BTreeMap<String, Vec<UnitTrigger>>,
}

/// The role kinds `bundle` holds in `c`.
pub fn roles(c: &EdgeConfig, bundle: &str) -> BTreeSet<Role> {
    let has = |v: &[String]| v.iter().any(|b| b == bundle);
    let mut out = BTreeSet::new();
    for p in c.profiles.values() {
        if has(&p.allow) {
            out.insert(Role::Allow);
        }
        if has(&p.block) {
            out.insert(Role::Block);
        }
        for a in &p.lookup_providers {
            if has(&a.include_bundles) {
                out.insert(Role::Include);
            }
            if has(&a.exclude_bundles) {
                out.insert(Role::Exclude);
            }
        }
    }
    for p in c.lookup_providers.values() {
        if has(&p.settings.scope.include_bundles) {
            out.insert(Role::Include);
        }
        if has(&p.settings.scope.exclude_bundles) {
            out.insert(Role::Exclude);
        }
    }
    out
}

/// §3.3's table for a changing bundle with `roles` (both configs) whose target is an allow bundle
/// when `allow`: `None` when it may swap part by part (block items, and allow items with the layer
/// or in union mode), else why it stages. Include roles are further held to single-list and the
/// provider unit ([`closure`]).
pub fn table(roles: &BTreeSet<Role>, allow: bool) -> Option<StageReason> {
    let only = |r: Role| roles.len() == 1 && roles.contains(&r);
    if roles.is_empty() {
        Some(StageReason::NoRole)
    } else if roles.len() > 1 {
        Some(StageReason::TwoRoles)
    } else if only(Role::Exclude) {
        Some(StageReason::Exclude)
    } else if only(Role::Allow) {
        (!allow).then_some(StageReason::WrongList)
    } else if only(Role::Block) {
        allow.then_some(StageReason::WrongList)
    } else {
        // Include only.
        allow.then_some(StageReason::AllowInScope)
    }
}

fn object(v: Result<Value, serde_json::Error>) -> Option<Map<String, Value>> {
    match v {
        Ok(Value::Object(m)) => Some(m),
        _ => None,
    }
}

/// The keys of `a` and `b` whose values differ (a key in one only included).
fn differing(a: &Map<String, Value>, b: &Map<String, Value>) -> Vec<String> {
    let keys: BTreeSet<&String> = a.keys().chain(b.keys()).collect();
    keys.into_iter()
        .filter(|k| a.get(*k) != b.get(*k))
        .cloned()
        .collect()
}

/// Rule 1: the global fields that changed. Every field but those that never taint and those the
/// other rules read: `profiles` (only a profile added or removed, and any profile's
/// `admitted_sources`, are global), `lookup_providers` (the provider units), and `upstreams`,
/// `upstream_groups` and `forward_zones` (rule 3). `listeners` count without their `limits`, and
/// `limits` without `client_qps` and `client_inflight`. A field this list doesn't name taints.
pub fn global_changes(old: &EdgeConfig, new: &EdgeConfig) -> Vec<String> {
    const SKIP: [&str; 12] = [
        "edge",
        "logging",
        "checks",
        "memory",
        "firewall",
        "unifi",
        "lanca_root",
        "lookup_providers",
        "upstreams",
        "upstream_groups",
        "forward_zones",
        "profiles",
    ];
    let strip = |c: &EdgeConfig| {
        let mut m = object(serde_json::to_value(c))?;
        for k in SKIP {
            m.remove(k);
        }
        if let Some(Value::Array(ls)) = m.get_mut("listeners") {
            for l in ls.iter_mut() {
                if let Some(o) = l.as_object_mut() {
                    o.remove("limits");
                }
            }
        }
        if let Some(Value::Object(l)) = m.get_mut("limits") {
            l.remove("client_qps");
            l.remove("client_inflight");
        }
        Some(m)
    };
    let mut out = match (strip(old), strip(new)) {
        (Some(a), Some(b)) => differing(&a, &b),
        // A config that doesn't serialize as an object: everything counts as changed.
        _ => vec!["config".to_owned()],
    };
    let names = |c: &EdgeConfig| c.profiles.keys().cloned().collect::<BTreeSet<_>>();
    if names(old) != names(new) {
        out.push("profiles".to_owned());
    }
    for (name, p) in &new.profiles {
        if old
            .profiles
            .get(name)
            .is_some_and(|o| o.admitted_sources != p.admitted_sources)
        {
            out.push(format!("profiles.{name}.admitted_sources"));
        }
    }
    out
}

/// Rule 2: the profile's own fields that changed, other than those that never taint (`ttl`,
/// `firewall`, `query_log`, `temporary_allows`) and `admitted_sources` (global).
pub fn profile_changes(old: &Profile, new: &Profile) -> Vec<String> {
    const SKIP: [&str; 5] = [
        "ttl",
        "firewall",
        "query_log",
        "temporary_allows",
        "admitted_sources",
    ];
    let strip = |p: &Profile| {
        let mut m = object(serde_json::to_value(p))?;
        for k in SKIP {
            m.remove(k);
        }
        Some(m)
    };
    match (strip(old), strip(new)) {
        (Some(a), Some(b)) => differing(&a, &b),
        _ => vec!["profile".to_owned()],
    }
}

/// Rule 3: the upstream groups and forward zones `p` reaches in `c` (by name).
fn reach(c: &EdgeConfig, p: &Profile) -> (BTreeSet<String>, BTreeSet<String>) {
    let mut groups = BTreeSet::from([p.upstream_group.clone()]);
    let mut zones = BTreeSet::new();
    for z in &p.forward_zones {
        zones.insert(z.clone());
        if let Some(fz) = c.forward_zones.get(z) {
            groups.insert(fz.group.clone());
        }
    }
    (groups, zones)
}

/// Rule 3: what `p` reaches (in either config) that differs between them: a group's definition,
/// an upstream of the group in either config, or a forward zone's definition.
fn upstream_changes(old: &EdgeConfig, new: &EdgeConfig, profiles: &[&Profile]) -> Vec<String> {
    let mut groups = BTreeSet::new();
    let mut zones = BTreeSet::new();
    for p in profiles {
        for c in [old, new] {
            let (g, z) = reach(c, p);
            groups.extend(g);
            zones.extend(z);
        }
    }
    let mut out = Vec::new();
    for z in zones {
        if old.forward_zones.get(&z) != new.forward_zones.get(&z) {
            out.push(format!("forward_zones.{z}"));
        }
        // The zone's group in either config is reached too.
        for c in [old, new] {
            if let Some(fz) = c.forward_zones.get(&z) {
                groups.insert(fz.group.clone());
            }
        }
    }
    for g in groups {
        let (a, b) = (old.upstream_groups.get(&g), new.upstream_groups.get(&g));
        if a != b {
            out.push(format!("upstream_groups.{g}"));
            continue;
        }
        let ups: BTreeSet<&String> = a
            .iter()
            .chain(b.iter())
            .flat_map(|grp| grp.upstreams.iter())
            .collect();
        if ups.iter().any(|u| old.upstreams.get(*u) != new.upstreams.get(*u)) {
            out.push(format!("upstream_groups.{g}"));
        }
    }
    out
}

/// The bundles in `p`'s ladder (its `allow` and `block` lists).
fn ladder(p: &Profile) -> impl Iterator<Item = &String> {
    p.allow.iter().chain(p.block.iter())
}

/// Every bundle with a scope role for `provider` in `c`: its own `scope` lists and every
/// attachment's lists for it.
fn scope_bundles<'a>(c: &'a EdgeConfig, provider: &str) -> Vec<&'a String> {
    let mut out: Vec<&String> = Vec::new();
    if let Some(p) = c.lookup_providers.get(provider) {
        out.extend(p.settings.scope.include_bundles.iter());
        out.extend(p.settings.scope.exclude_bundles.iter());
    }
    for prof in c.profiles.values() {
        for a in prof.lookup_providers.iter().filter(|a| a.provider == provider) {
            out.extend(a.include_bundles.iter());
            out.extend(a.exclude_bundles.iter());
        }
    }
    out
}

/// Providers whose single-list condition fails (§3.3): for some attachment, changing include-role
/// bundles sit both in the provider's `scope.include_bundles` and in the attachment's
/// `include_bundles` (either config). Each with the changing include bundles concerned.
fn multi_list(configs: &[&EdgeConfig], changing: &BTreeSet<&str>) -> BTreeMap<String, BTreeSet<String>> {
    let mut out: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let providers: BTreeSet<&String> = configs
        .iter()
        .flat_map(|c| {
            c.lookup_providers.keys().chain(
                c.profiles
                    .values()
                    .flat_map(|p| p.lookup_providers.iter().map(|a| &a.provider)),
            )
        })
        .collect();
    for provider in providers {
        let own: BTreeSet<String> = configs
            .iter()
            .filter_map(|c| c.lookup_providers.get(provider))
            .flat_map(|p| p.settings.scope.include_bundles.iter())
            .filter(|b| changing.contains(b.as_str()))
            .cloned()
            .collect();
        if own.is_empty() {
            continue;
        }
        for c in configs {
            for prof in c.profiles.values() {
                for a in prof.lookup_providers.iter().filter(|a| a.provider == *provider) {
                    let theirs: BTreeSet<String> = a
                        .include_bundles
                        .iter()
                        .filter(|b| changing.contains(b.as_str()))
                        .cloned()
                        .collect();
                    if !theirs.is_empty() {
                        let e = out.entry(provider.clone()).or_default();
                        e.extend(own.iter().cloned());
                        e.extend(theirs);
                    }
                }
            }
        }
    }
    out
}

fn push<T: PartialEq>(v: &mut Vec<T>, x: T) -> bool {
    if v.contains(&x) {
        false
    } else {
        v.push(x);
        true
    }
}

/// Taint and closure (#153 §3.4) of moving from `old` (the running config; `None` when nothing
/// runs) to `new`, given what each bundle's heads say (`facts`, by bundle id) and the providers
/// whose verdict-set head changes (`sets`).
pub fn closure(
    old: Option<&EdgeConfig>,
    new: &EdgeConfig,
    facts: &BTreeMap<String, BundleFacts>,
    sets: &BTreeSet<String>,
) -> Tainted {
    let empty = EdgeConfig::default();
    let first = old.is_none();
    let old = old.unwrap_or(&empty);
    let configs = [old, new];
    let mut t = Tainted::default();
    let changing: BTreeSet<&str> = facts
        .iter()
        .filter(|(_, f)| f.changing)
        .map(|(b, _)| b.as_str())
        .collect();
    let profiles: BTreeSet<&String> = old.profiles.keys().chain(new.profiles.keys()).collect();
    let profile_list =
        |name: &str| -> Vec<&Profile> { configs.iter().filter_map(|c| c.profiles.get(name)).collect() };

    // Rule 1. A first activation has nothing to protect: every profile is new.
    let global = if first {
        vec!["config".to_owned()]
    } else {
        global_changes(old, new)
    };
    for name in &profiles {
        let e = t.profiles.entry((*name).clone()).or_default();
        for g in &global {
            push(e, Taint::Global(g.clone()));
        }
    }
    for name in &profiles {
        let ps = profile_list(name);
        // Rule 2 (a profile in one config only is rule 1's).
        if let (Some(o), Some(n)) = (old.profiles.get(*name), new.profiles.get(*name)) {
            for f in profile_changes(o, n) {
                push(t.profiles.entry((*name).clone()).or_default(), Taint::Field(f));
            }
        }
        // Rule 3.
        for u in upstream_changes(old, new, &ps) {
            push(t.profiles.entry((*name).clone()).or_default(), Taint::Upstream(u));
        }
        // Rule 5: an allow change and answers in its ladder, in either config.
        let in_ladder: BTreeSet<&String> = ps.iter().flat_map(|p| ladder(p)).collect();
        let allow = in_ladder
            .iter()
            .find(|b| facts.get(b.as_str()).is_some_and(|f| f.allow_change));
        let answers = in_ladder
            .iter()
            .find(|b| facts.get(b.as_str()).is_some_and(|f| f.has_answers));
        if let (Some(a), Some(h)) = (allow, answers) {
            push(
                t.profiles.entry((*name).clone()).or_default(),
                Taint::AnswerRule {
                    allow: (*a).clone(),
                    answers: (*h).clone(),
                },
            );
        }
    }
    t.profiles.retain(|_, v| !v.is_empty());

    // The table, and the bundles staged for their own change.
    let roles_of = |b: &str| -> BTreeSet<Role> { configs.iter().flat_map(|c| roles(c, b)).collect() };
    for b in &changing {
        let Some(f) = facts.get(*b) else { continue };
        let mut why = f.outside.clone();
        if let Some(r) = table(&roles_of(b), f.allow_purpose) {
            push(&mut why, r);
        }
        if !why.is_empty() {
            t.bundles.insert((*b).to_owned(), why);
        }
    }
    for (provider, bundles) in multi_list(&configs, &changing) {
        for b in bundles {
            push(
                t.bundles.entry(b).or_default(),
                StageReason::MultiList(provider.clone()),
            );
        }
    }

    // The provider units' own triggers.
    let providers: BTreeSet<&String> = old
        .lookup_providers
        .keys()
        .chain(new.lookup_providers.keys())
        .collect();
    for p in &providers {
        let e = t.units.entry((*p).clone()).or_default();
        if old.lookup_providers.get(*p) != new.lookup_providers.get(*p) {
            push(e, UnitTrigger::Settings);
        }
        if sets.contains(*p) {
            push(e, UnitTrigger::Set);
        }
    }
    for p in sets {
        push(t.units.entry(p.clone()).or_default(), UnitTrigger::Set);
    }
    t.units.retain(|_, v| !v.is_empty());

    // Rule 7: the fixed point.
    let own: BTreeSet<String> = t.bundles.keys().cloned().collect();
    loop {
        let mut changed = false;
        // A tainted profile stages its changing ladder bundles and the units of the providers it
        // attaches before_answer.
        // A profile tainted only through `b`'s closure doesn't stage `b` back: `b` is staged
        // already, and the link back would taint the profile that staged it.
        let tainted: Vec<String> = t.profiles.keys().cloned().collect();
        for name in &tainted {
            let only_through = |b: &String| {
                t.profiles[name]
                    .iter()
                    .all(|x| matches!(x, Taint::Closure(c) if c == b))
            };
            for p in profile_list(name) {
                for b in ladder(p).filter(|b| changing.contains(b.as_str()) && !only_through(b)) {
                    changed |= push(
                        t.bundles.entry(b.clone()).or_default(),
                        StageReason::Profile(name.clone()),
                    );
                }
                for a in p
                    .lookup_providers
                    .iter()
                    .filter(|a| a.timing == LookupTiming::BeforeAnswer)
                {
                    changed |= push(
                        t.units.entry(a.provider.clone()).or_default(),
                        UnitTrigger::Profile(name.clone()),
                    );
                }
            }
        }
        // A staged bundle taints the profiles with it in a ladder role and stages the units of the
        // providers with it in a scope role.
        let staged: Vec<String> = t.bundles.keys().cloned().collect();
        for b in &staged {
            let reason = if own.contains(b) {
                let budget = t
                    .bundles
                    .get(b)
                    .is_some_and(|w| w.iter().any(|r| matches!(r, StageReason::LayerBudget(_))));
                if budget {
                    Taint::PatternBudget(b.clone())
                } else {
                    Taint::BundleClass(b.clone())
                }
            } else {
                Taint::Closure(b.clone())
            };
            // No link back to what alone staged it.
            let why = t.bundles.get(b).cloned().unwrap_or_default();
            let only = |r: StageReason| why.iter().all(|x| *x == r);
            for name in &profiles {
                if profile_list(name).iter().any(|p| ladder(p).any(|x| x == b))
                    && !only(StageReason::Profile((*name).clone()))
                {
                    changed |= push(t.profiles.entry((*name).clone()).or_default(), reason.clone());
                }
            }
            for c in configs {
                let providers = c.lookup_providers.keys().chain(
                    c.profiles
                        .values()
                        .flat_map(|p| p.lookup_providers.iter().map(|a| &a.provider)),
                );
                for p in providers {
                    if scope_bundles(c, p).contains(&b) && !only(StageReason::Unit(p.clone())) {
                        changed |= push(
                            t.units.entry(p.clone()).or_default(),
                            UnitTrigger::Bundle(b.clone()),
                        );
                    }
                }
            }
        }
        // A staged unit stages its changing scope bundles.
        let units: Vec<String> = t.units.keys().cloned().collect();
        for p in &units {
            for c in configs {
                for b in scope_bundles(c, p) {
                    if changing.contains(b.as_str()) {
                        changed |= push(
                            t.bundles.entry(b.clone()).or_default(),
                            StageReason::Unit(p.clone()),
                        );
                    }
                }
            }
        }
        if !changed {
            break;
        }
    }
    t
}

#[cfg(test)]
mod tests {
    use super::*;
    use picket_api::edge_config::{LookupAttachment, LookupProviderConfig};

    fn profile(allow: &[&str], block: &[&str]) -> Profile {
        Profile {
            allow: allow.iter().map(|s| (*s).to_owned()).collect(),
            block: block.iter().map(|s| (*s).to_owned()).collect(),
            ..Profile::default()
        }
    }

    fn cfg(profiles: &[(&str, Profile)]) -> EdgeConfig {
        EdgeConfig {
            profiles: profiles
                .iter()
                .map(|(n, p)| ((*n).to_owned(), p.clone()))
                .collect(),
            ..EdgeConfig::default()
        }
    }

    fn changing() -> BundleFacts {
        BundleFacts {
            changing: true,
            ..BundleFacts::default()
        }
    }

    #[test]
    fn roles_and_the_table() {
        let mut c = cfg(&[("home", profile(&["al"], &["ads"]))]);
        let mut p = LookupProviderConfig::default();
        p.settings.scope.include_bundles = vec!["inc".into()];
        p.settings.scope.exclude_bundles = vec!["exc".into()];
        c.lookup_providers.insert("vp".into(), p);
        assert_eq!(roles(&c, "ads"), BTreeSet::from([Role::Block]));
        assert_eq!(roles(&c, "al"), BTreeSet::from([Role::Allow]));
        assert_eq!(roles(&c, "inc"), BTreeSet::from([Role::Include]));
        assert_eq!(roles(&c, "exc"), BTreeSet::from([Role::Exclude]));
        assert_eq!(table(&roles(&c, "ads"), false), None);
        assert_eq!(table(&roles(&c, "al"), true), None);
        assert_eq!(table(&roles(&c, "inc"), false), None);
        assert_eq!(table(&roles(&c, "inc"), true), Some(StageReason::AllowInScope));
        assert_eq!(table(&roles(&c, "exc"), false), Some(StageReason::Exclude));
        assert_eq!(table(&roles(&c, "none"), false), Some(StageReason::NoRole));
        assert_eq!(
            table(&BTreeSet::from([Role::Block, Role::Include]), false),
            Some(StageReason::TwoRoles)
        );
    }

    /// Rule 1 against the fields that never taint.
    #[test]
    fn global_fields() {
        let a = cfg(&[("home", profile(&[], &["ads"]))]);
        let mut b = a.clone();
        b.memory.bundle_budget_mib += 1;
        b.logging = picket_api::edge_config::LoggingConfig::default();
        b.limits.client_qps = 7;
        b.lanca_root = Some("x".into());
        assert!(global_changes(&a, &b).is_empty(), "{:?}", global_changes(&a, &b));
        b.limits.max_rrset_records = 3;
        assert_eq!(global_changes(&a, &b), vec!["limits".to_owned()]);
        let mut c = a.clone();
        c.default_profile = Some("home".into());
        assert_eq!(global_changes(&a, &c), vec!["default_profile".to_owned()]);
        let mut d = a.clone();
        d.profiles.get_mut("home").unwrap().admitted_sources = vec!["10.0.0.0/8".into()];
        assert_eq!(
            global_changes(&a, &d),
            vec!["profiles.home.admitted_sources".to_owned()]
        );
        // A profile's ttl never taints; its block response does.
        let (mut x, y) = (profile(&[], &["ads"]), profile(&[], &["ads"]));
        x.ttl.min = 9;
        assert!(profile_changes(&x, &y).is_empty());
        x.response_checks = picket_api::edge_config::ResponseChecks::default();
        x.before_answer_budget_ms = 1;
        assert_eq!(
            profile_changes(&x, &y),
            vec!["before_answer_budget_ms".to_owned()]
        );
    }

    /// A routine block update taints nothing; a client-table change taints every profile, whose
    /// changing ladder bundles then stage.
    #[test]
    fn a_client_change_taints_every_profile() {
        let a = cfg(&[
            ("home", profile(&[], &["ads"])),
            ("kids", profile(&[], &["games"])),
        ]);
        let facts = BTreeMap::from([
            ("ads".to_owned(), changing()),
            ("games".to_owned(), BundleFacts::default()),
        ]);
        let t = closure(Some(&a), &a, &facts, &BTreeSet::new());
        assert_eq!(t, Tainted::default());
        let mut b = a.clone();
        b.clients.push(picket_api::edge_config::Client {
            name: "tablet".into(),
            profile: Some("kids".into()),
            ..Default::default()
        });
        let t = closure(Some(&a), &b, &facts, &BTreeSet::new());
        assert_eq!(t.profiles.len(), 2);
        assert_eq!(
            t.bundles.get("ads"),
            Some(&vec![StageReason::Profile("home".into())])
        );
        // The unchanged bundle links nothing.
        assert!(!t.bundles.contains_key("games"));
    }

    /// A tainted profile stages the units of the providers it attaches before_answer, whose
    /// changing scope bundles stage with them; a staged scope bundle stages its unit, which
    /// taints no profile.
    #[test]
    fn a_tainted_profile_stages_its_providers_units() {
        let mut home = profile(&[], &["ads"]);
        home.lookup_providers = vec![LookupAttachment {
            provider: "vp".into(),
            timing: LookupTiming::BeforeAnswer,
            ..Default::default()
        }];
        let mut a = cfg(&[("home", home.clone()), ("kids", profile(&[], &["games"]))]);
        let mut p = LookupProviderConfig::default();
        p.settings.scope.include_bundles = vec!["inc".into()];
        p.settings.scope.exclude_bundles = vec![];
        a.lookup_providers.insert("vp".into(), p);
        let mut b = a.clone();
        b.profiles.get_mut("home").unwrap().block_response = picket_api::edge_config::BlockResponse {
            kind: picket_api::edge_config::BlockResponseType::Nxdomain,
            ..Default::default()
        };
        let facts = BTreeMap::from([
            ("ads".to_owned(), changing()),
            ("inc".to_owned(), changing()),
            ("games".to_owned(), changing()),
        ]);
        let t = closure(Some(&a), &b, &facts, &BTreeSet::new());
        assert!(t.profiles.contains_key("home"), "{t:?}");
        assert_eq!(
            t.units.get("vp"),
            Some(&vec![UnitTrigger::Profile("home".into())])
        );
        assert_eq!(t.bundles.get("inc"), Some(&vec![StageReason::Unit("vp".into())]));
        assert!(!t.profiles.contains_key("kids"));
        assert!(!t.bundles.contains_key("games"));
        // A verdict-set change alone stages only its unit (and its changing scope bundles).
        let t = closure(Some(&a), &a, &facts, &BTreeSet::from(["vp".to_owned()]));
        assert!(t.profiles.is_empty(), "{t:?}");
        assert_eq!(t.units.get("vp"), Some(&vec![UnitTrigger::Set]));
        assert_eq!(t.bundles.get("inc"), Some(&vec![StageReason::Unit("vp".into())]));
        assert!(!t.bundles.contains_key("ads"));
    }

    /// Rule 5 and rule 6, from the facts alone; rule 4 through the closure.
    #[test]
    fn the_answer_rule_and_the_pattern_budget() {
        let a = cfg(&[
            ("home", profile(&[], &["safe", "feed"])),
            ("kids", profile(&[], &["other"])),
        ]);
        let facts = BTreeMap::from([
            (
                "safe".to_owned(),
                BundleFacts {
                    has_answers: true,
                    ..BundleFacts::default()
                },
            ),
            (
                "feed".to_owned(),
                BundleFacts {
                    changing: true,
                    allow_change: true,
                    ..BundleFacts::default()
                },
            ),
            (
                "other".to_owned(),
                BundleFacts {
                    changing: true,
                    outside: vec![StageReason::LayerBudget("patterns".into())],
                    ..BundleFacts::default()
                },
            ),
        ]);
        let t = closure(Some(&a), &a, &facts, &BTreeSet::new());
        assert!(t.profiles["home"].contains(&Taint::AnswerRule {
            allow: "feed".into(),
            answers: "safe".into()
        }));
        assert_eq!(
            t.bundles.get("feed"),
            Some(&vec![StageReason::Profile("home".into())])
        );
        assert_eq!(t.profiles["kids"], vec![Taint::PatternBudget("other".into())]);
    }

    /// Rule 7: a bundle staged only through a tainted profile (`home`, by the answer rule) taints
    /// the other profiles with it in a ladder role through the closure. They don't stage it back,
    /// so `home` isn't tainted through it in turn.
    #[test]
    fn a_bundle_the_closure_staged_taints_its_other_profiles() {
        let a = cfg(&[
            ("home", profile(&[], &["safe", "feed"])),
            ("work", profile(&[], &["feed"])),
        ]);
        let facts = BTreeMap::from([
            (
                "safe".to_owned(),
                BundleFacts {
                    has_answers: true,
                    ..BundleFacts::default()
                },
            ),
            (
                "feed".to_owned(),
                BundleFacts {
                    changing: true,
                    allow_change: true,
                    ..BundleFacts::default()
                },
            ),
        ]);
        let t = closure(Some(&a), &a, &facts, &BTreeSet::new());
        assert_eq!(
            t.bundles.get("feed"),
            Some(&vec![StageReason::Profile("home".into())])
        );
        assert_eq!(t.profiles["work"], vec![Taint::Closure("feed".into())], "{t:?}");
        assert!(
            !t.profiles["home"].contains(&Taint::Closure("feed".into())),
            "{t:?}"
        );
    }

    /// Single-list: changing include bundles in both of an attachment's include lists stage.
    #[test]
    fn two_include_lists_stage() {
        let mut home = profile(&[], &[]);
        home.lookup_providers = vec![LookupAttachment {
            provider: "vp".into(),
            include_bundles: vec!["mine".into()],
            ..Default::default()
        }];
        let mut a = cfg(&[("home", home)]);
        let mut p = LookupProviderConfig::default();
        p.settings.scope.include_bundles = vec!["theirs".into()];
        p.settings.scope.exclude_bundles = vec![];
        a.lookup_providers.insert("vp".into(), p);
        let facts = BTreeMap::from([("mine".to_owned(), changing()), ("theirs".to_owned(), changing())]);
        let t = closure(Some(&a), &a, &facts, &BTreeSet::new());
        assert!(t.bundles["mine"].contains(&StageReason::MultiList("vp".into())));
        assert!(t.bundles["theirs"].contains(&StageReason::MultiList("vp".into())));
        // With only one of them changing, it swaps part by part.
        let facts = BTreeMap::from([
            ("mine".to_owned(), changing()),
            ("theirs".to_owned(), BundleFacts::default()),
        ]);
        let t = closure(Some(&a), &a, &facts, &BTreeSet::new());
        assert!(t.bundles.is_empty(), "{t:?}");
    }
}
