//! Validation of the whole configuration (core.md §2 and the sections it links).
//!
//! Saves check model-wide rules and the affected edges' object bounds with the change applied,
//! so rules that relate two entities hold in either save order ("whichever change comes second")
//! and one bad reference rejects the save. A save is refused only when it introduces an error
//! the model didn't have before (`config::store`); an existing problem never blocks unrelated
//! changes. The UI lists all current problems from [`validate`].

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::IpAddr;

use picket_api::edge_config::{BEFORE_ANSWER_MAX_MS, BlockResponseType, LookupTiming, UpstreamProtocol};
use picket_api::edge_limits;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::model::*;
use super::system;
use jiff::Timestamp;

use crate::lanca::{is_dns_name, is_ldh_label};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
#[schemars(rename = "IssueSeverity")]
pub enum Severity {
    Error,
    Warning,
}

/// One problem found in the configuration.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
pub struct Issue {
    pub severity: Severity,
    /// The entity kind (`profile`, `listener`, `settings`, …).
    pub entity: String,
    /// The entity's id (a setting's key for `settings`).
    pub id: String,
    /// The field, when one is at fault.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    /// A stable code for the rule.
    pub code: String,
    pub message: String,
}

impl Issue {
    /// The identity used to tell a new problem from an existing one.
    pub fn key(&self) -> (Severity, &str, &str, Option<&str>, &str, &str) {
        (
            self.severity,
            &self.entity,
            &self.id,
            self.field.as_deref(),
            &self.code,
            &self.message,
        )
    }
}

struct Out(Vec<Issue>);

impl Out {
    fn err(&mut self, entity: &str, id: &str, field: Option<&str>, code: &str, message: String) {
        self.push(Severity::Error, entity, id, field, code, message);
    }
    fn warn(&mut self, entity: &str, id: &str, field: Option<&str>, code: &str, message: String) {
        self.push(Severity::Warning, entity, id, field, code, message);
    }
    fn push(
        &mut self,
        severity: Severity,
        entity: &str,
        id: &str,
        field: Option<&str>,
        code: &str,
        message: String,
    ) {
        self.0.push(Issue {
            severity,
            entity: entity.into(),
            id: id.into(),
            field: field.map(str::to_string),
            code: code.into(),
            message,
        });
    }
}

/// Bounds on collections (README §2: everything is bounded).
pub const MAX_ENTITIES: usize = 10_000;
pub const MAX_LIST: usize = 4096;
pub const MAX_NAME: usize = 128;
/// The longest id ([`is_slug`]).
pub const MAX_SLUG: usize = 64;
pub const MAX_DESCRIPTION: usize = 500;

/// Entities per kind (README §2, Bounded). Every save loads, validates and clones the whole
/// model, and an edge's config carries every profile and what they reference, so
/// each kind has a cap; a create past it is refused. The spec leaves the numbers open; these
/// are far above what one household's Picket needs.
pub const fn max_entities(kind: EntityKind) -> usize {
    match kind {
        EntityKind::Edge => MAX_ENTITIES,
        EntityKind::Proxy | EntityKind::Profile | EntityKind::UpstreamGroup => 256,
        EntityKind::Upstream | EntityKind::Bundle | EntityKind::Secret => 512,
        EntityKind::ForwardZone => 1024,
        EntityKind::Feed => 2048,
        // 256, plus one per feed (2,048): an `http` provider is one URL, so each feed of its
        // own URL takes a provider of its own.
        EntityKind::FeedProvider => 2304,
        EntityKind::LookupProvider | EntityKind::SqsQueue => 64,
        EntityKind::TrustStore => super::trust::MAX_STORES,
        EntityKind::Settings => 1,
    }
}

// Every edge gets every profile: core never holds more than one edge runs.
const _: () = assert!(256 <= edge_limits::PROFILES);

/// The issue a model with too many entities of `kind` has.
pub fn too_many(kind: EntityKind) -> Issue {
    Issue {
        severity: Severity::Error,
        entity: kind.as_str().into(),
        id: String::new(),
        field: None,
        code: "too_many".into(),
        message: format!(
            "too many entities of kind {} (at most {})",
            kind.as_str(),
            max_entities(kind)
        ),
    }
}

const ALL_KINDS: &[EntityKind] = &[
    EntityKind::Edge,
    EntityKind::Profile,
    EntityKind::Upstream,
    EntityKind::Proxy,
    EntityKind::SqsQueue,
    EntityKind::TrustStore,
    EntityKind::UpstreamGroup,
    EntityKind::ForwardZone,
    EntityKind::FeedProvider,
    EntityKind::Feed,
    EntityKind::Bundle,
    EntityKind::LookupProvider,
    EntityKind::Secret,
];

fn count_rules(m: &Model, o: &mut Out) {
    for k in ALL_KINDS {
        if m.count(*k) > max_entities(*k) {
            o.0.push(too_many(*k));
        }
    }
}

/// The largest configuration (settings, entities and secret names, as JSON) a save leaves
/// (README §2 Bounded): 12 MiB, a policy choice that keeps every configuration small next to the
/// feeds and history core stores, and within what an edge config is rendered from.
pub const MAX_CONFIG_BYTES: u64 = 12 * 1024 * 1024;

/// A configuration past [`MAX_CONFIG_BYTES`].
fn size_rules(m: &Model, o: &mut Out) {
    /// Counts what is written.
    struct Count(u64);
    impl std::io::Write for Count {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0 += b.len() as u64;
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut n = Count(0);
    // The export also carries each lookup provider's intent beside its definition (#12).
    let intents: BTreeMap<&String, serde_json::Value> = m
        .lookup_providers
        .iter()
        .map(|(id, p)| (id, super::live::stored_of(p)))
        .collect();
    // And each upstream's and group's (owned members aren't exported).
    let net_intents: BTreeMap<String, serde_json::Value> = m
        .upstreams
        .values()
        .filter(|u| u.owner.is_none())
        .map(|u| (format!("u:{}", u.id), super::net_live::stored_of_upstream(u)))
        .chain(
            m.upstream_groups
                .values()
                .map(|g| (format!("g:{}", g.id), super::net_live::stored_of_group(g))),
        )
        .collect();
    // And each feed provider's and feed's intent (#70), as the export writes them.
    let feed_provider_intents: BTreeMap<&String, serde_json::Value> = m
        .feed_providers
        .iter()
        .map(|(id, p)| {
            (
                id,
                super::feed_live::masked_provider(&super::feed_live::stored_of_provider(p)),
            )
        })
        .collect();
    let feed_intents: BTreeMap<&String, serde_json::Value> = m
        .feeds
        .iter()
        .map(|(id, f)| (id, super::feed_live::stored_of_feed(f)))
        .collect();
    let parts: [&dyn erased::Json; 17] = [
        &m.settings.settings,
        &m.edges,
        &m.profiles,
        &m.upstreams,
        &m.proxies,
        &m.trust_stores,
        &m.upstream_groups,
        &m.forward_zones,
        &m.feed_providers,
        &feed_provider_intents,
        &m.feeds,
        &feed_intents,
        &m.bundles,
        &m.lookup_providers,
        &intents,
        &net_intents,
        &m.secrets,
    ];
    for p in parts {
        p.write_to(&mut n);
        if n.0 > MAX_CONFIG_BYTES {
            o.err(
                "settings",
                "",
                None,
                "too_large",
                format!(
                    "the configuration is larger than {} MiB as JSON, the most core keeps: remove clients, tags or other entities",
                    MAX_CONFIG_BYTES / (1024 * 1024)
                ),
            );
            return;
        }
    }
}

/// Serialising parts of different types through one list.
mod erased {
    pub trait Json {
        fn write_to(&self, w: &mut dyn std::io::Write);
    }
    impl<T: serde::Serialize> Json for T {
        fn write_to(&self, w: &mut dyn std::io::Write) {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "writing canonical JSON into infallible hash sink"
            )]
            let _ = serde_json::to_writer(w, self);
        }
    }
}

/// A provider config holding a credential in clear instead of a `${secret:name}` reference, or
/// a reference in a header that is sent across redirects: secrets reach only the hosts they are
/// configured for.
fn literal_credential_rule(o: &mut Out, entity: &str, id: &str, field: &str, cfg: &serde_json::Value) {
    if let Some(path) = super::credentials::find_literal(cfg) {
        o.err(
            entity,
            id,
            Some(field),
            "literal_credential",
            format!(
                "{field}.{path} may hold a credential in clear; store it as a secret and write ${{secret:name}} there (a header map takes literal values only for {})",
                super::credentials::LITERAL_HEADERS.join(", ")
            ),
        );
    }
    if let Some(path) = super::credentials::find_secret_in_literal_header(cfg) {
        o.err(
            entity,
            id,
            Some(field),
            "secret_in_plain_header",
            format!(
                "{field}.{path} is sent across redirects, so it can't hold a ${{secret:…}} reference; put the secret in another header"
            ),
        );
    }
}

/// A provider's setting that its module's `schema` marks as a secret, holding one in clear: in what it runs with,
/// or in what is stored of its own.
fn marked_credential_rule(
    o: &mut Out,
    entity: &'static str,
    id: &str,
    schema: &serde_json::Value,
    configs: [Option<&serde_json::Value>; 2],
) {
    let clear = configs
        .into_iter()
        .flatten()
        .find_map(|c| super::credentials::find_marked_literal(schema, c));
    if let Some(path) = clear {
        o.err(
            entity,
            id,
            Some(&format!("config.{path}")),
            "literal_credential",
            format!("config.{path} is a secret: store it as one and write ${{secret:name}} there"),
        );
    }
}

fn marked_feed_credential_rule(m: &Model, o: &mut Out, p: &super::model::FeedProviderDef) {
    if let Some(module) = m.modules.downloads.get(&p.module) {
        let own = super::feed_live::stored_of_provider(p);
        let configs = [Some(&p.config), own.get("config")];
        let schema = module.config_schema().to_value();
        marked_credential_rule(o, "feed_provider", &p.id, &schema, configs);
    }
}

/// A saved lookup provider, upstream, group or feed provider naming a preset this release can't
/// build (#12, #70): refused on its own save even when it was already so (a save would store a definition without the preset's
/// servers and rules, which a later start would keep). Other saves aren't held up by it.
#[deny(clippy::wildcard_enum_match_arm)]
pub fn preset_issues(m: &Model, kind: EntityKind, id: &str) -> Vec<Issue> {
    use super::net_live::{Kind, preset_layer};
    let mut o = Out(Vec::new());
    let why = match kind {
        EntityKind::LookupProvider => m
            .lookup_providers
            .get(id)
            .and_then(|p| super::live::preset_layer(&m.modules, &p.module, p.preset.as_ref()).err()),
        EntityKind::Upstream => m
            .upstreams
            .get(id)
            .and_then(|u| preset_layer(Kind::Upstream, u.preset.as_ref()).err()),
        EntityKind::UpstreamGroup => m
            .upstream_groups
            .get(id)
            .and_then(|g| preset_layer(Kind::Group, g.preset.as_ref()).err()),
        EntityKind::FeedProvider => m
            .feed_providers
            .get(id)
            .and_then(|p| super::feed_live::preset_layer(&p.module, p.preset.as_ref()).err()),
        EntityKind::Edge
        | EntityKind::Profile
        | EntityKind::Proxy
        | EntityKind::SqsQueue
        | EntityKind::TrustStore
        | EntityKind::ForwardZone
        | EntityKind::Feed
        | EntityKind::Bundle
        | EntityKind::Secret
        | EntityKind::Settings => None,
    };
    if let Some(why) = why {
        o.err(
            kind.as_str(),
            id,
            Some("preset"),
            "bad_preset",
            if kind == EntityKind::FeedProvider {
                format!("{why}; pick another preset or remove it")
            } else {
                format!("{why}; change its parameters, pick another preset or detach it")
            },
        );
    }
    o.0
}

/// The `literal_credential` errors of one feed or lookup provider. A save of that entity is
/// refused while it has any, even if they were already stored: a save can't keep a credential in
/// clear or swap it for another.
#[deny(clippy::wildcard_enum_match_arm)]
pub fn credential_issues(m: &Model, kind: EntityKind, id: &str) -> Vec<Issue> {
    let mut o = Out(Vec::new());
    match kind {
        EntityKind::FeedProvider => {
            if let Some(p) = m.feed_providers.get(id) {
                literal_credential_rule(&mut o, "feed_provider", id, "config", &p.config);
                marked_feed_credential_rule(m, &mut o, p);
            }
        }
        EntityKind::LookupProvider => {
            if let Some(p) = m.lookup_providers.get(id) {
                provider_credential_rules(m, &mut o, id, p);
            }
        }
        EntityKind::Edge
        | EntityKind::Profile
        | EntityKind::Upstream
        | EntityKind::Proxy
        | EntityKind::SqsQueue
        | EntityKind::TrustStore
        | EntityKind::UpstreamGroup
        | EntityKind::ForwardZone
        | EntityKind::Feed
        | EntityKind::Bundle
        | EntityKind::Secret
        | EntityKind::Settings => {}
    }
    o.0
}

/// A lookup provider's config and its preset's parameters (they build the config).
fn provider_credential_rules(m: &Model, o: &mut Out, id: &str, p: &super::model::LookupProviderDef) {
    // The built-in modules mark nothing. Theirs isn't built for each check of the model.
    if let Some(plugin) = m.modules.lookups.plugin(&p.module) {
        use picket_lookup::LookupModule as _;
        let own = super::live::stored_of(p);
        let configs = [Some(&p.config), own.get("config")];
        let schema = plugin.config_schema().to_value();
        marked_credential_rule(o, "lookup_provider", id, &schema, configs);
    }
    literal_credential_rule(o, "lookup_provider", id, "config", &p.config);
    if let Some(preset) = &p.preset {
        literal_credential_rule(o, "lookup_provider", id, "preset", preset);
    }
}

/// Validates the whole model as of `now` (the warnings for certificates about to expire). Errors
/// and warnings, sorted.
pub fn validate(m: &Model, now: Timestamp) -> Vec<Issue> {
    validate_edges(m, m.edges.keys().map(String::as_str), now)
}

/// Model rules alone, including every warning. Object checks only produce errors.
pub(crate) fn model_issues(m: &Model, now: Timestamp) -> Vec<Issue> {
    validate_edges(m, std::iter::empty(), now)
}

/// Checks the new model's affected edge objects first. Passing object checks never render the
/// old model. Only failing objects need their old counterpart checked to distinguish existing
/// errors from those a change introduces; unrelated edges and warning collection never render.
pub fn change_errors(before: &Model, after: &Model, now: Timestamp) -> Vec<Issue> {
    let shared_changed = before.profiles != after.profiles
        || before.upstreams != after.upstreams
        || before.trust_stores != after.trust_stores
        || before.upstream_groups != after.upstream_groups
        || before.forward_zones != after.forward_zones
        || before.proxies != after.proxies
        || before.lookup_providers != after.lookup_providers
        || before.bundles != after.bundles
        || before.settings.retention.short_term != after.settings.retention.short_term
        || before.settings.web_names() != after.settings.web_names()
        || before.settings.web.addresses != after.settings.web.addresses;
    let affected = after.edges.iter().filter_map(|(id, edge)| {
        (shared_changed || before.edges.get(id) != Some(edge)).then_some(id.as_str())
    });
    let after_issues = validate_edges(after, affected, now);
    let failing_before: BTreeSet<&str> = after_issues
        .iter()
        .filter(|i| {
            i.entity == "edge"
                && matches!(i.code.as_str(), "config_too_large" | "too_many_secrets")
                && before.edges.contains_key(&i.id)
        })
        .map(|i| i.id.as_str())
        .collect();
    let mut errors = new_errors(&validate_edges(before, failing_before, now), &after_issues);
    // Explicitly enabling independent checks or picking a conflicting group in settings is
    // refused, while forwarding edits (profiles, zones, upstreams, groups) save and pause
    // independent checks instead.
    if after.settings.crosscheck.enabled
        && (!before.settings.crosscheck.enabled
            || after.settings.crosscheck.group != before.settings.crosscheck.group)
        && let Some(group) = &after.settings.crosscheck.group
    {
        for conflict in crosscheck_conflicts(after, group) {
            errors.push(Issue {
                severity: Severity::Error,
                entity: "settings".into(),
                id: "crosscheck".into(),
                field: Some("group".into()),
                code: conflict.code,
                message: conflict.message,
            });
        }
        errors.sort();
        errors.dedup();
    }
    // Widening provider-wide scope on a lookup provider shared by multiple profiles would
    // immediately disclose additional names across other attached profiles: refuse before
    // persistence and direct operators to use separate lookup providers for distinct scopes.
    for (id, new_lp) in &after.lookup_providers {
        let Some(old_lp) = before.lookup_providers.get(id) else {
            continue;
        };
        if !scope_widened(&old_lp.settings.scope, &new_lp.settings.scope) {
            continue;
        }
        let shared: Vec<&str> = after
            .profiles
            .iter()
            .filter(|(_, prof)| prof.edge.lookup_providers.iter().any(|a| a.provider == *id))
            .map(|(_, prof)| prof.name.as_str())
            .collect();
        if shared.len() >= 2 {
            errors.push(Issue {
                severity: Severity::Error,
                entity: "lookup_provider".into(),
                id: id.clone(),
                field: Some("settings.scope".into()),
                code: "scope_widened_shared".into(),
                message: format!(
                    "lookup provider {:?} is shared by profiles {}; widening its provider-wide scope would disclose additional names to other attached profiles (create separate lookup providers for distinct scopes)",
                    new_lp.name,
                    shared.join(", ")
                ),
            });
        }
    }
    if !errors.is_empty() {
        errors.sort();
        errors.dedup();
    }
    errors
}

/// The secrets that a saved lookup provider or proxy took along to another address. Their values go
/// there once the edges run the change: right for the same service, not for another one.
pub fn moved_secrets(before: &Model, after: &Model, kind: EntityKind, id: &str) -> Vec<Issue> {
    // A secret in the host counts by its name.
    let origin = |p: &LookupProviderDef| {
        let url = p.config.get("url")?.as_str()?.replace("{domain}", "x");
        let url = url.replace("${secret:", "secret_").replace('}', "");
        Some(url::Url::parse(&url).ok()?.origin())
    };
    let used = |p: &ProxyDef| -> Vec<String> {
        let fields = p.authentication.iter().flat_map(ProxyAuth::secret_fields);
        fields.map(|(_, name)| name.clone()).collect()
    };
    let (field, old, mut names) = match kind {
        EntityKind::LookupProvider => match (before.lookup_providers.get(id), after.lookup_providers.get(id))
        {
            (Some(old), Some(new)) if (&old.module, origin(old)) != (&new.module, origin(new)) => {
                ("config.url", old.secret_refs(), new.secret_refs())
            }
            _ => return Vec::new(),
        },
        EntityKind::Proxy => match (before.proxies.get(id), after.proxies.get(id)) {
            (Some(old), Some(new))
                if (old.protocol, old.address, &old.tls_server_name)
                    != (new.protocol, new.address, &new.tls_server_name) =>
            {
                ("address", used(old), used(new))
            }
            _ => return Vec::new(),
        },
        _ => return Vec::new(),
    };
    names.retain(|name| old.contains(name));
    names.dedup();
    let mut o = Out(Vec::new());
    for name in names {
        let message = format!(
            "Secret {name:?} goes along with this change. If this is now another service, store its key as a new secret and choose that one."
        );
        o.warn(kind.as_str(), id, Some(field), "secret_moved_along", message);
    }
    o.0
}

fn validate_edges<'a>(m: &Model, edges: impl IntoIterator<Item = &'a str>, now: Timestamp) -> Vec<Issue> {
    let mut o = Out(Vec::new());
    count_rules(m, &mut o);
    size_rules(m, &mut o);
    settings_rules(m, &mut o);
    edge_rules(m, &mut o);
    profile_rules(m, &mut o);
    upstream_rules(m, &mut o);
    proxy_rules(m, &mut o);
    trust_store_rules(m, now, &mut o);
    group_rules(m, &mut o);
    group_route_rules(m, &mut o);
    provider_route_rules(m, &mut o);
    proxy_reach_rules(m, &mut o);
    edge_upstream_rules(m, &mut o);
    zone_rules(m, &mut o);
    sqs_queue_rules(m, &mut o);
    feed_provider_rules(m, &mut o);
    cron_trigger_rules(m, now, &mut o);
    feed_rules(m, &mut o);
    bundle_rules(m, &mut o);
    provider_rules(m, &mut o);
    secret_rules(m, &mut o);
    trial_scope_rules(m, &mut o);
    edge_object_rules(m, edges, &mut o);
    let mut v = o.0;
    v.sort();
    v.dedup();
    v
}

/// The errors of `after` that `before` didn't have: the ones a save introduces.
pub fn new_errors(before: &[Issue], after: &[Issue]) -> Vec<Issue> {
    let old: HashSet<_> = before
        .iter()
        .filter(|i| i.severity == Severity::Error)
        .map(Issue::key)
        .collect();
    after
        .iter()
        .filter(|i| i.severity == Severity::Error && !old.contains(&i.key()))
        .cloned()
        .collect()
}

/// The first error that the rules of one entity find in `new` and not in `old`, two models that hold
/// only it. An error that only reads differently (another value in its message) isn't new.
pub(super) fn new_problem(kind: EntityKind, id: &str, old: &Model, new: &Model) -> Option<String> {
    let errors = |m: &Model| {
        // No rule of these models reads the time.
        let mut issues = validate(m, Timestamp::UNIX_EPOCH);
        issues.retain(|i| i.severity == Severity::Error && i.entity == kind.as_str() && i.id == id);
        issues
    };
    let before = errors(old);
    errors(new)
        .into_iter()
        .find(|i| !before.iter().any(|b| b.code == i.code && b.field == i.field))
        .map(|i| i.message)
}

/// Returns true when editing `before` -> `after` widens which names/qtypes a lookup provider asks.
fn scope_widened(
    before: &picket_api::edge_config::LookupScope,
    after: &picket_api::edge_config::LookupScope,
) -> bool {
    let before_ex: HashSet<&str> = before.exclude_bundles.iter().map(String::as_str).collect();
    let after_ex: HashSet<&str> = after.exclude_bundles.iter().map(String::as_str).collect();
    if before_ex.iter().any(|b| !after_ex.contains(b)) {
        return true;
    }
    if !before.include_bundles.is_empty() {
        if after.include_bundles.is_empty() {
            return true;
        }
        let before_in: HashSet<&str> = before.include_bundles.iter().map(String::as_str).collect();
        if after
            .include_bundles
            .iter()
            .any(|b| !before_in.contains(b.as_str()))
        {
            return true;
        }
    }
    let before_qt: HashSet<String> = before.qtypes.iter().map(|q| q.to_ascii_uppercase()).collect();
    after
        .qtypes
        .iter()
        .any(|q| !before_qt.contains(&q.to_ascii_uppercase()))
}

/// An id usable in URLs and object keys: 1–64 of `a-z0-9-_`, starting with a letter or digit.
pub fn is_slug(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_SLUG
        && s.bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

/// A display name: 1–128 characters without control characters.
pub fn is_display_name(s: &str) -> bool {
    !s.trim().is_empty() && s.chars().count() <= MAX_NAME && !s.chars().any(char::is_control)
}

/// A profile id: a DNS label (lowercase letters, digits, hyphens) not ending in `-all`
/// (reserved for full browser lists `<id>-all.txt`) and not the reserved sentinel `none`.
pub fn is_profile_id(s: &str) -> bool {
    is_ldh_label(s) && !s.ends_with("-all") && s != picket_api::unifi::NONE_PROFILE
}

/// A zone name: labels of `a-z0-9-_` (forward zones may hold service labels).
fn is_zone_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && l.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        })
}

/// An operator name: 1–64 of lowercase ASCII letters, digits, `.`, `_` and `-` (`cloudflare`, `quad9`, …).
pub fn is_operator(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
}

/// Ids the API's own paths take. `GET /edges/pending` lists the keys waiting for approval and
/// `POST /feeds/import` makes a feed from a file, so an edge or a feed so named couldn't be read,
/// replaced or deleted at `/edges/{id}` or `/feeds/{id}`: those requests would reach the other
/// operation. Filters take `all` and `each` for every edge, so an edge so named couldn't be
/// selected alone. Refused when the entity is saved.
pub const RESERVED_IDS: &[(&str, &str)] = &[
    ("edge", "pending"),
    ("edge", "all"),
    ("edge", "each"),
    ("feed", "import"),
    // Picket's own lists (`config::picket`).
    ("feed", "picket--allow"),
    ("feed", "picket--block"),
    ("feed", "picket--lookup-exclude"),
];

/// The id that no new object can take: the console adds one at `/<list>/new`. An object that an
/// earlier release stored with it stays as it is, so this is no rule of the model.
pub const NEW_ID: &str = "new";

/// Refuses [`NEW_ID`] for an object that is being made.
pub fn check_new_id(kind: EntityKind, field: &str, id: &str) -> crate::error::CoreResult<()> {
    if id != NEW_ID {
        return Ok(());
    }
    let mut o = Out(Vec::new());
    o.err(
        kind.as_str(),
        id,
        Some(field),
        "reserved_id",
        format!(
            "{id:?} can't be used as the {field} of a new {}: the console uses it for the page that adds one",
            kind.as_str().replace('_', " ")
        ),
    );
    Err(crate::error::CoreError::Validation(o.0))
}

/// Why `id` can't name an `entity`, when the API uses it for something of its own.
fn check_reserved(o: &mut Out, entity: &str, id: &str, field: &str) {
    if RESERVED_IDS.contains(&(entity, id)) {
        o.err(
            entity,
            id,
            Some(field),
            "reserved_id",
            format!("{id:?} can't be used as the {field} of a {entity}: the API uses it for something else"),
        );
    }
}

/// `--` is kept for a group preset's members (`<group>--<slot>`, `config::presets`).
fn reserved_sep(o: &mut Out, entity: &str, id: &str) {
    if id.contains(super::presets::OWNED_SEP) {
        o.err(
            entity,
            id,
            Some("id"),
            "bad_id",
            format!("{id:?}: \"--\" is kept for the members of a group's preset"),
        );
    }
}

fn check_id(o: &mut Out, entity: &str, id: &str) {
    if !is_slug(id) {
        o.err(
            entity,
            id,
            Some("id"),
            "bad_id",
            format!("{id:?} is not a valid id (1–64 of a-z, 0-9, - and _)"),
        );
    }
    check_reserved(o, entity, id, "id");
}

fn check_name(o: &mut Out, entity: &str, id: &str, name: &str) {
    if !is_display_name(name) {
        o.err(
            entity,
            id,
            Some("name"),
            "bad_name",
            "the name must be 1–128 characters without control characters".into(),
        );
    }
}

fn check_len<T>(o: &mut Out, entity: &str, id: &str, field: &str, list: &[T]) {
    if list.len() > MAX_LIST {
        o.err(
            entity,
            id,
            Some(field),
            "too_many",
            format!("{field} holds more than {MAX_LIST} items"),
        );
    }
}

/// A list longer than one edge uses ([`edge_limits`]): the edge would cut it, so it is refused
/// here (#172).
fn check_edge_len(o: &mut Out, entity: &str, id: &str, field: &str, len: usize, max: usize) {
    if len > max {
        o.err(
            entity,
            id,
            Some(field),
            "too_many",
            format!("{field} holds more than {max} items, the most an edge uses"),
        );
    }
}

/// A number outside the range an edge runs ([`edge_limits`]): the edge would lower or raise it,
/// so it is refused here (#172).
fn check_edge_range<T: PartialOrd + std::fmt::Display>(
    o: &mut Out,
    entity: &str,
    id: &str,
    field: &str,
    v: T,
    r: &std::ops::RangeInclusive<T>,
) {
    if !r.contains(&v) {
        o.err(
            entity,
            id,
            Some(field),
            "range",
            format!("{field} must be {}–{}", r.start(), r.end()),
        );
    }
}

fn dupes<'a>(items: impl IntoIterator<Item = &'a String>) -> Vec<&'a String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for i in items {
        if !seen.insert(i) {
            out.push(i);
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------

fn settings_rules(m: &Model, o: &mut Out) {
    for (key, msg) in crate::settings::validate(&m.settings) {
        o.err("settings", &key, None, "bad_setting", msg);
    }
    let s = &m.settings;
    // #11, #72: core's resolver, the cross-check and the DNSSEC audit name shared upstream groups,
    // all DoT or DoH. The audit has no independence rule: its queries carry DO=1 and CD=1 and
    // core validates against the root trust anchor, so who returns the data can't change a verdict.
    if let Some(g) = s.resolver.group() {
        core_group_rules(m, o, "resolver", g, "core's resolver");
    }
    if let Some(g) = &s.crosscheck.group {
        core_group_rules(m, o, "crosscheck", g, "the cross-check");
        if s.crosscheck.enabled {
            crosscheck_independence(m, o, g);
        }
    }
    if !s.dnssec.group.trim().is_empty() {
        core_group_rules(m, o, "dnssec", &s.dnssec.group, "the DNSSEC audit");
    }
    for (key, bundles) in [
        ("safety_checks.security", &s.safety_checks.security),
        ("safety_checks.privacy", &s.safety_checks.privacy),
        ("safety_checks.mixed", &s.safety_checks.mixed),
    ] {
        for w in bundles {
            if w.trim().is_empty() {
                continue;
            }
            match m.bundles.get(w) {
                Some(b) if b.purpose == BundlePurpose::Reference => {}
                Some(b) => o.err(
                    "settings",
                    key,
                    None,
                    "safety_check_not_reference",
                    format!(
                        "{w:?} is a {} bundle; safety checks name only reference bundles",
                        b.purpose.as_str()
                    ),
                ),
                None => o.err(
                    "settings",
                    key,
                    None,
                    "unknown_bundle",
                    format!("no bundle {w:?}"),
                ),
            }
        }
    }
}

/// A group core itself asks (its resolver, the cross-check, the DNSSEC audit): it exists, has 1 to
/// [`MAX_CORE_GROUP_MEMBERS`](super::shared::MAX_CORE_GROUP_MEMBERS) members, and every member
/// is DoT or DoH (core never sends these names in clear).
fn core_group_rules(m: &Model, o: &mut Out, key: &str, group: &str, what: &str) {
    let Some(def) = m.upstream_groups.get(group) else {
        o.err(
            "settings",
            key,
            Some("group"),
            "unknown_upstream_group",
            format!("{what} names no upstream group {group:?}"),
        );
        return;
    };
    let max = super::shared::MAX_CORE_GROUP_MEMBERS;
    if def.upstreams.is_empty() || def.upstreams.len() > max {
        o.err(
            "settings",
            key,
            Some("group"),
            "group_size",
            format!(
                "upstream group {:?} has {} members; {what} takes a group of 1 to {max} (each is tried in turn before a name fails)",
                def.name,
                def.upstreams.len()
            ),
        );
    }
    for u in def.upstreams.iter().filter_map(|u| m.upstreams.get(u)) {
        if !u.protocol.is_encrypted() {
            o.err(
                "settings",
                key,
                Some("group"),
                "group_not_encrypted",
                format!(
                    "upstream group {:?} holds plain upstream {:?}; {what} takes DoT and DoH upstreams only",
                    def.name, u.name
                ),
            );
        }
    }
}

/// One overlap between the independent check group and an upstream forwarding device DNS.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
pub struct CrosscheckConflict {
    pub code: String,
    pub upstream: String,
    pub forwarding_upstream: String,
    pub forwarding_groups: Vec<String>,
    pub detail: String,
    pub message: String,
}

/// Evaluates whether `group` shares an upstream, normalized operator, canonical IP or registrable
/// TLS domain with any upstream forwarding device queries (a profile's group or its forward
/// zones' groups). Upstreams that only sit in the registry do not count.
pub fn crosscheck_conflicts(m: &Model, group: &str) -> Vec<CrosscheckConflict> {
    let Some(members) = super::shared::group_members(m, group) else {
        return Vec::new();
    };
    let forwarding = super::shared::forwarding_upstreams(m);
    let mut conflicts = Vec::new();
    for c in members {
        let c_op = c
            .operator
            .as_deref()
            .map(super::net_live::normalize_operator)
            .unwrap_or_default();
        let c_domain = c.tls_host.as_deref().and_then(registrable_domain);
        for (fid, groups) in &forwarding {
            let Some(f) = m.upstreams.get(fid) else { continue };
            let forwarding_groups: Vec<String> = groups.iter().cloned().collect();
            let group_name = |g: &String| m.upstream_groups.get(g).map_or(g.clone(), |g| g.name.clone());
            let via = groups.iter().map(group_name).collect::<Vec<_>>().join(", ");
            if f.id == c.id {
                conflicts.push(CrosscheckConflict {
                    code: "crosscheck_forwards".into(),
                    upstream: c.id.clone(),
                    forwarding_upstream: f.id.clone(),
                    forwarding_groups,
                    detail: c.id.clone(),
                    message: format!(
                        "upstream {:?} answers the cross-check and also forwards queries (group {via}); the cross-check needs upstreams that don't",
                        c.name
                    ),
                });
                continue;
            }
            if let Some(op) = &f.operator
                && !c_op.is_empty()
                && op.trim().eq_ignore_ascii_case(&c_op)
            {
                conflicts.push(CrosscheckConflict {
                    code: "crosscheck_operator".into(),
                    upstream: c.id.clone(),
                    forwarding_upstream: f.id.clone(),
                    forwarding_groups: forwarding_groups.clone(),
                    detail: c_op.clone(),
                    message: format!(
                        "cross-check upstream {:?} is run by {c_op:?}, who also runs forwarding upstream {:?} (group {via}); pick one run by another operator",
                        c.name, f.name
                    ),
                });
            }
            if crate::net::canonical_ip(f.ip) == crate::net::canonical_ip(c.ip) {
                conflicts.push(CrosscheckConflict {
                    code: "crosscheck_ip".into(),
                    upstream: c.id.clone(),
                    forwarding_upstream: f.id.clone(),
                    forwarding_groups: forwarding_groups.clone(),
                    detail: crate::net::canonical_ip(c.ip).to_string(),
                    message: format!(
                        "cross-check upstream {:?} has the IP {} of forwarding upstream {:?} (group {via})",
                        c.name, c.ip, f.name
                    ),
                });
            }
            if let (Some(h), Some(cd)) = (&f.tls_host, &c_domain)
                && registrable_domain(h).as_ref() == Some(cd)
            {
                conflicts.push(CrosscheckConflict {
                    code: "crosscheck_domain".into(),
                    upstream: c.id.clone(),
                    forwarding_upstream: f.id.clone(),
                    forwarding_groups,
                    detail: cd.clone(),
                    message: format!(
                        "cross-check upstream {:?}'s TLS host shares the registrable domain {cd:?} with forwarding upstream {:?} (group {via})",
                        c.name, f.name
                    ),
                });
            }
        }
    }
    conflicts
}

/// Reports overlap between the enabled cross-check group and forwarding upstreams as warnings so
/// forwarding swaps save and pause independent checks instead of failing the write.
fn crosscheck_independence(m: &Model, o: &mut Out, group: &str) {
    for conflict in crosscheck_conflicts(m, group) {
        o.warn(
            "settings",
            "crosscheck",
            Some("group"),
            &conflict.code,
            conflict.message,
        );
    }
}

fn edge_rules(m: &Model, o: &mut Out) {
    let e = "edge";
    let mut names = BTreeMap::new();
    let mut keys = BTreeMap::new();
    for (id, edge) in &m.edges {
        check_id(o, e, id);
        check_name(o, e, id, &edge.name);
        if let Some(other) = names.insert(edge.name.to_lowercase(), edge) {
            o.err(
                e,
                id,
                Some("name"),
                "duplicate_name",
                format!("another edge already has the name {:?}", other.name),
            );
        }
        match picket_api::ids::parse_fingerprint(&edge.key) {
            Some(h) => {
                if let Some(other) = keys.insert(h, edge) {
                    o.err(
                        e,
                        id,
                        Some("key"),
                        "duplicate_key",
                        format!("edge {:?} already has this key", other.name),
                    );
                }
            }
            None => o.err(
                e,
                id,
                Some("key"),
                "bad_key",
                "the key must be a SHA256:… fingerprint from `picket-edge key`".into(),
            ),
        }
        let s = &edge.settings;
        if !(16..=65_536).contains(&s.bundle_budget_mib) {
            o.err(
                e,
                id,
                Some("bundle_budget_mib"),
                "range",
                "bundle_budget_mib must be 16–65536".into(),
            );
        }
        if !(1..=4096).contains(&s.overlay_budget_mib) {
            o.err(
                e,
                id,
                Some("overlay_budget_mib"),
                "range",
                "overlay_budget_mib must be 1–4096".into(),
            );
        }
        if !(1..=4096).contains(&s.verdict_budget_mib) {
            o.err(
                e,
                id,
                Some("verdict_budget_mib"),
                "range",
                "verdict_budget_mib must be 1–4096".into(),
            );
        }
        let fw = &s.firewall;
        if fw.ack_wait_ms > 2000 {
            o.err(
                e,
                id,
                Some("firewall.ack_wait_ms"),
                "range",
                "ack_wait_ms must be at most 2000".into(),
            );
        }
        // UniFi networks (#729): by controller id, each once. They apply once
        // the edge has its controller (`PUT unifi/controllers/{edge}`) and each is confirmed.
        if !s.unifi.networks.is_empty() {
            check_edge_len(
                o,
                e,
                id,
                "unifi.networks",
                s.unifi.networks.len(),
                picket_api::unifi_nat::MAX_NETWORK_POLICIES,
            );
            let mut seen = std::collections::BTreeSet::new();
            for p in &s.unifi.networks {
                if !picket_api::unifi::is_object_id(&p.network) {
                    o.err(
                        e,
                        id,
                        Some("unifi.networks"),
                        "bad_network",
                        "a UniFi network id: 1 to 64 of A-Z, a-z, 0-9, _ and -".into(),
                    );
                } else if !seen.insert(p.network.as_str()) {
                    o.err(
                        e,
                        id,
                        Some("unifi.networks"),
                        "duplicate_network",
                        format!("network {} is listed twice", p.network),
                    );
                }
                if p.confirm_before_answer && !p.add_entries {
                    o.err(
                        e,
                        id,
                        Some("unifi.networks"),
                        "confirm_without_entries",
                        format!(
                            "network {}: confirm_before_answer needs add_entries: without entries there is nothing to confirm",
                            p.network
                        ),
                    );
                }
            }
        }
        let c = &s.cache;
        check_edge_range(
            o,
            e,
            id,
            "cache.size_mib",
            c.size_mib,
            &edge_limits::CACHE_SIZE_MIB,
        );
        check_edge_range(
            o,
            e,
            id,
            "cache.stale_ttl_s",
            c.stale_ttl_s,
            &edge_limits::CACHE_STALE_TTL_S,
        );
        check_edge_range(
            o,
            e,
            id,
            "cache.stale_max_s",
            c.stale_max_s,
            &(0..=edge_limits::TTL_MAX_S),
        );
        check_edge_range(
            o,
            e,
            id,
            "cache.prefetch_min_hits",
            c.prefetch_min_hits,
            &edge_limits::CACHE_PREFETCH_MIN_HITS,
        );
        let l = &s.logging;
        check_edge_range(
            o,
            e,
            id,
            "logging.spool_after_s",
            l.spool_after_s,
            &edge_limits::LOG_SPOOL_AFTER_S,
        );
        check_edge_range(
            o,
            e,
            id,
            "logging.spool_max_mib",
            l.spool_max_mib,
            &edge_limits::LOG_SPOOL_MIB,
        );
        if let Some(v) = l.ssd_spool_max_mib {
            check_edge_range(
                o,
                e,
                id,
                "logging.ssd_spool_max_mib",
                v,
                &edge_limits::LOG_SPOOL_MIB,
            );
        }
        check_edge_range(
            o,
            e,
            id,
            "logging.batch_max",
            l.batch_max,
            &edge_limits::LOG_BATCH_MAX,
        );
        check_edge_range(
            o,
            e,
            id,
            "limits.client_qps",
            s.limits.client_qps,
            &edge_limits::CLIENT_QPS,
        );
        check_edge_range(
            o,
            e,
            id,
            "limits.client_inflight",
            s.limits.client_inflight,
            &edge_limits::CLIENT_INFLIGHT,
        );
        let max_rrset = u32::from(picket_wire::answer::MAX_SECTION_RECORDS);
        if s.limits.max_rrset_records > max_rrset {
            o.err(
                e,
                id,
                Some("limits"),
                "range",
                format!("limits: max_rrset_records is 0 (no limit) or 1–{max_rrset}"),
            );
        }
        // Warn when the sync providers' RAM tiers pass verdict_budget_mib (core.md §4).
        let total: u64 = sync_providers(m)
            .iter()
            .filter_map(|p| m.lookup_providers.get(*p))
            .map(|p| u64::from(p.settings.cache.max_mib))
            .sum();
        if total > u64::from(s.verdict_budget_mib) {
            o.warn(e, id, Some("verdict_budget_mib"), "verdict_budget",
                format!("this edge's sync lookup providers take {total} MiB of RAM tier, above its verdict_budget_mib ({})", s.verdict_budget_mib));
        }
    }
}

/// Every provider any profile attaches `before_answer` (every edge gets every profile).
fn sync_providers(m: &Model) -> BTreeSet<&str> {
    m.profiles
        .values()
        .flat_map(|p| p.edge.lookup_providers.iter())
        .filter(|a| a.timing == LookupTiming::BeforeAnswer)
        .map(|a| a.provider.as_str())
        .collect()
}

fn profile_rules(m: &Model, o: &mut Out) {
    let e = "profile";
    let mut by_dns_name: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (id, p) in &m.profiles {
        let id_ok = is_profile_id(id);
        if !id_ok {
            o.err(
                e,
                id,
                Some("id"),
                "bad_profile_id",
                format!(
                    "{id:?} is not a profile id: a DNS label (lowercase letters, digits, hyphens), not \"none\" and not ending in -all"
                ),
            );
        }
        check_name(o, e, id, &p.name);
        if !is_ldh_label(&p.edge.dns_name) || p.edge.dns_name == picket_api::unifi::NONE_PROFILE {
            if id_ok || p.edge.dns_name != *id {
                o.err(
                    e,
                    id,
                    Some("dns_name"),
                    "bad_dns_name",
                    format!(
                        "{:?} is not a valid DNS name: a DNS label (lowercase letters, digits, hyphens; at most 63, no hyphen at either end, and not \"none\")",
                        p.edge.dns_name
                    ),
                );
            }
        } else {
            by_dns_name
                .entry(p.edge.dns_name.as_str())
                .or_default()
                .push(id.as_str());
        }
        let ep = &p.edge;
        for (field, list, want) in [
            ("allow", &ep.allow, BundlePurpose::Allow),
            ("block", &ep.block, BundlePurpose::Block),
        ] {
            check_len(o, e, id, field, list);
            for d in dupes(list) {
                o.err(
                    e,
                    id,
                    Some(field),
                    "duplicate",
                    format!("bundle {d:?} is listed twice"),
                );
            }
            for b in list {
                match m.bundles.get(b) {
                    None => o.err(e, id, Some(field), "unknown_bundle", format!("no bundle {b:?}")),
                    Some(def) if def.purpose != want => o.err(
                        e,
                        id,
                        Some(field),
                        "wrong_action",
                        format!(
                            "{b:?} is a {} bundle; {field} takes only {} bundles",
                            def.purpose.as_str(),
                            want.as_str()
                        ),
                    ),
                    _ => {}
                }
            }
        }
        if p.trial_bundles.len() > crate::logs::trial::MAX_TRIAL_BUNDLES {
            o.err(
                e,
                id,
                Some("trial_bundles"),
                "too_many",
                format!(
                    "trial_bundles holds more than {} bundles, the most trial analysis checks",
                    crate::logs::trial::MAX_TRIAL_BUNDLES
                ),
            );
        }
        for d in dupes(&p.trial_bundles) {
            o.err(
                e,
                id,
                Some("trial_bundles"),
                "duplicate",
                format!("bundle {d:?} is listed twice"),
            );
        }
        for b in &p.trial_bundles {
            match m.bundles.get(b) {
                None => o.err(
                    e,
                    id,
                    Some("trial_bundles"),
                    "unknown_bundle",
                    format!("no bundle {b:?}"),
                ),
                Some(def) if def.purpose != BundlePurpose::Block => o.err(
                    e,
                    id,
                    Some("trial_bundles"),
                    "trial_not_block",
                    format!("{b:?} isn't a block bundle; only block bundles go on trial"),
                ),
                _ => {}
            }
            if ep.block.contains(b) {
                o.err(
                    e,
                    id,
                    Some("trial_bundles"),
                    "trial_in_block",
                    format!(
                        "{:?} is also in this profile's block list; enforce it or trial it, not both",
                        m.bundles.get(b).map_or(b, |b| &b.name)
                    ),
                );
            }
        }
        check_edge_len(
            o,
            e,
            id,
            "forward_zones",
            ep.forward_zones.len(),
            edge_limits::PROFILE_FORWARD_ZONES,
        );
        // Two forward zones may route one zone (different profiles, different groups), but one
        // profile can't list both: the route would be ambiguous.
        let mut routed: BTreeMap<String, &str> = BTreeMap::new();
        for z in &ep.forward_zones {
            match m.forward_zones.get(z) {
                None => o.err(
                    e,
                    id,
                    Some("forward_zones"),
                    "unknown_zone",
                    format!("no forward zone {z:?}"),
                ),
                Some(def) => {
                    let name = def.zone.trim_end_matches('.').to_ascii_lowercase();
                    if let Some(other) = routed.insert(name, z.as_str())
                        && other != z
                    {
                        o.err(
                            e,
                            id,
                            Some("forward_zones"),
                            "duplicate_zone",
                            format!("two of its forward zones route {:?}", def.zone),
                        );
                    }
                }
            }
        }
        let sync = ep
            .lookup_providers
            .iter()
            .filter(|a| a.timing == LookupTiming::BeforeAnswer)
            .count();
        if sync > edge_limits::PROFILE_SYNC_ATTACHMENTS {
            o.err(
                e,
                id,
                Some("lookup_providers"),
                "too_many",
                format!(
                    "more than {} lookup providers are attached sync, the most an edge uses",
                    edge_limits::PROFILE_SYNC_ATTACHMENTS
                ),
            );
        }
        let mut attached = HashSet::new();
        for a in &ep.lookup_providers {
            if !attached.insert(&a.provider) {
                o.err(
                    e,
                    id,
                    Some("lookup_providers"),
                    "duplicate",
                    format!("provider {:?} is attached twice", a.provider),
                );
            }
            if !m.lookup_providers.contains_key(&a.provider) {
                o.err(
                    e,
                    id,
                    Some("lookup_providers"),
                    "unknown_provider",
                    format!("no lookup provider {:?}", a.provider),
                );
            }
            let plugin = m
                .lookup_providers
                .get(&a.provider)
                .filter(|p| m.modules.lookups.plugin(&p.module).is_some());
            if let Some(p) = plugin
                && a.timing == LookupTiming::BeforeAnswer
            {
                o.err(
                    e,
                    id,
                    Some("lookup_providers"),
                    "plugin_before_answer",
                    format!(
                        "the lookup provider {:?} uses the plugin {:?}, which runs beside Core and not on the gateway: it can only be asked after the answer",
                        p.name, p.module
                    ),
                );
            }
            for (field, list) in [
                ("lookup_providers.include_bundles", &a.include_bundles),
                ("lookup_providers.exclude_bundles", &a.exclude_bundles),
            ] {
                scope_bundles(m, o, e, id, field, list);
            }
            if let Some(lp) = m.lookup_providers.get(&a.provider) {
                if a.timing == LookupTiming::BeforeAnswer
                    && lp.settings.before_answer_timeout_ms > ep.before_answer_budget_ms
                {
                    o.warn(
                        e,
                        id,
                        Some("before_answer_budget_ms"),
                        "timeout_exceeds_budget",
                        format!(
                            "lookup provider {:?} may take {} ms before the answer (before_answer_timeout_ms), but profile {:?} sets a shorter limit of its own (before_answer_budget_ms), so it gets {} ms here",
                            lp.name,
                            lp.settings.before_answer_timeout_ms,
                            p.name,
                            ep.before_answer_budget_ms
                        ),
                    );
                }
                if !a.include_bundles.is_empty() || !a.exclude_bundles.is_empty() {
                    let shared: Vec<&str> = m
                        .profiles
                        .iter()
                        .filter(|(_, prof)| {
                            prof.edge
                                .lookup_providers
                                .iter()
                                .any(|other| other.provider == a.provider)
                        })
                        .map(|(_, prof)| prof.name.as_str())
                        .collect();
                    if shared.len() >= 2 {
                        o.warn(
                            e,
                            id,
                            Some("lookup_providers"),
                            "shared_scope_restrictions",
                            format!(
                                "lookup provider {:?} is shared by profiles {} with per-profile scope restrictions; provider-level scope edits affect all attached profiles, so use separate providers if they need independent scopes",
                                lp.name,
                                shared.join(", ")
                            ),
                        );
                    }
                }
            }
        }
        if !m.upstream_groups.contains_key(&ep.upstream_group) {
            o.err(
                e,
                id,
                Some("upstream_group"),
                "unknown_group",
                format!("no upstream group {:?}", ep.upstream_group),
            );
        }
        if !(1..=BEFORE_ANSWER_MAX_MS).contains(&ep.before_answer_budget_ms) {
            o.err(
                e,
                id,
                Some("before_answer_budget_ms"),
                "range",
                format!("before_answer_budget_ms must be 1–{BEFORE_ANSWER_MAX_MS}"),
            );
        }
        if ep.ttl.min > ep.ttl.max || ep.ttl.max > edge_limits::TTL_MAX_S {
            o.err(
                e,
                id,
                Some("ttl"),
                "range",
                format!("ttl.min must be ≤ ttl.max ≤ {}", edge_limits::TTL_MAX_S),
            );
        }
        let br = &ep.block_response;
        if br.kind == BlockResponseType::CustomIp && br.ipv4.is_none() && br.ipv6.is_none() {
            o.err(
                e,
                id,
                Some("block_response"),
                "custom_ip_missing",
                "custom_ip needs ipv4 and/or ipv6".into(),
            );
        }
        if br.ttl > 86_400 {
            o.err(
                e,
                id,
                Some("block_response.ttl"),
                "range",
                "block_response.ttl must be ≤ 86400".into(),
            );
        } else if br.ttl > picket_api::edge_config::MAX_BLOCK_TTL_S {
            // The edge lowers it so a browser's cached block answer expires inside a 15 min allow.
            o.warn(
                e,
                id,
                Some("block_response.ttl"),
                "block_ttl_capped",
                format!(
                    "block_response.ttl {} is above {} s: the edge serves blocked answers with {} s, so a temporary allow can reach a browser that cached the block",
                    br.ttl,
                    picket_api::edge_config::MAX_BLOCK_TTL_S,
                    picket_api::edge_config::MAX_BLOCK_TTL_S
                ),
            );
        }
        let bp = &ep.temporary_allows;
        // 0 denies temporary allows; otherwise 1m–72h.
        let longest = edge_limits::BYPASS_MAX_DURATION_S;
        let shortest = edge_limits::BYPASS_MIN_DURATION_S;
        let dur_s = bp.max_duration.as_secs();
        if dur_s != 0 && !(shortest..=longest).contains(&dur_s) {
            o.err(
                e,
                id,
                Some("temporary_allows"),
                "range",
                format!(
                    "temporary_allows: max_duration must be 0s (deny) or 1m–{}",
                    picket_api::duration::DurationStr::secs(longest)
                ),
            );
        } else if bp.self_service
            && dur_s > 0
            && br.ttl <= 86_400
            && dur_s < picket_api::edge_config::min_allow_for_block_s(br.ttl)
        {
            // An allow of a fresh block would end while browsers still use its cached answer:
            // the edge refuses those (`too_short`), so such a profile could lift no fresh block
            // (#50).
            let need = picket_api::edge_config::min_allow_for_block_s(br.ttl);
            o.err(
                e,
                id,
                Some("temporary_allows.max_duration"),
                "bypass_shorter_than_block_hold",
                format!(
                    "temporary_allows.max_duration {} s is shorter than the {need} s a temporary allow needs to outlast the cached block answer (block_response.ttl {} s, plus 5 s slack and 5 s for the reload; at least 60 s): raise temporary_allows.max_duration to {need} s or more, or lower block_response.ttl",
                    dur_s,
                    br.ttl.min(picket_api::edge_config::MAX_BLOCK_TTL_S),
                ),
            );
        }
        for c in &p.traffic_alerts.feed_categories {
            if !["security", "privacy", "mixed"].contains(&c.as_str()) {
                o.err(
                    e,
                    id,
                    Some("traffic_alerts.feed_categories"),
                    "bad_category",
                    format!("{c:?} is not a category (security, privacy, mixed)"),
                );
            }
        }
        if let Some(list) = &p.traffic_alerts.lookup_providers {
            for lp in list {
                if !m.lookup_providers.contains_key(lp) {
                    o.err(
                        e,
                        id,
                        Some("traffic_alerts.lookup_providers"),
                        "unknown_provider",
                        format!("no lookup provider {lp:?}"),
                    );
                }
            }
        }
        if br.kind == BlockResponseType::CustomIp {
            // Block answers open no firewall entries.
            o.warn(e, id, Some("block_response"), "custom_ip_firewall",
                "under firewall enforce, clients reach the block-page host only if it is on one of UniFi's local networks or allowed in UniFi".into());
        }
    }
    for (dns_name, ids) in by_dns_name {
        if ids.len() < 2 {
            continue;
        }
        let listed = ids.join(", ");
        for id in ids {
            o.err(
                e,
                id,
                Some("dns_name"),
                "duplicate_dns_name",
                format!("profiles {listed} all use the DNS name {dns_name:?}"),
            );
        }
    }
}

/// The refusal of a format a download module doesn't write (providers.md §3).
fn unsupported_format(module: &str, formats: &[FeedFormat]) -> String {
    let names: Vec<&str> = formats.iter().map(|f| f.as_str()).collect();
    format!("a {module} feed's format must be {}", names.join(" or "))
}

/// Lookup scope bundles: exist, and are neither warn, IDS or ignore bundles nor cold-capable block
/// bundles (edge.md §10), checked whichever side changes.
fn scope_bundles(m: &Model, o: &mut Out, entity: &str, id: &str, field: &str, list: &[String]) {
    check_len(o, entity, id, field, list);
    for b in list {
        match m.bundles.get(b) {
            None => o.err(entity, id, Some(field), "unknown_bundle", format!("no bundle {b:?}")),
            Some(def) if def.purpose == BundlePurpose::Reference => o.err(entity, id, Some(field), "scope_warn",
                format!("{b:?} is a warn bundle; lookup scopes can't name warn bundles")),
            Some(def) if def.purpose == BundlePurpose::Ids => o.err(entity, id, Some(field), "scope_ids",
                format!("{b:?} is an IDS bundle; lookup scopes can't name IDS bundles")),
            Some(def) if def.purpose == BundlePurpose::Ignore => o.err(entity, id, Some(field), "scope_ignore",
                format!("{b:?} is an ignore bundle; lookup scopes can't name ignore bundles")),
            Some(def) if def.cold_capable() => o.err(entity, id, Some(field), "scope_cold",
                format!("{b:?} can have a cold part (tier cold, or auto with hot_max_mib); lookup scopes can't name it")),
            _ => {}
        }
    }
}

/// A profile's trial bundles can't be in the scope of its `before_answer` attachments or of their
/// providers (core.md §2), whichever change comes second.
fn trial_scope_rules(m: &Model, o: &mut Out) {
    for (id, p) in &m.profiles {
        for a in p
            .edge
            .lookup_providers
            .iter()
            .filter(|a| a.timing == LookupTiming::BeforeAnswer)
        {
            let provider = m.lookup_providers.get(&a.provider);
            for t in &p.trial_bundles {
                let in_attachment = a.include_bundles.contains(t) || a.exclude_bundles.contains(t);
                let in_provider = provider.is_some_and(|lp| {
                    lp.settings.scope.include_bundles.contains(t)
                        || lp.settings.scope.exclude_bundles.contains(t)
                });
                if in_attachment || in_provider {
                    let whose = if in_attachment {
                        "its sync attachment of"
                    } else {
                        "the scope of sync provider"
                    };
                    o.err(
                        "profile",
                        id,
                        Some("trial_bundles"),
                        "trial_in_sync_scope",
                        format!(
                            "trial bundle {:?} is in {whose} {:?}; the edge would need it for that scope",
                            m.bundles.get(t).map_or(t, |b| &b.name),
                            provider.map_or(&a.provider, |lp| &lp.name)
                        ),
                    );
                }
            }
        }
    }
}

/// True for an IPv6 link-local address (`fe80::/10`).
fn is_link_local(ip: IpAddr) -> bool {
    matches!(crate::net::canonical_ip(ip), IpAddr::V6(v6) if v6.is_unicast_link_local())
}

fn upstream_rules(m: &Model, o: &mut Out) {
    let e = "upstream";
    for (id, u) in &m.upstreams {
        // A group's owned member (`<group>--<slot>`) is the group's: its id is checked there.
        if u.owner.is_none() {
            check_id(o, e, id);
            reserved_sep(o, e, id);
        }
        check_name(o, e, id, &u.name);
        if u.owner.is_none()
            && let Err(why) =
                super::net_live::preset_layer(super::net_live::Kind::Upstream, u.preset.as_ref())
        {
            o.warn(
                e,
                id,
                Some("preset"),
                "bad_preset",
                format!("{why}; the upstream keeps its last definition"),
            );
        }
        block_page_rules(o, id, u);
        address_rules(o, id, u);
        operator_rule(o, id, u);
        transport_rules(o, id, u);
        if let Some(ts) = &u.trust_store {
            if !u.protocol.is_encrypted() {
                o.err(
                    e,
                    id,
                    Some("trust_store"),
                    "trust_store_plain",
                    "only DoT and DoH upstreams check a certificate: remove the trust store from this udp or tcp upstream".into(),
                );
            }
            trust_store_ref(m, o, e, id, ts);
        }
    }
}

/// An upstream's block page addresses: at most 16, each once.
fn block_page_rules(o: &mut Out, id: &str, u: &UpstreamDef) {
    let e = "upstream";
    if u.block_page_ips.len() > 16 {
        o.err(
            e,
            id,
            Some("block_page_ips"),
            "too_many",
            "an upstream has at most 16 block page addresses".into(),
        );
    }
    let canon: Vec<String> = u
        .block_page_ips
        .iter()
        .map(|ip| ip.to_canonical().to_string())
        .collect();
    for d in dupes(&canon) {
        o.err(
            e,
            id,
            Some("block_page_ips"),
            "duplicate",
            format!("block page address {d} is listed twice"),
        );
    }
}

/// An upstream's IP and port: an address it can be reached at, never resolved.
fn address_rules(o: &mut Out, id: &str, u: &UpstreamDef) {
    let e = "upstream";
    if picket_api::is_unspecified(u.ip) {
        o.err(
            e,
            id,
            Some("ip"),
            "bad_ip",
            "an upstream needs an IP (it is never resolved)".into(),
        );
    }
    if u.port == 0 {
        o.err(e, id, Some("port"), "range", "the port can't be 0".into());
    }
    // An IPv6 link-local address is reachable only through the interface it is scoped to,
    // which an upstream (an IP and a port) can't say: the edge's socket would carry no scope
    // and every query would fail (EINVAL), whatever the protocol.
    if is_link_local(u.ip) {
        o.err(
            e,
            id,
            Some("ip"),
            "link_local",
            "an IPv6 link-local address (fe80::/10) needs an interface scope, which an upstream can't carry; use the resolver's ULA, private or global address, or 127.0.0.1/::1 for one beside the edge".into(),
        );
    }
}

/// Presets fill `operator`, and a custom endpoint must set a lowercase provider identity.
fn operator_rule(o: &mut Out, id: &str, u: &UpstreamDef) {
    let e = "upstream";
    match u.operator.as_deref() {
        None => o.err(
            e,
            id,
            Some("operator"),
            "operator_missing",
            "set the operator who runs this upstream (cloudflare, quad9, lan, …)".into(),
        ),
        Some(op) if op.trim().is_empty() => o.err(
            e,
            id,
            Some("operator"),
            "operator_missing",
            "set the operator who runs this upstream (cloudflare, quad9, lan, …)".into(),
        ),
        Some(op) if !is_operator(op) => o.err(
            e,
            id,
            Some("operator"),
            "bad_operator",
            "the operator is 1–64 of lowercase letters, digits, '.', '_' and '-'".into(),
        ),
        Some(_) => {}
    }
}

/// What an upstream's protocol needs: a TLS name for DoT and DoH, a private or loopback IP for
/// udp and tcp (edge.md §6), and a path for DoH only.
fn transport_rules(o: &mut Out, id: &str, u: &UpstreamDef) {
    let e = "upstream";
    if u.protocol.is_encrypted() {
        if !u
            .tls_host
            .as_deref()
            .is_some_and(|h| is_dns_name(&h.to_ascii_lowercase()))
        {
            o.err(
                e,
                id,
                Some("tls_host"),
                "tls_host_missing",
                "DoT and DoH upstreams need a TLS host name".into(),
            );
        }
    } else {
        let ip = crate::net::canonical_ip(u.ip);
        let local = ip.is_loopback() || crate::net::is_lan_ip(&ip) || is_link_local(ip);
        if !local {
            o.err(
                e,
                id,
                Some("ip"),
                "plain_public",
                "udp and tcp upstreams only go to private or loopback IPs".into(),
            );
        }
    }
    match (&u.protocol, &u.path) {
        (UpstreamProtocol::Doh, Some(p)) if !picket_api::edge_config::is_doh_path(p) => o.err(
            e,
            id,
            Some("path"),
            "bad_path",
            format!(
                "the DoH path must be {} (default /dns-query)",
                picket_api::edge_config::DOH_PATH_RULE
            ),
        ),
        (UpstreamProtocol::Doh, _) | (_, None) => {}
        (_, Some(_)) => o.err(
            e,
            id,
            Some("path"),
            "path_not_doh",
            "only DoH upstreams have a path".into(),
        ),
    }
}

/// A `trust_store` reference to a store that doesn't exist.
fn trust_store_ref(m: &Model, o: &mut Out, entity: &str, id: &str, store: &str) {
    if !m.trust_stores.contains_key(store) {
        // A store is named by its id (certificates pasted here instead aren't quoted back).
        let message = if is_slug(store) {
            format!("trust store {store:?} doesn't exist")
        } else {
            "trust_store names a trust store by its id; add the certificates under Trust stores".into()
        };
        o.err(entity, id, Some("trust_store"), "unknown_trust_store", message);
    }
}

/// Each trust store's certificates (`config::trust`): `CERTIFICATE` blocks only, each a root
/// rustls accepts, within the bounds an edge reads; a warning for one that has expired or expires
/// within 30 days.
fn trust_store_rules(m: &Model, now: Timestamp, o: &mut Out) {
    let e = "trust_store";
    let now = now.as_second();
    for (id, t) in &m.trust_stores {
        check_id(o, e, id);
        check_name(o, e, id, &t.name);
        match super::trust::check(&t.pem, t.mozilla_roots) {
            Err(why) => o.err(e, id, Some("pem"), "bad_trust_store", why),
            Ok(certs) => {
                let soon = now.saturating_add(super::trust::EXPIRY_WARNING_DAYS * 86_400);
                for (i, c) in certs.iter().enumerate() {
                    if c.not_after <= now {
                        o.warn(
                            e,
                            id,
                            Some("pem"),
                            "certificate_expired",
                            format!(
                                "certificate {} ({}) expired on {}: replace it (servers it vouches for are still accepted while their own certificates are valid)",
                                i + 1,
                                c.summary.subject,
                                c.summary.not_after
                            ),
                        );
                    } else if c.not_after <= soon {
                        o.warn(
                            e,
                            id,
                            Some("pem"),
                            "certificate_expiring",
                            format!(
                                "certificate {} ({}) expires on {}: add its replacement before then",
                                i + 1,
                                c.summary.subject,
                                c.summary.not_after
                            ),
                        );
                    }
                }
            }
        }
    }
}

fn proxy_rules(m: &Model, o: &mut Out) {
    for (id, p) in &m.proxies {
        check_id(o, "proxy", id);
        check_name(o, "proxy", id, &p.name);
        let ip = crate::net::canonical_ip(p.address.ip());
        if p.address.port() == 0
            || picket_api::is_unspecified(ip)
            || ip.is_multicast()
            || ip == std::net::Ipv4Addr::BROADCAST
        {
            o.err(
                "proxy",
                id,
                Some("address"),
                "bad_address",
                "Use a unicast proxy IP and a nonzero TCP port.".into(),
            );
        }
        // Only an HTTPS proxy or an mTLS relay presents a certificate of its own (decision
        // record 0220).
        let has_tls = matches!(p.protocol, ProxyProtocol::Https | ProxyProtocol::MtlsTunnel);
        if let Some(name) = &p.tls_server_name
            && (!has_tls || !picket_download::client::valid_tls_name(name))
        {
            o.err(
                "proxy",
                id,
                Some("tls_server_name"),
                "bad_tls_server_name",
                "Enter a DNS certificate name for an HTTPS proxy or mTLS tunnel, or omit the name.".into(),
            );
        }
        match &p.authentication {
            Some(auth) => check_proxy_auth(m, o, id, p.protocol, auth),
            None if p.protocol == ProxyProtocol::MtlsTunnel => o.err(
                "proxy",
                id,
                Some("authentication"),
                "client_certificate_missing",
                "An mTLS tunnel needs a client certificate and its key.".into(),
            ),
            None => {}
        }
        if let Some(ts) = &p.trust_store {
            trust_store_ref(m, o, "proxy", id, ts);
            if !has_tls {
                o.err(
                    "proxy",
                    id,
                    Some("trust_store"),
                    "trust_store_not_https",
                    "only an HTTPS proxy or mTLS tunnel has a certificate of its own to check: remove the trust store, or change the protocol".into(),
                );
            }
        }
    }
    for (id, p) in &m.feed_providers {
        if p.proxy
            .as_ref()
            .is_some_and(|route| !m.proxies.contains_key(route))
        {
            o.err(
                "feed_provider",
                id,
                Some("proxy"),
                "unknown_proxy",
                "The selected proxy does not exist.".into(),
            );
        }
    }
}

fn check_proxy_auth(m: &Model, o: &mut Out, id: &str, protocol: ProxyProtocol, auth: &ProxyAuth) {
    // A client certificate authenticates an mTLS tunnel to its relay, and only that; a username
    // and password authenticate any other proxy, never a relay.
    let certificate = matches!(auth, ProxyAuth::ClientCertificate { .. });
    if certificate != (protocol == ProxyProtocol::MtlsTunnel) {
        let message = if certificate {
            "Only an mTLS tunnel takes a client certificate: remove it, or change the protocol."
        } else {
            "An mTLS tunnel takes a client certificate and its key, not a username and password."
        };
        o.err(
            "proxy",
            id,
            Some("authentication"),
            "bad_authentication",
            message.into(),
        );
    }
    if let ProxyAuth::ClientCertificate {
        client_certificate, ..
    } = auth
    {
        // CERTIFICATE blocks only, as a trust store takes them: a key pasted beside the chain
        // would be stored in clear, so it is refused.
        let problem = match super::trust::parse(client_certificate) {
            Ok(chain) if chain.is_empty() => Some("no certificate".to_owned()),
            Ok(_) => None,
            Err(e) => Some(e),
        };
        if let Some(problem) = problem {
            o.err(
                "proxy",
                id,
                Some("authentication.client_certificate"),
                "bad_client_certificate",
                format!("Enter the client certificate chain as PEM CERTIFICATE blocks only, never its key ({problem})."),
            );
        }
    }
    if let ProxyAuth::PlainUsername { username, .. } = auth {
        let error = if !(1..=255).contains(&username.len()) {
            Some("A proxy username must contain 1–255 UTF-8 bytes.")
        } else if protocol != ProxyProtocol::Socks5
            && (username.contains(':') || username.chars().any(char::is_control))
        {
            Some("Basic proxy authentication forbids colons and control characters in the username.")
        } else {
            None
        };
        if let Some(message) = error {
            o.err(
                "proxy",
                id,
                Some("authentication.username"),
                "bad_username",
                message.into(),
            );
        }
    }
    for (field, name) in auth.secret_fields() {
        if !m.secrets.get(name).is_some_and(|secret| secret.has_value) {
            o.warn(
                "proxy", id, Some(field), "secret_missing",
                format!("Proxy secret {name:?} has no local value. A secret source must supply it before the proxy can be used."),
            );
        }
    }
}

fn group_rules(m: &Model, o: &mut Out) {
    let e = "upstream_group";
    for (id, g) in &m.upstream_groups {
        check_id(o, e, id);
        reserved_sep(o, e, id);
        check_name(o, e, id, &g.name);
        owned_rules(m, o, id, g);
        if g.upstreams.is_empty() {
            o.err(
                e,
                id,
                Some("upstreams"),
                "empty_group",
                "a group needs at least one upstream".into(),
            );
        }
        check_edge_len(
            o,
            e,
            id,
            "upstreams",
            g.upstreams.len(),
            edge_limits::GROUP_UPSTREAMS,
        );
        for d in dupes(&g.upstreams) {
            o.err(
                e,
                id,
                Some("upstreams"),
                "duplicate",
                format!(
                    "upstream {:?} is listed twice",
                    m.upstreams.get(d).map_or(d, |u| &u.name)
                ),
            );
        }
        let mut plain = false;
        let mut encrypted = false;
        for u in &g.upstreams {
            match m.upstreams.get(u) {
                None => o.err(
                    e,
                    id,
                    Some("upstreams"),
                    "unknown_upstream",
                    format!("no upstream {u:?}"),
                ),
                Some(def) if def.protocol.is_encrypted() => encrypted = true,
                Some(_) => plain = true,
            }
        }
        // core.md §2: a plain group keeps the client's DO, so mixing is refused.
        if plain && encrypted {
            o.err(
                e,
                id,
                Some("upstreams"),
                "mixed_group",
                "a group's upstreams must be all plain (udp, tcp) or all encrypted (DoT, DoH)".into(),
            );
        }
    }
}

/// #66: a group's route. It names a proxy that exists, and a routed group takes only DoT and
/// DoH members (a proxy could read and change plain answers); DoT through an HTTP(S) proxy warns
/// (many allow CONNECT only to 443). Edges run at most [`edge_limits::ROUTED_MEMBERS`] routed
/// members. Every consumer of the group follows its route: edges forwarding through it, and
/// core's resolver, the cross-check, the DNSSEC audit and `dns` lookup providers.
fn group_route_rules(m: &Model, o: &mut Out) {
    let e = "upstream_group";
    for (id, g) in &m.upstream_groups {
        let Some(pid) = &g.proxy else { continue };
        let Some(proxy) = m.proxies.get(pid) else {
            o.err(
                e,
                id,
                Some("proxy"),
                "unknown_proxy",
                "The selected proxy does not exist.".into(),
            );
            continue;
        };
        for u in g.upstreams.iter().filter_map(|u| m.upstreams.get(u)) {
            if !u.protocol.is_encrypted() {
                o.err(
                    e,
                    id,
                    Some("proxy"),
                    "proxied_plain_member",
                    format!(
                        "upstream {:?} is plain DNS; a proxied group takes DoT and DoH members only, since the proxy could read and change plain answers",
                        u.name
                    ),
                );
            } else if proxy.protocol == ProxyProtocol::MtlsTunnel {
                o.warn(
                    e,
                    id,
                    Some("proxy"),
                    "proxy_fixed_origin",
                    format!(
                        "upstream {:?} goes through mTLS tunnel {:?}, whose relay chooses where it connects: its address {} and port {} aren't used, and the relay's origin must serve its TLS name",
                        u.name, proxy.name, u.ip, u.port
                    ),
                );
            } else if u.protocol == UpstreamProtocol::Dot && proxy.protocol != ProxyProtocol::Socks5 {
                o.warn(
                    e,
                    id,
                    Some("proxy"),
                    "proxy_dot_port",
                    format!(
                        "DoT upstream {:?} connects to port {} through HTTP(S) proxy {:?}; many HTTP proxies allow CONNECT only to port 443, so DoT may be refused there while DoH works",
                        u.name, u.port, proxy.name
                    ),
                );
            }
        }
    }
    let routed: Vec<&UpstreamGroupDef> = crate::edges::render::edge_groups(m)
        .iter()
        .filter_map(|g| m.upstream_groups.get(g))
        .filter(|d| d.proxy.is_some())
        .collect();
    let members: usize = routed.iter().map(|g| g.upstreams.len()).sum();
    if members > edge_limits::ROUTED_MEMBERS {
        for g in routed {
            o.err(
                e,
                &g.id,
                Some("proxy"),
                "too_many_routed_members",
                format!(
                    "edges would run {members} members of routed groups; at most {} (each has its route's own connections)",
                    edge_limits::ROUTED_MEMBERS
                ),
            );
        }
    }
}

/// #66: a lookup provider's own routes, an HTTP module's only: its `proxy` names a proxy that
/// exists, and its `dns_group` a group of 1 to 8 DoT or DoH members (core resolves its names
/// through it too). A `dns` provider's queries follow its servers' group, so it takes neither.
fn provider_route_rules(m: &Model, o: &mut Out) {
    let e = "lookup_provider";
    for (id, p) in &m.lookup_providers {
        let dns = p.module == picket_lookup_dns::ID;
        if dns && p.proxy.is_some() {
            o.err(
                e,
                id,
                Some("proxy"),
                "proxy_not_http",
                "a `dns` provider's queries follow its upstream group's route; only an HTTP module takes a proxy".into(),
            );
        }
        if dns && p.dns_group.is_some() {
            o.err(
                e,
                id,
                Some("dns_group"),
                "dns_group_not_http",
                "a `dns` provider's queries go to its servers' group; only an HTTP module resolves host names through a DNS group".into(),
            );
        }
        if let Some(pid) = super::shared::provider_proxy(p)
            && !m.proxies.contains_key(pid)
        {
            o.err(
                e,
                id,
                Some("proxy"),
                "unknown_proxy",
                "The selected proxy does not exist.".into(),
            );
        }
        // Only the group it resolves through: a proxied provider has the proxy resolve its
        // names, so a group it kept is neither checked nor held.
        if let Some(g) = super::shared::provider_dns_group(p) {
            let Some(def) = m.upstream_groups.get(g) else {
                o.err(
                    e,
                    id,
                    Some("dns_group"),
                    "unknown_upstream_group",
                    format!("dns_group names no upstream group {g:?}"),
                );
                continue;
            };
            if def
                .upstreams
                .iter()
                .filter_map(|u| m.upstreams.get(u))
                .any(|u| !u.protocol.is_encrypted())
            {
                o.err(
                    e,
                    id,
                    Some("dns_group"),
                    "group_not_encrypted",
                    format!(
                        "upstream group {:?} holds plain upstreams; a provider's names resolve through DoT and DoH upstreams only (core resolves them too)",
                        def.name
                    ),
                );
            }
            let max = super::shared::MAX_CORE_GROUP_MEMBERS;
            if def.upstreams.is_empty() || def.upstreams.len() > max {
                o.err(
                    e,
                    id,
                    Some("dns_group"),
                    "group_size",
                    format!(
                        "upstream group {:?} has {} members; a provider's names resolve through a group of 1 to {max}",
                        def.name,
                        def.upstreams.len()
                    ),
                );
            }
        }
    }
}

/// #66: a proxy must be reachable from wherever its consumers run (its `reachable_from`). Every
/// edge runs every profile's and forward zone's groups and every sync lookup provider
/// (`edges::render`); core runs every feed and lookup provider and the groups it asks itself.
/// The refusal names the consumer, the proxy and the location.
fn proxy_reach_rules(m: &Model, o: &mut Out) {
    edge_reach_rules(m, o);
    core_reach_rules(m, o);
    for (id, p) in &m.proxies {
        if let EdgeSet::Listed(edges) = &p.reachable_from.edges {
            for e in edges.iter().filter(|e| !m.edges.contains_key(*e)) {
                o.warn(
                    "proxy",
                    id,
                    Some("reachable_from.edges"),
                    "unknown_edge",
                    format!("reachable_from names no edge {e:?}"),
                );
            }
        }
    }
}

/// The proxy of group `g`'s route, if it has one.
fn group_proxy<'a>(m: &'a Model, g: &str) -> Option<&'a str> {
    m.upstream_groups.get(g).and_then(|d| d.proxy.as_deref())
}

/// What every edge runs: each of its proxies reachable from every edge ([`proxy_reach_rules`]).
fn edge_reach_rules(m: &Model, o: &mut Out) {
    use super::shared::{lookup_group, provider_proxy};
    let group_proxy = |g: &str| group_proxy(m, g);
    // (entity, id, field, proxy) for what every edge runs.
    let mut on_edges: Vec<(&str, &str, &str, &str)> = Vec::new();
    for g in crate::edges::render::edge_groups(m) {
        if let Some(pid) = group_proxy(&g) {
            let id = &m.upstream_groups[&g].id;
            on_edges.push(("upstream_group", id, "proxy", pid));
        }
    }
    for pid in crate::edges::render::sync_providers(m) {
        let Some(p) = m.lookup_providers.get(&pid) else {
            continue;
        };
        if let Some(proxy) = provider_proxy(p) {
            on_edges.push(("lookup_provider", &p.id, "proxy", proxy));
        }
        if let Some(proxy) = lookup_group(p).and_then(group_proxy) {
            on_edges.push(("lookup_provider", &p.id, "config.servers", proxy));
        }
    }
    for (entity, id, field, pid) in on_edges {
        let Some(proxy) = m.proxies.get(pid) else { continue };
        for (_, edge) in m
            .edges
            .iter()
            .filter(|(e, _)| !proxy.reachable_from.reaches_edge(e))
        {
            o.err(
                entity,
                id,
                Some(field),
                "proxy_unreachable_from",
                format!(
                    "edge {:?} runs it, and proxy {:?} isn't reachable from that edge: add the edge to the proxy's reachable_from, or choose another route",
                    edge.name, proxy.name
                ),
            );
        }
    }
}

/// What core runs: each of its proxies reachable from core ([`proxy_reach_rules`]).
fn core_reach_rules(m: &Model, o: &mut Out) {
    use super::shared::{lookup_group, provider_dns_group, provider_proxy};
    let group_proxy = |g: &str| group_proxy(m, g);
    // What core runs: (entity, id, field, proxy).
    let mut on_core: Vec<(&str, &str, &str, &str)> = Vec::new();
    for p in m.feed_providers.values() {
        if let Some(pid) = p.proxy.as_deref() {
            on_core.push(("feed_provider", &p.id, "proxy", pid));
        }
    }
    for q in m.sqs_queues.values() {
        if let Some(pid) = q.proxy.as_deref() {
            on_core.push(("sqs_queue", &q.id, "proxy", pid));
        }
    }
    for p in m.lookup_providers.values() {
        if let Some(pid) = provider_proxy(p) {
            on_core.push(("lookup_provider", &p.id, "proxy", pid));
        }
        if let Some(pid) = lookup_group(p).and_then(group_proxy) {
            on_core.push(("lookup_provider", &p.id, "config.servers", pid));
        }
        if let Some(pid) = provider_dns_group(p).and_then(group_proxy) {
            on_core.push(("lookup_provider", &p.id, "dns_group", pid));
        }
    }
    if let Some(pid) = m.settings.resolver.group().and_then(group_proxy) {
        on_core.push(("settings", "resolver", "group", pid));
    }
    if let Some(pid) = m.settings.crosscheck.group.as_deref().and_then(group_proxy) {
        on_core.push(("settings", "crosscheck", "group", pid));
    }
    if let Some(pid) = group_proxy(&m.settings.dnssec.group) {
        on_core.push(("settings", "dnssec", "group", pid));
    }
    for (entity, id, field, pid) in on_core {
        if let Some(proxy) = m.proxies.get(pid).filter(|p| !p.reachable_from.core) {
            o.err(
                entity,
                id,
                Some(field),
                "proxy_unreachable_from",
                format!(
                    "core runs it, and proxy {:?} isn't reachable from core: add core to the proxy's reachable_from, or choose another route",
                    proxy.name
                ),
            );
        }
    }
}

/// A group's preset members (#12, `net_live`): ids that fit, slots it excludes that its preset
/// has, and upstreams of its own that aren't another group's members.
fn owned_rules(m: &Model, o: &mut Out, id: &str, g: &UpstreamGroupDef) {
    let e = "upstream_group";
    let preset = match super::net_live::preset_layer(super::net_live::Kind::Group, g.preset.as_ref()) {
        Ok(p) => p,
        Err(why) => {
            // Refused on the group's own save (`preset_issues`); here it keeps its last members.
            o.warn(
                e,
                id,
                Some("preset"),
                "bad_preset",
                format!("{why}; the group keeps the members it last had"),
            );
            None
        }
    };
    if let Some(p) = &preset {
        if id.len() > super::presets::MAX_PRESET_GROUP_ID {
            o.err(
                e,
                id,
                Some("id"),
                "bad_id",
                format!(
                    "a group that names a preset has an id of at most {} characters (its members' ids are <group>--<slot>)",
                    super::presets::MAX_PRESET_GROUP_ID
                ),
            );
        }
        for x in &g.exclude {
            if !p.members.iter().any(|mb| &mb.slot == x) {
                o.warn(
                    e,
                    id,
                    Some("exclude"),
                    "unknown_slot",
                    format!(
                        "preset {:?} has no member {x:?} (this release may have removed it)",
                        p.id
                    ),
                );
            }
        }
    }
    for u in g.upstreams.iter().filter(|u| !g.members.contains(*u)) {
        let member = m.upstreams.get(u);
        if let Some((member, owner)) = member.and_then(|d| Some((d, d.owner.as_deref()?))) {
            o.err(
                e,
                id,
                Some("upstreams"),
                "owned_member",
                format!(
                    "upstream {:?} is a member of group {:?}'s preset: name that group where it's used, or add an upstream of your own from the same preset",
                    member.name,
                    m.upstream_groups.get(owner).map_or(owner, |g| &g.name)
                ),
            );
        }
    }
}

/// Every edge gets the upstreams of every group its profiles and their forward zones use
/// ([`crate::edges::render::edge_groups`]): no more than one edge runs (#172).
fn edge_upstream_rules(m: &Model, o: &mut Out) {
    let groups = crate::edges::render::edge_groups(m);
    let upstreams: BTreeSet<&str> = groups
        .iter()
        .filter_map(|g| m.upstream_groups.get(g))
        .flat_map(|g| g.upstreams.iter())
        .filter(|u| m.upstreams.contains_key(*u))
        .map(String::as_str)
        .collect();
    if upstreams.len() > edge_limits::UPSTREAMS {
        o.err(
            "upstream_group",
            "",
            Some("upstreams"),
            "too_many_upstreams",
            format!(
                "the profiles' upstream groups and forward zones use more than {} upstreams, the most an edge runs",
                edge_limits::UPSTREAMS
            ),
        );
    }
}

/// Room left in an edge's config bounds, at save time, for what only exists when core publishes
/// it (core's addresses). Requests, the release offer and the envelope travel beside the config,
/// in its manifest and envelope (decision record 0131), and the manifest is bounded alike when
/// it is rendered. What still passes the bounds then is held back by the publisher
/// ([`crate::edges::render::RenderError::TooLarge`]).
pub const EDGE_OBJECT_ROOM_BYTES: u64 = 256 << 10;
pub const EDGE_OBJECT_ROOM_VALUES: usize = 2_048;

/// Each edge's config object, rendered from the model alone with a head for every bundle and
/// verdict set it names ([`crate::edges::render::EdgeState::of_model`]), within what an edge
/// accepts ([`edge_limits::check_object`]) with room for what is added when core publishes it.
fn edge_object_rules<'a>(m: &Model, edges: impl IntoIterator<Item = &'a str>, o: &mut Out) {
    let mut edges = edges.into_iter().peekable();
    if edges.peek().is_none() {
        return;
    }
    let state = crate::edges::render::EdgeState::of_model(m);
    for id in edges {
        let rendered = crate::edges::render(m, id, &state);
        // The secrets its config references, each in its envelope (decision record 0131): an
        // edge opens one of at most `MAX_SECRETS`.
        let secrets = rendered.as_ref().map_or(0, |r| {
            r.secrets.len() + r.missing_secrets.len() + r.unavailable_secrets.len()
        });
        if secrets > picket_api::envelope::MAX_SECRETS {
            o.err(
                "edge",
                id,
                None,
                "too_many_secrets",
                format!(
                    "this edge's lookup providers reference {secrets} secrets, more than the {} an edge accepts: detach providers from its profiles, or have them share secrets",
                    picket_api::envelope::MAX_SECRETS
                ),
            );
        }
        let fits = match rendered {
            Ok(r) => edge_limits::check_object_within(
                &r.config_bytes,
                edge_limits::CONFIG_BYTES - EDGE_OBJECT_ROOM_BYTES,
                edge_limits::CONFIG_VALUES - EDGE_OBJECT_ROOM_VALUES,
            )
            .is_ok(),
            Err(crate::edges::render::RenderError::TooLarge { .. }) => false,
            Err(_) => true,
        };
        if !fits {
            o.err(
                "edge",
                id,
                None,
                "config_too_large",
                format!(
                    "this edge's configuration would be larger than an edge accepts ({} MiB, {} values, less room for core's addresses): remove clients, addresses or tags",
                    edge_limits::CONFIG_BYTES >> 20,
                    edge_limits::CONFIG_VALUES
                ),
            );
        }
    }
}

fn zone_rules(m: &Model, o: &mut Out) {
    let e = "forward_zone";
    for (id, z) in &m.forward_zones {
        check_id(o, e, id);
        let name = z.zone.trim_end_matches('.').to_ascii_lowercase();
        if !is_zone_name(&name) || name != z.zone {
            o.err(
                e,
                id,
                Some("zone"),
                "bad_zone",
                format!("{:?} is not a lowercase zone name without a trailing dot", z.zone),
            );
        }
        if !m.upstream_groups.contains_key(&z.group) {
            o.err(
                e,
                id,
                Some("group"),
                "unknown_group",
                format!("no upstream group {:?}", z.group),
            );
        }
    }
}

/// The most `files` entries, and `exclude` patterns with a wildcard, a provider may have. Exact
/// names in `exclude` don't count: deleting a feed adds one, and must not be refused for it. Only
/// [`MAX_CONFIG_BYTES`] bounds them.
const MAX_FILE_ENTRIES: usize = 256;

/// `https://sqs.<region>.amazonaws.com/<12-digit account>/<queue name>` (feed-scheduling.md §7):
/// the region, account and queue.
pub fn parse_queue_url(url: &str) -> Option<(String, String, String)> {
    let rest = url.strip_prefix("https://sqs.")?;
    let (region, rest) = rest.split_once(".amazonaws.com/")?;
    let (account, queue) = rest.split_once('/')?;
    let region_ok = !region.is_empty()
        && region.len() <= 32
        && region
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    let account_ok = account.len() == 12 && account.bytes().all(|b| b.is_ascii_digit());
    // SQS queue names: 1–80 of a-z, A-Z, 0-9, - and _ (`.fifo` suffix for FIFO queues).
    let name = queue.strip_suffix(".fifo").unwrap_or(queue);
    let queue_ok = !name.is_empty()
        && queue.len() <= 80
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    (region_ok && account_ok && queue_ok)
        .then(|| (region.to_string(), account.to_string(), queue.to_string()))
}

/// The most conditions an `sqs` trigger's `match` holds.
pub const MAX_SQS_MATCH: usize = 16;

/// Valid AWS SQS access key id: 16 to 128 ASCII letters and digits (no `${`), or a
/// `${secret:name}` reference.
pub fn is_valid_sqs_access_key_id(value: &str) -> bool {
    let literal_id = !value.contains("${")
        && (16..=128).contains(&value.len())
        && value.bytes().all(|b| b.is_ascii_alphanumeric());
    literal_id || crate::modules::download::is_secret_ref(value)
}

/// Valid range for feed trigger intervals (`dynamic`/`cron` `min_interval` and `sqs.backstop`):
/// 1m–7d.
pub fn is_valid_trigger_interval(d: picket_api::DurationStr) -> bool {
    (60..=7 * 86_400).contains(&d.as_secs())
}

/// Valid range for `sqs.min_interval`: 0s–7d (allowing immediate successive checks when queued
/// SQS payloads arrive, while error backoff and cooldowns still apply on failure).
pub fn is_valid_sqs_min_interval(d: picket_api::DurationStr) -> bool {
    d.as_secs() <= 7 * 86_400
}

/// SQS queues (feed-scheduling.md §7): the queue URL's form, its secret key as a secret (its key
/// id typed or a secret), its proxy, and one object per queue URL (consumers of one queue take
/// each other's messages).
fn sqs_queue_rules(m: &Model, o: &mut Out) {
    let e = "sqs_queue";
    let mut urls: BTreeMap<&str, Vec<&SqsQueueDef>> = BTreeMap::new();
    for (id, q) in &m.sqs_queues {
        check_id(o, e, id);
        check_name(o, e, id, &q.name);
        if parse_queue_url(&q.queue_url).is_none() {
            o.err(
                e,
                id,
                Some("queue_url"),
                "bad_queue_url",
                "queue_url must be https://sqs.<region>.amazonaws.com/<12-digit account>/<queue name>".into(),
            );
        } else {
            urls.entry(q.queue_url.as_str()).or_default().push(q);
        }
        // The access key id identifies the key and may be typed; a value holding a reference is
        // that one reference.
        if !is_valid_sqs_access_key_id(&q.access_key_id) {
            o.err(
                e,
                id,
                Some("access_key_id"),
                "bad_access_key_id",
                "access_key_id is an access key id (16 to 128 letters and digits) or a ${secret:name} reference".into(),
            );
        }
        if !crate::modules::download::is_secret_ref(&q.secret_access_key) {
            o.err(
                e,
                id,
                Some("secret_access_key"),
                "secret_required",
                "secret_access_key takes a ${secret:name} reference".into(),
            );
        }
        if q.proxy.as_ref().is_some_and(|p| !m.proxies.contains_key(p)) {
            o.err(
                e,
                id,
                Some("proxy"),
                "unknown_proxy",
                "The selected proxy does not exist.".into(),
            );
        }
        for (field, value) in [
            ("access_key_id", &q.access_key_id),
            ("secret_access_key", &q.secret_access_key),
        ] {
            for name in super::model::secret_refs_in(&serde_json::Value::String(value.clone())) {
                match m.secrets.get(&name) {
                    Some(sm) if sm.has_value => {}
                    _ => o.warn(
                        e,
                        id,
                        Some(field),
                        "secret_missing",
                        format!("secret {name:?} has no value yet"),
                    ),
                }
            }
        }
    }
    for (url, queues) in urls {
        if queues.len() > 1 {
            for q in &queues {
                let others: Vec<String> = queues
                    .iter()
                    .filter(|x| x.id != q.id)
                    .map(|x| format!("{:?}", x.name))
                    .collect();
                o.err(
                    e,
                    &q.id,
                    Some("queue_url"),
                    "queue_url_taken",
                    format!(
                        "SQS queue {} already reads {url}; subscribe the feed providers to that one",
                        others.join(", ")
                    ),
                );
            }
        }
    }
}

/// A `cron` trigger's expression parses and has a time to run at from `now` on.
fn cron_trigger_rules(m: &Model, now: Timestamp, o: &mut Out) {
    use picket_lookup::cron::{MAX_CRON, next_after, parse};
    for (id, p) in &m.feed_providers {
        let Trigger::Cron { cron, .. } = &p.trigger else {
            continue;
        };
        let refusal = if cron.len() > MAX_CRON {
            format!("the cron expression is over {MAX_CRON} bytes")
        } else {
            match parse(cron) {
                // With the parser's reason (picket_lookup::cron's module docs: a name outside
                // its field says which).
                Err(why) => format!("{cron:?} is not a cron expression: {why}"),
                // Searched to the parser's last year, so a rare date is always found.
                Ok(c) if next_after(&c, now).is_none() => {
                    format!("{cron:?} never runs: no date matches it from now on")
                }
                Ok(_) => continue,
            }
        };
        o.err("feed_provider", id, Some("trigger.cron"), "bad_cron", refusal);
    }
}

fn feed_provider_rules(m: &Model, o: &mut Out) {
    let e = "feed_provider";
    let reg = &m.modules.downloads;
    // Every provider's location once, for the overlap warnings below.
    let overlaps = crate::feeds::select::Overlaps::new(m);
    for (id, p) in &m.feed_providers {
        check_id(o, e, id);
        check_name(o, e, id, &p.name);
        let module = reg.get(&p.module);
        if module.is_none() {
            o.err(
                e,
                id,
                Some("module"),
                "unknown_module",
                format!(
                    "{:?} is not a download module ({})",
                    p.module,
                    reg.ids().join(", ")
                ),
            );
        }
        if !p.config.is_object() || p.config.to_string().len() > 64 * 1024 {
            o.err(
                e,
                id,
                Some("config"),
                "bad_config",
                "config must be a JSON object (≤ 64 KiB)".into(),
            );
        }
        literal_credential_rule(o, e, id, "config", &p.config);
        marked_feed_credential_rule(m, o, p);
        // The feed preset it inherits from (#70): one this release ships, of its module.
        if module.is_some()
            && let Err(why) = super::feed_live::preset_layer(&p.module, p.preset.as_ref())
        {
            o.err(e, id, Some("preset"), "bad_preset", why);
        }
        if let Some(ts) = &p.trust_store {
            trust_store_ref(m, o, e, id, ts);
        }
        for name in p.secret_refs() {
            match m.secrets.get(&name) {
                Some(sm) if sm.has_value => {}
                _ => o.warn(
                    e,
                    id,
                    Some("config"),
                    "secret_missing",
                    format!("secret {name:?} has no value yet"),
                ),
            }
        }
        // The module's own check of its Config (providers.md §1–§3).
        if let Some(md) = &module
            && p.config.is_object()
            && let Err(msg) = md.normalize_config(&p.config)
        {
            if reg.waiting(&p.module).is_some() {
                // What was stored of its plugin is damaged. The provider waits, and core goes on.
                o.warn(e, id, Some("config"), "module_waiting", msg);
            } else {
                o.err(e, id, Some("config"), "bad_config", msg);
            }
        }
        // Triggers: SQS `min_interval` allows 0s–7d for modules that opt into
        // `DownloadModule::receives_sqs_messages()`; all other `min_interval` and SQS `backstop`
        // values stay in 1m–7d.
        let min_interval = p.trigger.min_interval();
        if matches!(p.trigger, Trigger::Sqs { .. })
            && module.as_ref().is_some_and(|md| md.receives_sqs_messages())
        {
            if !is_valid_sqs_min_interval(min_interval) {
                o.err(
                    e,
                    id,
                    Some("trigger.min_interval"),
                    "range",
                    "min_interval must be 0s–7d".into(),
                );
            }
        } else if !is_valid_trigger_interval(min_interval) {
            o.err(
                e,
                id,
                Some("trigger.min_interval"),
                "range",
                "min_interval must be 1m–7d".into(),
            );
        }
        match &p.trigger {
            Trigger::Dynamic { .. } => {}
            Trigger::Cron { jitter, .. } => {
                if jitter.as_secs() > 86_400 {
                    o.err(
                        e,
                        id,
                        Some("trigger.jitter"),
                        "range",
                        "jitter must be ≤ 1d".into(),
                    );
                }
            }
            Trigger::Sqs {
                queue,
                conditions,
                backstop,
                ..
            } => {
                if !m.sqs_queues.contains_key(queue) {
                    o.err(
                        e,
                        id,
                        Some("trigger.queue"),
                        "unknown_queue",
                        format!("no SQS queue {queue:?}"),
                    );
                }
                if conditions.len() > MAX_SQS_MATCH {
                    o.err(
                        e,
                        id,
                        Some("trigger.match"),
                        "range",
                        format!("at most {MAX_SQS_MATCH} conditions"),
                    );
                }
                for (i, c) in conditions.iter().enumerate() {
                    if let Err(why) = crate::feeds::sqs::condition(c) {
                        let field = format!("trigger.match[{i}]");
                        o.err(e, id, Some(field.as_str()), "bad_match", why);
                    }
                }
                if !is_valid_trigger_interval(*backstop) {
                    o.err(
                        e,
                        id,
                        Some("trigger.backstop"),
                        "range",
                        "backstop must be 1m–7d".into(),
                    );
                }
            }
        }
        // `files` and `exclude` (feeds.md §1).
        if p.files.len() > MAX_FILE_ENTRIES {
            o.err(
                e,
                id,
                Some("files"),
                "too_many",
                format!("at most {MAX_FILE_ENTRIES} files entries"),
            );
        }
        let patterns = p
            .exclude
            .iter()
            .filter(|x| crate::modules::download::glob::is_glob(x));
        if patterns.count() > MAX_FILE_ENTRIES {
            o.err(
                e,
                id,
                Some("exclude"),
                "too_many",
                format!("at most {MAX_FILE_ENTRIES} exclude patterns with *"),
            );
        }
        // Auto-detected sources start as their historic single file. Explicit
        // archive sources and sources with a confirmed listing allow member selection.
        let fixed = module.as_ref().and_then(|md| md.fixed_file_for(&p.config));
        let lists = module.as_ref().is_some_and(|md| {
            crate::feeds::select::lists_files(p, md.as_ref(), m.listed_providers.contains(id))
        });
        let mut seen = HashSet::new();
        let mut glob_count = 0usize;
        for (i, f) in p.files.iter().enumerate() {
            let field = format!("files[{i}]");
            let is_glob = crate::modules::download::glob::is_glob(&f.pattern);
            if !seen.insert(f.pattern.as_str()) {
                o.err(
                    e,
                    id,
                    Some(&field),
                    "duplicate",
                    format!("{:?} is listed twice", f.pattern),
                );
            }
            if is_glob {
                glob_count += 1;
                if lists && glob_count > 1 {
                    o.err(
                        e,
                        id,
                        Some(&field),
                        "too_many_globs",
                        "at most one inclusion pattern is allowed".into(),
                    );
                }
            }
            if !lists && is_glob {
                o.err(
                    e,
                    id,
                    Some(&field),
                    "glob_needs_listing",
                    format!("{} doesn't list files: files takes paths, not globs", p.module),
                );
            }
            // No file name is empty or blank, whatever the module (alphamountain_threat_1000's and
            // http's one file have names too).
            if f.pattern.trim().is_empty() {
                o.err(
                    e,
                    id,
                    Some(&field),
                    "empty_file",
                    "a files entry can't be empty or only spaces: name a file (or, for a module that lists files, a glob)"
                        .into(),
                );
            } else if !lists
                && let Some(file) = &fixed
                && *file != f.pattern
            {
                o.err(
                    e,
                    id,
                    Some(&field),
                    "bad_file",
                    format!("this provider has one file, {file:?}"),
                );
            } else if let Some(md) = &module
                && let Err(msg) = md.check_file(&p.config, &f.pattern, true)
            {
                o.err(e, id, Some(&field), "bad_file", msg);
            }
            let template = crate::feeds::select::check_template(f.feed.as_ref());
            for msg in template.err().unwrap_or_default() {
                o.err(e, id, Some(&format!("{field}.feed")), "bad_feed", msg);
            }
            // providers.md §3: a module may write its files in some formats only
            // (`alphamountain_threat_1000`: plain). A missing or unknown format is `bad_feed`.
            if let Some(md) = &module
                && let Some(fmt) = f
                    .feed
                    .as_ref()
                    .and_then(|t| t.get("format"))
                    .and_then(|v| serde_json::from_value::<FeedFormat>(v.clone()).ok())
                && !md.formats().contains(&fmt)
            {
                o.err(
                    e,
                    id,
                    Some(&format!("{field}.feed.format")),
                    "format_not_supported",
                    unsupported_format(&p.module, md.formats()),
                );
            }
            // A file is a name: secrets go in the config (headers), never in a file (an http
            // URL's query is config, checked as such).
            if f.pattern.contains("${") {
                o.err(
                    e,
                    id,
                    Some(&field),
                    "bad_file",
                    "a file can't reference a secret; put it in a header".into(),
                );
            }
        }
        for (i, x) in p.exclude.iter().enumerate() {
            if let Err(msg) = crate::modules::download::glob::check(x) {
                o.err(e, id, Some(&format!("exclude[{i}]")), "bad_glob", msg);
            }
        }
        // providers.md §2: overlapping providers save with a warning naming the other.
        let others = overlaps.of(p);
        if !others.is_empty() {
            let what = if module
                .as_ref()
                .is_some_and(|md| md.fixed_file_for(&p.config).is_some())
            {
                "has the same URL"
            } else {
                "covers the same files"
            };
            o.warn(
                e,
                id,
                Some("config"),
                "overlap",
                format!(
                    "feed provider {} {what}; their feeds stay separate, each downloaded on its own",
                    others.join(", ")
                ),
            );
        }
        // The feed of a provider of one fixed file (http, alphaMountain) takes the provider's id,
        // so while that feed is still to be added, the id must be one a feed can take and no other
        // feed may have it.
        if let Some(md) = &module
            && let Some(file) = md.fixed_file_for(&p.config)
            && crate::feeds::select::selects(p, md.as_ref(), &file).is_some()
        {
            let mut own = m
                .feeds
                .values()
                .filter(|f| f.provider.as_deref() == Some(p.id.as_str()))
                .peekable();
            let has_feeds = own.peek().is_some();
            // Its other feeds are an archive's files, from before an edit left it one fixed file.
            let has_file = own.any(|f| f.file.as_ref() == Some(&file));
            if !has_file && RESERVED_IDS.contains(&("feed", id.as_str())) {
                o.err(
                    e,
                    id,
                    Some("id"),
                    "reserved_id",
                    format!(
                        "{id:?} can't be used as the id of a {} provider: its feed takes the provider's id, and the API uses /feeds/{id} for something else",
                        p.module
                    ),
                );
            } else if !has_feeds && let Some(other) = m.feeds.get(&p.id) {
                o.err(
                    e,
                    id,
                    Some("id"),
                    "id_taken",
                    format!(
                        "feed {:?} exists and isn't this provider's: a {} provider's feed takes the provider's id; pick another id, or delete that feed",
                        other.id, p.module
                    ),
                );
            }
        }
    }
}

/// The rules on a feed's parsing settings and update gates alone (#70: what a release's new
/// defaults could break in a feed that sets some of them itself).
fn feed_setting_rules(o: &mut Out, id: &str, f: &FeedDef) {
    let e = "feed";
    let read = f.format_options.effective(f.format);
    for (option, set, reads) in [
        (
            "domains_as",
            f.format_options.domains_as.is_some(),
            read.domains_as.is_some(),
        ),
        (
            "bare_ips",
            f.format_options.bare_ips.is_some(),
            read.bare_ips.is_some(),
        ),
        (
            "literal_punycode",
            f.format_options.literal_punycode.is_some(),
            read.literal_punycode.is_some(),
        ),
        (
            "all_as_dns",
            f.format_options.all_as_dns.is_some(),
            read.all_as_dns.is_some(),
        ),
        (
            "important_all_as_dns",
            f.format_options.important_all_as_dns.is_some(),
            read.important_all_as_dns.is_some(),
        ),
    ] {
        if set && !reads {
            o.err(
                e,
                id,
                Some(&format!("format_options.{option}")),
                "not_in_format",
                format!("{option} doesn't apply to the {} format", f.format.as_str()),
            );
        }
    }
    for (field, spec) in [
        ("modes.dns", &f.modes.dns),
        ("modes.ip", &f.modes.ip),
        ("modes.browser", &f.modes.browser),
        ("modes.suricata", &f.modes.suricata),
    ] {
        if let Some(x) = spec.expire_after {
            if spec.mode != Mode::Aggregate {
                o.err(
                    e,
                    id,
                    Some(field),
                    "expire_needs_aggregate",
                    "expire_after applies to aggregate mode only".into(),
                );
            }
            if x.as_secs() < 3600 || x.as_secs() > 366 * 86_400 {
                o.err(e, id, Some(field), "range", "expire_after must be 1h–366d".into());
            }
        }
    }
    let s = &f.update_gates;
    let ratio_ok = |r: f64| r.is_finite() && (0.0..=1.0).contains(&r);
    if !ratio_ok(s.max_change_ratio) || !ratio_ok(s.max_parse_error_ratio) {
        o.err(
            e,
            id,
            Some("update_gates"),
            "range",
            "ratios must be between 0 and 1".into(),
        );
    }
    if s.reject_drop_ratio.is_some_and(|r| !ratio_ok(r) || r <= 0.0) {
        o.err(
            e,
            id,
            Some("update_gates.reject_drop_ratio"),
            "range",
            "reject_drop_ratio must be above 0 and at most 1".into(),
        );
    }
    if let (Some(a), Some(b)) = (s.min_entries, s.max_entries)
        && a > b
    {
        o.err(
            e,
            id,
            Some("update_gates"),
            "range",
            "min_entries must be ≤ max_entries".into(),
        );
    }
    if s.confirm_after.as_secs() > 7 * 86_400 {
        o.err(
            e,
            id,
            Some("update_gates.confirm_after"),
            "range",
            "confirm_after must be ≤ 7d".into(),
        );
    }
}

/// The errors of a feed's parsing settings and update gates alone (see [`feed_setting_rules`]).
pub fn feed_setting_issues(f: &FeedDef) -> Vec<Issue> {
    let mut o = Out(Vec::new());
    feed_setting_rules(&mut o, &f.id, f);
    o.0.into_iter()
        .filter(|i| i.severity == Severity::Error)
        .collect()
}

/// The ids of Picket's own lists are reserved for them.
fn check_feed_id(o: &mut Out, id: &str, f: &FeedDef) {
    if !f.picket {
        check_id(o, "feed", id);
    }
}

fn feed_rules(m: &Model, o: &mut Out) {
    let e = "feed";
    let reg = &m.modules.downloads;
    let mut files: HashMap<(&str, &str), Vec<&str>> = HashMap::new();
    for (id, f) in &m.feeds {
        check_feed_id(o, id, f);
        check_name(o, e, id, &f.name);
        match (&f.provider, &f.file) {
            (None, None) => {}
            (Some(_), Some(file)) if file.trim().is_empty() => o.err(
                e,
                id,
                Some("file"),
                "empty_file",
                "a provider feed's file can't be empty or only spaces: name the file it reads".into(),
            ),
            (Some(p), Some(file)) => {
                files
                    .entry((p.as_str(), file.as_str()))
                    .or_default()
                    .push(id.as_str());
                match m.feed_providers.get(p) {
                    None => o.err(
                        e,
                        id,
                        Some("provider"),
                        "unknown_provider",
                        format!("no feed provider {p:?}"),
                    ),
                    Some(pd) => {
                        if let Some(md) = reg.get(&pd.module) {
                            if let Err(msg) = md.check_file(&pd.config, file, false) {
                                o.err(e, id, Some("file"), "bad_file", msg);
                            }
                            // providers.md §3: a module may write its files in some formats
                            // only (`alphamountain_threat_1000`: plain).
                            if !md.formats().contains(&f.format) {
                                o.err(
                                    e,
                                    id,
                                    Some("format"),
                                    "format_not_supported",
                                    unsupported_format(&pd.module, md.formats()),
                                );
                            }
                        }
                    }
                }
            }
            _ => o.err(
                e,
                id,
                Some("file"),
                "provider_and_file",
                "a provider feed has both provider and file; a manual feed neither".into(),
            ),
        }
        if f.system && !f.is_manual() {
            o.err(
                e,
                id,
                Some("provider"),
                "system_feed_manual",
                "system feeds stay manual feeds".into(),
            );
        }
        feed_setting_rules(o, id, f);
    }
    // providers.md §2: two feeds of one provider can't name the same file.
    for ((p, file), ids) in files {
        if ids.len() > 1 {
            let names: Vec<&str> = ids
                .iter()
                .map(|id| m.feeds.get(*id).map_or(*id, |f| &f.name))
                .collect();
            for id in &ids {
                o.err(
                    e,
                    id,
                    Some("file"),
                    "duplicate_file",
                    format!(
                        "feeds {} of provider {:?} name the same file {file:?}",
                        names.join(", "),
                        m.feed_providers.get(p).map_or(p, |p| &p.name)
                    ),
                );
            }
        }
    }
}

fn bundle_rules(m: &Model, o: &mut Out) {
    let e = "bundle";
    for (id, b) in &m.bundles {
        check_id(o, e, id);
        check_name(o, e, id, &b.name);
        if b.description.chars().count() > MAX_DESCRIPTION || b.description.chars().any(char::is_control) {
            o.err(
                e,
                id,
                Some("description"),
                "bad_description",
                format!(
                    "the description must be at most {MAX_DESCRIPTION} characters without control characters"
                ),
            );
        }
        if b.max_shard_keys > 100_000_000 {
            o.err(
                e,
                id,
                Some("max_shard_keys"),
                "range",
                "max_shard_keys must be ≤ 100000000".into(),
            );
        }
        check_len(o, e, id, "feeds", &b.feeds);
        let mut seen = HashSet::new();
        for bf in &b.feeds {
            if !seen.insert(&bf.feed) {
                o.err(
                    e,
                    id,
                    Some("feeds"),
                    "duplicate",
                    format!("feed {:?} is listed twice", bf.feed),
                );
            }
            if let Some(feed) = m.feeds.get(&bf.feed) {
                if b.purpose == BundlePurpose::Ids && feed.format != FeedFormat::Suricata {
                    o.err(
                        e,
                        id,
                        Some("feeds"),
                        "incompatible_format",
                        format!(
                            "feed {:?} ({}) cannot join an ids bundle; ids bundles accept suricata feeds only",
                            feed.name,
                            feed.format.as_str()
                        ),
                    );
                }
                if feed.format == FeedFormat::MispWarninglist && b.purpose != BundlePurpose::Reference {
                    o.err(
                        e,
                        id,
                        Some("feeds"),
                        "incompatible_format",
                        format!(
                            "feed {:?} (misp-warninglist) can only join reference bundles",
                            feed.name
                        ),
                    );
                }
                if b.purpose == BundlePurpose::Ignore && !feed.is_manual() {
                    o.err(
                        e,
                        id,
                        Some("feeds"),
                        "ignore_not_manual",
                        format!(
                            "feed {:?} comes from a provider, which could then unblock names; ignore bundles take manual feeds only",
                            feed.name
                        ),
                    );
                }
                // Its lines would also block or allow the names, or keep them from a lookup provider.
                let shares = |other: &BundleDef| {
                    other.purpose != BundlePurpose::Ignore && other.feeds.iter().any(|f| f.feed == bf.feed)
                };
                if b.purpose == BundlePurpose::Ignore
                    && feed.is_manual()
                    && let Some(other) = m.bundles.values().find(|other| shares(other))
                {
                    o.err(
                        e,
                        id,
                        Some("feeds"),
                        "ignore_shared",
                        format!(
                            "feed {:?} is in the {} bundle {:?} too; a feed of an ignore bundle is in no bundle of another purpose",
                            feed.name,
                            other.purpose.as_str(),
                            other.name
                        ),
                    );
                }
            } else {
                o.err(
                    e,
                    id,
                    Some("feeds"),
                    "unknown_feed",
                    format!("no feed {:?}", bf.feed),
                );
            }
            if b.purpose == BundlePurpose::Ignore && bf.rule_types.is_some() {
                o.err(
                    e,
                    id,
                    Some("feeds.rule_types"),
                    "ignore_rule_types",
                    "an ignore bundle takes every entry of its feeds; leave rule_types out".into(),
                );
            }
            if let Some(rt) = &bf.rule_types {
                if rt.is_empty() {
                    o.err(
                        e,
                        id,
                        Some("feeds.rule_types"),
                        "empty",
                        "rule_types can't be empty; leave it out for every type".into(),
                    );
                }
                if rt.iter().collect::<BTreeSet<_>>().len() != rt.len() {
                    o.err(
                        e,
                        id,
                        Some("feeds.rule_types"),
                        "duplicate",
                        format!("feed {:?}: a rule type is listed twice", bf.feed),
                    );
                }
                if b.purpose == BundlePurpose::LookupScope && rt.iter().any(|t| *t != RuleType::Dns) {
                    o.warn(
                        e,
                        id,
                        Some("feeds.rule_types"),
                        "scope_dns_only",
                        "only dns rules count in a scope bundle".into(),
                    );
                }
            }
            // bundles.md §1: tier and hot_max_mib only on block bundles.
            if bf.tier.is_some() && b.purpose != BundlePurpose::Block {
                o.err(
                    e,
                    id,
                    Some("feeds.tier"),
                    "tier_not_block",
                    "tier applies to block bundles only".into(),
                );
            }
        }
        if !(1..=1024).contains(&b.pattern_budget_mib) {
            o.err(
                e,
                id,
                Some("pattern_budget_mib"),
                "range",
                "Pattern budget must be 1–1024 MiB".into(),
            );
        }
        if let Some(h) = b.hot_max_mib {
            if b.purpose != BundlePurpose::Block {
                o.err(
                    e,
                    id,
                    Some("hot_max_mib"),
                    "tier_not_block",
                    "hot_max_mib applies to block bundles only".into(),
                );
            }
            if h == 0 || h > 65_536 {
                o.err(
                    e,
                    id,
                    Some("hot_max_mib"),
                    "range",
                    "hot_max_mib must be 1–65536".into(),
                );
            }
        }
        if b.ignore.is_some() && b.purpose != BundlePurpose::Block {
            o.err(
                e,
                id,
                Some("ignore"),
                "ignore_not_block",
                "ignore applies to block bundles only".into(),
            );
        }
        if let Some(named) = b.ignore.as_ref().and_then(|i| i.bundle.as_ref()) {
            match m.bundles.get(named) {
                None => o.err(
                    e,
                    id,
                    Some("ignore"),
                    "unknown_bundle",
                    format!("no bundle {named:?}"),
                ),
                Some(def) if def.purpose != BundlePurpose::Ignore => o.err(
                    e,
                    id,
                    Some("ignore"),
                    "wrong_action",
                    format!(
                        "{named:?} is a {} bundle; ignore takes only an ignore bundle",
                        def.purpose.as_str()
                    ),
                ),
                Some(_) => {}
            }
        }
        if let Some(want) = system::system_bundle_action(id)
            && b.purpose != want
        {
            o.err(
                e,
                id,
                Some("purpose"),
                "system_action",
                format!("system bundle {id:?} stays a {} bundle", want.as_str()),
            );
        }
    }
}

fn provider_rules(m: &Model, o: &mut Out) {
    let e = "lookup_provider";
    for (id, p) in &m.lookup_providers {
        check_id(o, e, id);
        check_name(o, e, id, &p.name);
        let registry = &m.modules.lookups;
        let known = registry.contains(&p.module);
        if !known {
            o.err(
                e,
                id,
                Some("module"),
                "unknown_module",
                format!(
                    "{:?} is not a lookup module ({})",
                    p.module,
                    registry.ids().join(", ")
                ),
            );
        }
        if !p.config.is_object() || p.config.to_string().len() > 64 * 1024 {
            o.err(
                e,
                id,
                Some("config"),
                "bad_config",
                "config must be a JSON object (≤ 64 KiB)".into(),
            );
        }
        provider_credential_rules(m, o, id, p);
        if let Some(ts) = &p.trust_store {
            trust_store_ref(m, o, e, id, ts);
            if p.module == picket_lookup_dns::ID {
                o.err(
                    e,
                    id,
                    Some("trust_store"),
                    "trust_store_dns",
                    "a dns provider makes no HTTPS request: its servers carry their own trust (an upstream's trust store, or an inline server's)".into(),
                );
            }
        }
        // The preset it inherits from (#12): one this release builds from its parameters.
        if known && let Err(why) = super::live::preset_layer(&m.modules, &p.module, p.preset.as_ref()) {
            o.err(e, id, Some("preset"), "bad_preset", why);
        }
        // A `dns` provider's config as stored, before a group is resolved: every key known at any
        // depth (a misspelt server setting, or anything beside `group` in a group reference, is
        // refused rather than ignored).
        if p.module == picket_lookup_dns::ID
            && p.config.is_object()
            && let Err(err) = serde_json::from_value::<picket_lookup_dns::RawConfig>(
                picket_lookup::secrets::with_placeholders(&p.config).unwrap_or_else(|_| p.config.clone()),
            )
        {
            o.err(
                e,
                id,
                Some("config"),
                "bad_config",
                crate::util::sanitize_for_message(&err.to_string(), 400),
            );
        }
        // A `dns` provider's shared upstream group (#11): it exists, and its members can serve
        // as the provider's servers; the config is then checked as it runs, with them.
        let runs = match super::shared::lookup_group(p) {
            Some(g) if !m.upstream_groups.contains_key(g) => {
                o.err(
                    e,
                    id,
                    Some("config.servers.group"),
                    "unknown_upstream_group",
                    format!("servers names no upstream group {g:?}"),
                );
                None
            }
            Some(_) => match super::shared::runtime_lookup_config(m, p) {
                Ok(c) => Some(c),
                Err(why) => {
                    o.err(e, id, Some("config.servers.group"), "lookup_group", why);
                    None
                }
            },
            // A `dns` provider names a shared group (#11, #12): no servers of its own, and so
            // no plain DNS to public resolvers (groups only take those on private addresses).
            None if p.module == picket_lookup_dns::ID => {
                o.err(
                    e,
                    id,
                    Some("config.servers"),
                    "servers_group_only",
                    "servers: choose an upstream group (a dns lookup provider asks a shared group's members; make one from the Quad9, NextDNS or Cloudflare preset, or of your own upstreams)".into(),
                );
                None
            }
            None => Some(p.config.clone()),
        };
        // The transport follows the group's members (`shared::runtime_lookup_config`).
        if p.module == picket_lookup_dns::ID
            && p.stored
                .as_ref()
                .and_then(|s| s.get("config"))
                .is_some_and(|c| c.get("transport").is_some())
        {
            o.err(
                e,
                id,
                Some("config.transport"),
                "transport_from_group",
                "transport follows the upstream group's members: leave it out".into(),
            );
        }
        // Self-test metadata (name, expect, cron) is persisted, shown in the API, and included in
        // alerts, so it must never contain `${secret:...}` references.
        if let Some(st) = p.config.get("self_test")
            && !super::model::secret_refs_in(st).is_empty()
        {
            o.err(
                e,
                id,
                Some("config.self_test"),
                "secret_in_self_test",
                "self_test cannot reference secrets".into(),
            );
        }
        // The config against the module's `Config`: `${secret:name}`
        // references well formed, and the config parsing with placeholders in their place, so a
        // message never quotes a secret's value.
        if known
            && p.config.is_object()
            && let Some(runs) = &runs
            && let Err(err) = registry.validate_config(&p.module, runs)
        {
            let msg = crate::util::sanitize_for_message(&err.to_string(), 400);
            if registry.waiting(&p.module).is_some() {
                // What was stored of its plugin is damaged. The provider waits, and core goes on.
                o.warn(e, id, Some("config"), "module_waiting", msg);
            } else {
                o.err(e, id, Some("config"), "bad_config", msg);
            }
        }
        if !picket_api::ids::is_id64(&p.cache_generation) {
            o.err(
                e,
                id,
                Some("cache_generation"),
                "bad_generation",
                "cache_generation must be 16 hex characters".into(),
            );
        }
        let s = &p.settings;
        if !(1..=BEFORE_ANSWER_MAX_MS).contains(&s.before_answer_timeout_ms)
            || !(1..=120_000).contains(&s.after_answer_timeout_ms)
        {
            o.err(
                e,
                id,
                Some("timeouts"),
                "range",
                format!(
                    "before_answer_timeout_ms 1–{BEFORE_ANSWER_MAX_MS}, after_answer_timeout_ms 1–120000"
                ),
            );
        }
        if !(1..=50).contains(&s.after_answer_max_attempts) {
            o.err(
                e,
                id,
                Some("after_answer_max_attempts"),
                "range",
                "after_answer_max_attempts must be 1–50".into(),
            );
        }
        let ttl_cap = 30 * 86_400;
        let c = &s.cache;
        if [c.block_ttl_s, c.clean_ttl_s, c.unknown_ttl_s, c.error_ttl_s]
            .iter()
            .any(|t| *t > ttl_cap)
        {
            o.err(
                e,
                id,
                Some("cache"),
                "ttl_cap",
                "verdict TTLs are capped at 30 days".into(),
            );
        }
        let most = picket_lookup::client::MAX_RAM_MIB;
        if c.max_mib == 0 || c.max_mib > most {
            o.err(
                e,
                id,
                Some("cache.max_mib"),
                "range",
                format!("cache.max_mib must be 1–{most}"),
            );
        }
        let l = &s.limits;
        let most = picket_lookup::client::MAX_INFLIGHT_CAP;
        if l.max_inflight == 0 || l.rps == 0 || l.burst == 0 || l.max_inflight > most {
            o.err(
                e,
                id,
                Some("limits"),
                "range",
                format!("limits must be above 0 (max_inflight ≤ {most})"),
            );
        }
        let b = &s.breaker;
        if b.failures == 0 || b.open_s == 0 || b.half_open == 0 {
            o.err(
                e,
                id,
                Some("breaker"),
                "range",
                "breaker settings must be above 0".into(),
            );
        }
        let r = &s.recheck;
        if r.after.len() > 16
            || r.after
                .iter()
                .any(|d| d.as_secs() == 0 || d.as_secs() > 30 * 86_400)
            || r.jitter.as_secs() > 86_400
        {
            o.err(
                e,
                id,
                Some("recheck"),
                "range",
                "recheck: at most 16 delays of 1s–30d, jitter ≤ 1d".into(),
            );
        }
        for q in &s.scope.qtypes {
            if picket_wire::types::rtype_from_text(q).is_none() {
                o.err(
                    e,
                    id,
                    Some("scope.qtypes"),
                    "bad_qtype",
                    format!("{q:?} is not a query type (e.g. A, AAAA, HTTPS or TYPE65)"),
                );
            }
        }
        scope_bundles(m, o, e, id, "scope.include_bundles", &s.scope.include_bundles);
        scope_bundles(m, o, e, id, "scope.exclude_bundles", &s.scope.exclude_bundles);
        for name in p.secret_refs() {
            match m.secrets.get(&name) {
                Some(sm) if sm.has_value => {}
                _ => o.warn(
                    e,
                    id,
                    Some("config"),
                    "secret_missing",
                    format!("secret {name:?} has no value yet"),
                ),
            }
        }
        let mut attached_profiles: Vec<&str> = Vec::new();
        let mut has_attachment_restrictions = false;
        let mut clamped_profiles: Vec<(&str, u32)> = Vec::new();
        for prof in m.profiles.values() {
            for att in &prof.edge.lookup_providers {
                if att.provider != *id {
                    continue;
                }
                attached_profiles.push(prof.name.as_str());
                if !att.include_bundles.is_empty() || !att.exclude_bundles.is_empty() {
                    has_attachment_restrictions = true;
                }
                if att.timing == LookupTiming::BeforeAnswer
                    && p.settings.before_answer_timeout_ms > prof.edge.before_answer_budget_ms
                {
                    clamped_profiles.push((prof.name.as_str(), prof.edge.before_answer_budget_ms));
                }
            }
        }
        if !clamped_profiles.is_empty() {
            let list: Vec<String> = clamped_profiles
                .iter()
                .map(|(name, budget)| format!("{name} ({budget} ms)"))
                .collect();
            o.warn(
                e,
                id,
                Some("settings.before_answer_timeout_ms"),
                "timeout_exceeds_budget",
                format!(
                    "before_answer_timeout_ms is {} ms, but these profiles set a shorter limit of their own (before_answer_budget_ms), which counts there: {}",
                    p.settings.before_answer_timeout_ms,
                    list.join(", ")
                ),
            );
        }
        if attached_profiles.len() >= 2 && has_attachment_restrictions {
            o.warn(
                e,
                id,
                Some("settings.scope"),
                "shared_scope_restrictions",
                format!(
                    "lookup provider {:?} is shared by profiles {} with per-profile scope restrictions; provider-level scope edits affect all attached profiles, so use separate providers if they need independent scopes",
                    p.name,
                    attached_profiles.join(", ")
                ),
            );
        }
    }
}

fn secret_rules(m: &Model, o: &mut Out) {
    for name in m.secrets.keys() {
        if !is_slug(name) {
            o.err(
                "secret",
                name,
                Some("name"),
                "bad_id",
                format!("{name:?} is not a valid secret name (1–64 of a-z, 0-9, - and _)"),
            );
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Registrable domains

pub use crate::psl::registrable_domain;

#[cfg(test)]
mod tests {
    use super::*;

    /// #315: a bundle's description is optional plain text of at most 500 characters.
    #[test]
    fn a_bundle_description_is_bounded_plain_text() {
        let refused = |description: &str| {
            let mut m = Model::default();
            m.bundles.insert(
                "b".into(),
                BundleDef {
                    id: "b".into(),
                    name: "B".into(),
                    description: description.into(),
                    ..Default::default()
                },
            );
            let mut o = Out(Vec::new());
            bundle_rules(&m, &mut o);
            o.0.iter()
                .any(|i| i.code == "bad_description" && i.field.as_deref() == Some("description"))
        };
        assert!(!refused(""));
        assert!(!refused(&"é".repeat(MAX_DESCRIPTION)));
        assert!(refused(&"é".repeat(MAX_DESCRIPTION + 1)));
        assert!(refused("two\nlines"));
    }

    /// The export writes a feed provider's config twice, in its definition and in its intent
    /// (#70): a configuration whose export would pass the cap that way is refused.
    #[test]
    fn the_size_cap_counts_feed_intents() {
        let big = "x".repeat(usize::try_from(MAX_CONFIG_BYTES).unwrap() / 20 * 11);
        let mut m = Model::default();
        let config = serde_json::json!({"note": big});
        m.feed_providers.insert(
            "p".into(),
            FeedProviderDef {
                id: "p".into(),
                config: config.clone(),
                stored: Some(serde_json::json!({"config": config})),
                ..Default::default()
            },
        );
        let refused = |m: &Model| {
            let mut o = Out(Vec::new());
            size_rules(m, &mut o);
            o.0.iter().any(|i| i.code == "too_large")
        };
        assert!(refused(&m), "counted once it fits; twice it does not");
        m.feed_providers.get_mut("p").unwrap().stored = Some(serde_json::json!({}));
        assert!(!refused(&m));
    }

    /// #66: a routed group names a proxy that exists and takes DoT and DoH only, warning on DoT
    /// through an HTTP(S) proxy; core's own groups and `dns` providers take a routed group.
    #[test]
    fn group_routes_need_encrypted_members_and_known_proxies() {
        use picket_api::edge_config::UpstreamProtocol as P;
        let mut m = Model::default();
        let up = |id: &str, protocol: P, port: u16| UpstreamDef {
            id: id.into(),
            name: id.into(),
            protocol,
            ip: "192.0.2.53".parse().unwrap(),
            port,
            tls_host: Some("dns.example".into()),
            operator: Some("example".into()),
            ..Default::default()
        };
        m.upstreams.insert("dot".into(), up("dot", P::Dot, 853));
        m.upstreams.insert("doh".into(), up("doh", P::Doh, 443));
        m.upstreams.insert("tcp".into(), up("tcp", P::Tcp, 53));
        let proxy = |id: &str, protocol: ProxyProtocol| ProxyDef {
            id: id.into(),
            name: id.into(),
            protocol,
            tls_server_name: None,
            address: "192.0.2.10:3128".parse().unwrap(),
            authentication: None,
            trust_store: None,
            reachable_from: Default::default(),
        };
        m.proxies
            .insert("socks".into(), proxy("socks", ProxyProtocol::Socks5));
        m.proxies
            .insert("http".into(), proxy("http", ProxyProtocol::Http));
        let group = |id: &str, members: &[&str], proxy: Option<&str>| UpstreamGroupDef {
            id: id.into(),
            name: id.into(),
            upstreams: members.iter().map(|u| (*u).to_owned()).collect(),
            proxy: proxy.map(str::to_owned),
            ..Default::default()
        };
        let codes = |m: &Model, entity: &str, id: &str| -> Vec<(Severity, String)> {
            let mut o = Out(Vec::new());
            group_route_rules(m, &mut o);
            o.0.into_iter()
                .filter(|i| i.entity == entity && i.id == id)
                .map(|i| (i.severity, i.code))
                .collect()
        };
        m.upstream_groups
            .insert("ok".into(), group("ok", &["dot", "doh"], Some("socks")));
        assert_eq!(codes(&m, "upstream_group", "ok"), []);
        m.upstream_groups.insert(
            "http-dot".into(),
            group("http-dot", &["dot", "doh"], Some("http")),
        );
        assert_eq!(
            codes(&m, "upstream_group", "http-dot"),
            [(Severity::Warning, "proxy_dot_port".to_owned())]
        );
        // #327: through an mTLS tunnel every member warns that its address isn't used, and DoT
        // doesn't warn about the port: nothing is asked of the relay.
        m.proxies
            .insert("relay".into(), proxy("relay", ProxyProtocol::MtlsTunnel));
        m.upstream_groups
            .insert("relayed".into(), group("relayed", &["dot", "doh"], Some("relay")));
        assert_eq!(
            codes(&m, "upstream_group", "relayed"),
            [
                (Severity::Warning, "proxy_fixed_origin".to_owned()),
                (Severity::Warning, "proxy_fixed_origin".to_owned())
            ]
        );
        m.upstream_groups
            .insert("plain".into(), group("plain", &["tcp"], Some("socks")));
        assert_eq!(
            codes(&m, "upstream_group", "plain"),
            [(Severity::Error, "proxied_plain_member".to_owned())]
        );
        m.upstream_groups
            .insert("gone".into(), group("gone", &["doh"], Some("missing")));
        assert_eq!(
            codes(&m, "upstream_group", "gone"),
            [(Severity::Error, "unknown_proxy".to_owned())]
        );
        // Core's resolver, the cross-check, the DNSSEC audit and a `dns` provider follow a
        // group's route: a routed group is theirs to use.
        m.settings.resolver =
            crate::settings::Resolver::Group(crate::settings::GroupRef { group: "ok".into() });
        m.settings.crosscheck.group = Some("ok".into());
        m.settings.dnssec.group = "ok".into();
        m.lookup_providers.insert(
            "lp".into(),
            LookupProviderDef {
                id: "lp".into(),
                name: "lp".into(),
                module: picket_lookup_dns::ID.into(),
                config: serde_json::json!({"servers": {"group": "ok"}}),
                ..Default::default()
            },
        );
        for key in ["resolver", "crosscheck", "dnssec"] {
            assert_eq!(codes(&m, "settings", key), [], "{key}");
        }
        assert_eq!(codes(&m, "lookup_provider", "lp"), []);
    }

    /// #327: an mTLS tunnel takes a client certificate (PEM) and key secret, never a username or
    /// password; no other proxy takes a client certificate. Its TLS name and trust store are its
    /// relay's, as an HTTPS proxy's are.
    #[test]
    fn an_mtls_tunnel_authenticates_with_a_client_certificate_only() {
        let key = rcgen::KeyPair::generate().unwrap();
        let pem = rcgen::CertificateParams::new(vec!["picket.client".to_owned()])
            .unwrap()
            .self_signed(&key)
            .unwrap()
            .pem();
        let cert = |certificate: &str| ProxyAuth::ClientCertificate {
            client_certificate: certificate.into(),
            client_key_secret: "relay_key".into(),
        };
        let basic = ProxyAuth::PlainUsername {
            username: "u".into(),
            password_secret: "pw".into(),
        };
        let codes = |protocol: ProxyProtocol, authentication: Option<ProxyAuth>| -> Vec<String> {
            let mut m = Model::default();
            for name in ["relay_key", "pw"] {
                m.secrets.insert(
                    name.into(),
                    crate::config::model::SecretMeta {
                        has_value: true,
                        ..Default::default()
                    },
                );
            }
            m.proxies.insert(
                "p".into(),
                ProxyDef {
                    id: "p".into(),
                    name: "p".into(),
                    protocol,
                    tls_server_name: Some("relay.example".into()),
                    address: "192.0.2.10:443".parse().unwrap(),
                    authentication,
                    trust_store: None,
                    reachable_from: Default::default(),
                },
            );
            let mut o = Out(Vec::new());
            proxy_rules(&m, &mut o);
            o.0.into_iter().map(|i| i.code).collect()
        };
        assert_eq!(
            codes(ProxyProtocol::MtlsTunnel, Some(cert(&pem))),
            Vec::<String>::new()
        );
        assert_eq!(
            codes(ProxyProtocol::MtlsTunnel, None),
            ["client_certificate_missing"]
        );
        assert_eq!(
            codes(ProxyProtocol::MtlsTunnel, Some(basic.clone())),
            ["bad_authentication"]
        );
        // Not a certificate, or a key pasted beside it (it would be stored in clear).
        for bad in [
            "not a certificate".to_owned(),
            format!("{pem}{}", key.serialize_pem()),
        ] {
            assert_eq!(
                codes(ProxyProtocol::MtlsTunnel, Some(cert(&bad))),
                ["bad_client_certificate"]
            );
        }
        for other in [ProxyProtocol::Https, ProxyProtocol::Http, ProxyProtocol::Socks5] {
            let mut want = vec!["bad_authentication"];
            if other != ProxyProtocol::Https {
                want.insert(0, "bad_tls_server_name");
            }
            assert_eq!(codes(other, Some(cert(&pem))), want, "{other:?}");
        }
        assert_eq!(codes(ProxyProtocol::Https, Some(basic)), Vec::<String>::new());
    }

    /// #66: a lookup provider's `proxy` and `dns_group` are an HTTP module's: they name a proxy
    /// and a group that exist, the group of 1 to 8 DoT or DoH members; a `dns` provider takes
    /// neither.
    #[test]
    fn provider_routes_are_http_only_and_their_group_resolves_names() {
        use picket_api::edge_config::UpstreamProtocol as P;
        let mut m = Model::default();
        for (id, protocol) in [("dot", P::Dot), ("udp", P::Udp)] {
            m.upstreams.insert(
                id.into(),
                UpstreamDef {
                    id: id.into(),
                    name: id.into(),
                    protocol,
                    ip: "192.0.2.53".parse().unwrap(),
                    tls_host: Some("dns.example".into()),
                    ..Default::default()
                },
            );
        }
        for (id, member) in [("enc", "dot"), ("plain", "udp")] {
            m.upstream_groups.insert(
                id.into(),
                UpstreamGroupDef {
                    id: id.into(),
                    name: id.into(),
                    upstreams: vec![member.into()],
                    ..Default::default()
                },
            );
        }
        m.proxies.insert(
            "relay".into(),
            ProxyDef {
                id: "relay".into(),
                name: "relay".into(),
                protocol: ProxyProtocol::Http,
                tls_server_name: None,
                address: "192.0.2.10:3128".parse().unwrap(),
                authentication: None,
                trust_store: None,
                reachable_from: Default::default(),
            },
        );
        let codes = |m: &Model| -> Vec<String> {
            let mut o = Out(Vec::new());
            provider_route_rules(m, &mut o);
            o.0.into_iter().map(|i| i.code).collect()
        };
        let provider = |module: &str, proxy: Option<&str>, dns_group: Option<&str>| LookupProviderDef {
            id: "lp".into(),
            name: "lp".into(),
            module: module.into(),
            proxy: proxy.map(str::to_owned),
            dns_group: dns_group.map(str::to_owned),
            ..Default::default()
        };
        let mut with = |p: LookupProviderDef| {
            m.lookup_providers.insert("lp".into(), p);
            codes(&m)
        };
        assert_eq!(
            with(provider("http_json", Some("relay"), None)),
            Vec::<String>::new()
        );
        assert_eq!(
            with(provider("http_json", None, Some("enc"))),
            Vec::<String>::new()
        );
        assert_eq!(with(provider("http_json", Some("gone"), None)), ["unknown_proxy"]);
        assert_eq!(
            with(provider("http_json", None, Some("gone"))),
            ["unknown_upstream_group"]
        );
        assert_eq!(
            with(provider("http_json", None, Some("plain"))),
            ["group_not_encrypted"]
        );
        // A proxied provider has the proxy resolve its names: its group isn't used.
        assert_eq!(
            with(provider("http_json", Some("relay"), Some("plain"))),
            Vec::<String>::new()
        );
        assert_eq!(
            with(provider("http_json", Some("relay"), Some("gone"))),
            Vec::<String>::new(),
            "nor checked, so the group can go"
        );
        assert_eq!(with(provider("dns", Some("relay"), None)), ["proxy_not_http"]);
        assert_eq!(with(provider("dns", None, Some("enc"))), ["dns_group_not_http"]);
    }

    /// #66: a proxy must be reachable from where its consumers run: every edge for what edges
    /// run (a profile's group), core for what core runs (its resolver, feed and lookup
    /// providers).
    #[test]
    fn a_proxy_must_be_reachable_from_where_its_consumers_run() {
        let mut m = Model::default();
        m.upstreams.insert(
            "dot".into(),
            UpstreamDef {
                id: "dot".into(),
                name: "dot".into(),
                protocol: picket_api::edge_config::UpstreamProtocol::Dot,
                ip: "192.0.2.53".parse().unwrap(),
                tls_host: Some("dns.example".into()),
                ..Default::default()
            },
        );
        m.upstream_groups.insert(
            "g".into(),
            UpstreamGroupDef {
                id: "g".into(),
                name: "g".into(),
                upstreams: vec!["dot".into()],
                proxy: Some("relay".into()),
                ..Default::default()
            },
        );
        m.proxies.insert(
            "relay".into(),
            ProxyDef {
                id: "relay".into(),
                name: "relay".into(),
                protocol: ProxyProtocol::Socks5,
                tls_server_name: None,
                address: "192.0.2.10:1080".parse().unwrap(),
                authentication: None,
                trust_store: None,
                reachable_from: ReachableFrom::default(),
            },
        );
        let codes = |m: &Model, entity: &str, id: &str| -> Vec<(Severity, String)> {
            let mut o = Out(Vec::new());
            proxy_reach_rules(m, &mut o);
            o.0.into_iter()
                .filter(|i| i.entity == entity && i.id == id)
                .map(|i| (i.severity, i.code))
                .collect()
        };
        let refused = [(Severity::Error, "proxy_unreachable_from".to_owned())];
        // Core's resolver: core alone, the default, reaches it.
        m.settings.resolver =
            crate::settings::Resolver::Group(crate::settings::GroupRef { group: "g".into() });
        assert_eq!(codes(&m, "settings", "resolver"), []);
        m.proxies.get_mut("relay").unwrap().reachable_from.core = false;
        assert_eq!(codes(&m, "settings", "resolver"), refused);
        m.proxies.get_mut("relay").unwrap().reachable_from.core = true;
        // A profile's group runs on every edge: the proxy must reach each one.
        m.edges.insert(
            "e-01".into(),
            EdgeDef {
                id: "e-01".into(),
                name: "e-01".into(),
                ..Default::default()
            },
        );
        let mut profile = ProfileDef {
            id: "p".into(),
            name: "p".into(),
            ..Default::default()
        };
        profile.edge.dns_name = "p".into();
        profile.edge.upstream_group = "g".into();
        m.profiles.insert("p".into(), profile);
        assert_eq!(codes(&m, "upstream_group", "g"), refused);
        m.proxies.get_mut("relay").unwrap().reachable_from.edges = EdgeSet::Listed(vec!["e-01".into()]);
        assert_eq!(codes(&m, "upstream_group", "g"), []);
        m.proxies.get_mut("relay").unwrap().reachable_from.edges = EdgeSet::All(AllEdges::All);
        assert_eq!(codes(&m, "upstream_group", "g"), []);
        m.proxies.get_mut("relay").unwrap().reachable_from.edges = EdgeSet::Listed(vec!["e-02".into()]);
        assert_eq!(codes(&m, "upstream_group", "g"), refused);
        assert_eq!(
            codes(&m, "proxy", "relay"),
            [(Severity::Warning, "unknown_edge".to_owned())]
        );
        // A lookup provider runs on core.
        m.proxies.get_mut("relay").unwrap().reachable_from.core = false;
        m.lookup_providers.insert(
            "lp".into(),
            LookupProviderDef {
                id: "lp".into(),
                name: "lp".into(),
                module: "http_json".into(),
                proxy: Some("relay".into()),
                ..Default::default()
            },
        );
        assert_eq!(codes(&m, "lookup_provider", "lp"), refused);
    }

    /// The address of an AWS queue names its region, account and queue, and nothing else: requests to
    /// it are signed with the source's credentials.
    #[test]
    fn a_queue_url_is_an_aws_queues() {
        let url = |region: &str, account: &str, queue: &str| {
            format!("https://sqs.{region}.amazonaws.com/{account}/{queue}")
        };
        let (region, account) = ("eu-west-1", "123456789012");
        for (region, queue) in [
            (region, "My-queue_1"),
            (region, "q.fifo"),
            (region, &*"q".repeat(80)),
            (region, &*format!("{}.fifo", "q".repeat(75))),
            (&*"r".repeat(32), "q"),
        ] {
            assert_eq!(
                parse_queue_url(&url(region, account, queue)),
                Some((region.into(), account.into(), queue.into()))
            );
        }
        for bad in [
            url("", account, "q"),
            url(&"r".repeat(33), account, "q"),
            url("EU-west-1", account, "q"),
            url("eu.west", account, "q"),
            url("evil.example/x", account, "q"),
            url(region, "12345678901", "q"),
            url(region, "1234567890123", "q"),
            url(region, "12345678901a", "q"),
            url(region, account, ""),
            url(region, account, ".fifo"),
            url(region, account, "q.other"),
            url(region, account, "q/x"),
            url(region, account, "q?x=1"),
            url(region, account, &"q".repeat(81)),
            url(region, account, &format!("{}.fifo", "q".repeat(76))),
            format!("http://sqs.{region}.amazonaws.com/{account}/q"),
            format!("https://sqs.{region}.amazonaws.com.evil.example/{account}/q"),
        ] {
            assert_eq!(parse_queue_url(&bad), None, "{bad}");
        }

        for (id, ok) in [
            ("A".repeat(15), false),
            ("A".repeat(16), true),
            ("a1B2".repeat(32), true),
            ("A".repeat(129), false),
            ("AKIA-EXAMPLE-0001".into(), false),
            ("${secret:sqs-id}".into(), true),
            ("${secret:sqs-id}AAAAAAAAAAAAAAAA".into(), false),
        ] {
            assert_eq!(is_valid_sqs_access_key_id(&id), ok, "{id}");
        }
    }

    /// Each limit of a lookup provider by itself: its ends are taken, and one past them is refused.
    #[test]
    fn a_lookup_providers_limits_are_checked_one_by_one() {
        use picket_api::DurationStr;
        type Change = fn(&mut picket_api::edge_config::LookupSettings);
        let refused = |change: Change| -> Vec<String> {
            let mut p = LookupProviderDef {
                id: "lp".into(),
                name: "lp".into(),
                module: "http_json".into(),
                config: serde_json::json!({
                    "url": "https://lookup.example/{domain}",
                    "verdict": {"path": "$.risk_score", "block_if": ">= 7.0"},
                }),
                cache_generation: "0123456789abcdef".into(),
                ..Default::default()
            };
            p.settings.scope.exclude_bundles.clear();
            change(&mut p.settings);
            let mut m = Model::default();
            m.lookup_providers.insert("lp".into(), p);
            let mut o = Out(Vec::new());
            provider_rules(&m, &mut o);
            let errors = o.0.into_iter().filter(|i| i.severity == Severity::Error);
            errors.map(|i| i.field.unwrap_or(i.code)).collect()
        };
        let good: [Change; 11] = [
            |_| {},
            |s| (s.before_answer_timeout_ms, s.after_answer_timeout_ms) = (1, 1),
            |s| (s.before_answer_timeout_ms, s.after_answer_timeout_ms) = (10_000, 120_000),
            |s| s.after_answer_max_attempts = 1,
            |s| s.after_answer_max_attempts = 50,
            |s| {
                let c = &mut s.cache;
                (c.block_ttl_s, c.clean_ttl_s) = (30 * 86_400, 30 * 86_400);
                (c.unknown_ttl_s, c.error_ttl_s) = (30 * 86_400, 30 * 86_400);
                c.max_mib = picket_lookup::client::MAX_RAM_MIB;
            },
            |s| {
                s.cache.max_mib = 1;
                (s.limits.max_inflight, s.limits.rps, s.limits.burst) = (1, 1, 1);
                (s.breaker.failures, s.breaker.open_s, s.breaker.half_open) = (1, 1, 1);
            },
            |s| s.limits.max_inflight = picket_lookup::client::MAX_INFLIGHT_CAP,
            |s| {
                s.recheck.after = vec![DurationStr::secs(1), DurationStr::secs(30 * 86_400)];
                s.recheck.jitter = DurationStr::secs(86_400);
            },
            |s| s.recheck.after = vec![DurationStr::secs(1); 16],
            // Nothing is kept or asked again.
            |s| {
                let c = &mut s.cache;
                (c.block_ttl_s, c.clean_ttl_s, c.unknown_ttl_s, c.error_ttl_s) = (0, 0, 0, 0);
                (s.recheck.after, s.recheck.jitter) = (vec![], DurationStr::secs(0));
            },
        ];
        for (i, change) in good.into_iter().enumerate() {
            assert_eq!(refused(change), Vec::<String>::new(), "{i}");
        }
        let bad: [(&str, Change); 23] = [
            ("timeouts", |s| s.before_answer_timeout_ms = 0),
            ("timeouts", |s| s.before_answer_timeout_ms = 10_001),
            ("timeouts", |s| s.after_answer_timeout_ms = 120_001),
            ("cache", |s| s.cache.block_ttl_s = 30 * 86_400 + 1),
            ("cache", |s| s.cache.clean_ttl_s = 30 * 86_400 + 1),
            ("cache", |s| s.cache.unknown_ttl_s = 30 * 86_400 + 1),
            ("cache", |s| s.cache.error_ttl_s = 30 * 86_400 + 1),
            ("cache.max_mib", |s| s.cache.max_mib = 0),
            ("cache.max_mib", |s| {
                s.cache.max_mib = picket_lookup::client::MAX_RAM_MIB + 1;
            }),
            ("limits", |s| s.limits.max_inflight = 0),
            ("limits", |s| s.limits.rps = 0),
            ("limits", |s| s.limits.burst = 0),
            ("limits", |s| {
                s.limits.max_inflight = picket_lookup::client::MAX_INFLIGHT_CAP + 1;
            }),
            ("breaker", |s| s.breaker.failures = 0),
            ("breaker", |s| s.breaker.open_s = 0),
            ("breaker", |s| s.breaker.half_open = 0),
            ("after_answer_max_attempts", |s| s.after_answer_max_attempts = 0),
            ("after_answer_max_attempts", |s| s.after_answer_max_attempts = 51),
            ("recheck", |s| s.recheck.after = vec![DurationStr::secs(1); 17]),
            ("recheck", |s| s.recheck.after = vec![DurationStr::secs(0)]),
            ("recheck", |s| {
                s.recheck.after = vec![DurationStr::secs(30 * 86_400 + 1)];
            }),
            ("recheck", |s| s.recheck.jitter = DurationStr::secs(86_401)),
            ("timeouts", |s| s.after_answer_timeout_ms = 0),
        ];
        for (field, change) in bad {
            assert_eq!(refused(change), [field]);
        }
    }

    #[test]
    fn registrable_domains_follow_the_full_list() {
        // Suffixes outside any short built-in list (core.md §9 groups alerts by them).
        assert_eq!(
            registrable_domain("a.shop.com.ng").as_deref(),
            Some("shop.com.ng")
        );
        assert_eq!(registrable_domain("x.y.gov.in").as_deref(), Some("y.gov.in"));
        assert_eq!(
            registrable_domain("blog.blogspot.com").as_deref(),
            Some("blog.blogspot.com")
        );
        // A public suffix has no registrable domain.
        assert_eq!(registrable_domain("co.uk"), None);
        assert_eq!(registrable_domain("com"), None);
    }

    #[test]
    fn registrable_domains() {
        assert_eq!(registrable_domain("dns.quad9.net").unwrap(), "quad9.net");
        assert_eq!(registrable_domain("dns10.quad9.net").unwrap(), "quad9.net");
        assert_eq!(registrable_domain("one.one.one.one").unwrap(), "one.one");
        assert_eq!(
            registrable_domain("cloudflare-dns.com").unwrap(),
            "cloudflare-dns.com"
        );
        assert_eq!(registrable_domain("dns.example.co.uk").unwrap(), "example.co.uk");
        assert_eq!(registrable_domain("dns.google").unwrap(), "dns.google");
    }

    /// `update_gates.reject_drop_ratio` is null (off) or in (0, 1]: 0 would reject every run.
    #[test]
    fn reject_drop_ratio_range() {
        let mut m = Model::default();
        let issues = |m: &Model| {
            validate(m, Timestamp::now())
                .into_iter()
                .filter(|i| i.field.as_deref() == Some("update_gates.reject_drop_ratio"))
                .count()
        };
        for (v, refused) in [
            (None, false),
            (Some(0.99), false),
            (Some(1.0), false),
            (Some(0.0), true),
            (Some(-0.5), true),
            (Some(1.5), true),
            (Some(f64::NAN), true),
        ] {
            let mut feed = FeedDef {
                id: "f".into(),
                name: "f".into(),
                ..Default::default()
            };
            feed.update_gates.reject_drop_ratio = v;
            m.feeds.insert("f".into(), feed);
            assert_eq!(issues(&m), usize::from(refused), "{v:?}");
        }
    }

    /// `limits.max_rrset_records` is 0 (no limit) or up to picket-wire's section bound.
    #[test]
    fn max_rrset_records_range() {
        let mut m = Model::default();
        let issues = |m: &Model| {
            validate(m, Timestamp::now())
                .into_iter()
                .filter(|i| i.field.as_deref() == Some("limits") && i.message.contains("max_rrset_records"))
                .count()
        };
        for (v, refused) in [(0, false), (1, false), (256, false), (1024, false), (1025, true)] {
            let mut edge = EdgeDef {
                id: "e1".into(),
                name: "e1".into(),
                ..Default::default()
            };
            edge.settings.limits.max_rrset_records = v;
            m.edges.insert("e1".into(), edge);
            assert_eq!(issues(&m), usize::from(refused), "{v}");
        }
    }

    #[test]
    fn ids() {
        assert!(is_profile_id("kids"));
        assert!(is_profile_id("a-1"));
        assert!(!is_profile_id("kids-all"));
        assert!(!is_profile_id("none"));
        assert!(!is_profile_id("Kids"));
        assert!(!is_profile_id("a_b"));
        assert!(!is_profile_id("-a"));
        assert!(is_slug("cf-dot"));
        assert!(!is_slug("Cf"));
        assert!(!is_slug(""));
        assert!(is_zone_name("_tcp.example"));
        assert!(is_zone_name("1.168.192.in-addr.arpa"));
    }

    #[test]
    fn profile_dns_name_syntax_and_uniqueness() {
        let mut m = Model::default();
        m.upstream_groups.insert(
            "cloudflare".into(),
            UpstreamGroupDef {
                id: "cloudflare".into(),
                name: "Cloudflare".into(),
                upstreams: vec!["u".into()],
                ..Default::default()
            },
        );
        m.upstreams.insert(
            "u".into(),
            UpstreamDef {
                id: "u".into(),
                name: "u".into(),
                protocol: UpstreamProtocol::Udp,
                ip: "192.0.2.53".parse().unwrap(),
                port: 53,
                ..Default::default()
            },
        );
        let mk = |id: &str, dns_name: &str| {
            let mut p = ProfileDef {
                id: id.into(),
                name: id.into(),
                ..Default::default()
            };
            p.edge.dns_name = dns_name.into();
            p
        };
        let dns_codes = |m: &Model| -> Vec<String> {
            validate(m, Timestamp::now())
                .into_iter()
                .filter(|i| i.entity == "profile" && i.field.as_deref() == Some("dns_name"))
                .map(|i| i.code)
                .collect()
        };
        // Valid custom DNS name, including `-all` which only profile IDs reserve.
        m.profiles.insert("kids".into(), mk("kids", "kids-all"));
        assert_eq!(dns_codes(&m), Vec::<String>::new());
        // Invalid labels are refused.
        for bad in ["", "Kids", "-kids", "kids-", "a_b", "a.b", &"a".repeat(64)] {
            m.profiles.insert("kids".into(), mk("kids", bad));
            assert_eq!(dns_codes(&m), vec!["bad_dns_name"], "{bad:?}");
        }
        // Duplicate DNS names across profiles report an error on every colliding profile.
        m.profiles.insert("kids".into(), mk("kids", "shared"));
        m.profiles.insert("adults".into(), mk("adults", "shared"));
        let dup_ids: Vec<String> = validate(&m, Timestamp::now())
            .into_iter()
            .filter(|i| i.entity == "profile" && i.code == "duplicate_dns_name")
            .map(|i| i.id)
            .collect();
        assert_eq!(dup_ids, vec!["adults", "kids"]);
        // A bad profile id with matching defaulted dns_name does not add a duplicate bad_dns_name.
        m.profiles.insert("Bad_Id".into(), mk("Bad_Id", "Bad_Id"));
        assert!(
            !validate(&m, Timestamp::now())
                .into_iter()
                .any(|i| i.entity == "profile" && i.id == "Bad_Id" && i.code == "bad_dns_name")
        );
        m.profiles.remove("Bad_Id");
        // Distinct DNS names succeed even when one takes another's internal id.
        m.profiles.insert("kids".into(), mk("kids", "children"));
        m.profiles.insert("adults".into(), mk("adults", "kids"));
        assert_eq!(dns_codes(&m), Vec::<String>::new());
    }
}
