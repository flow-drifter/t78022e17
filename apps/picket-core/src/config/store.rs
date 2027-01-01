//! Reading and writing the configuration in `core.db`, and applying changes.
//!
//! A change runs entirely inside one writer transaction: load the model, apply the change in
//! memory, validate the whole model, refuse if the change introduces an error, write the
//! entity's rows, journal a redacted diff (core.md §2, storage.md §3). How each entity kind is
//! changed is [`super::change`]'s; this module holds the rows.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Context, Result};
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

use super::journal;
use super::model::*;
use super::secrets::{self, SecretsKey};
use super::system;
use super::unreadable;
use super::validate::{self, Issue};
use crate::error::{CoreError, CoreResult};
use crate::settings;

// ---------------------------------------------------------------------------------------------
// Helpers

fn json<T: DeserializeOwned + Default>(what: &str, s: Option<String>) -> T {
    match s {
        None => T::default(),
        Some(s) => serde_json::from_str(&s).unwrap_or_else(|e| {
            tracing::warn!(what, error = %e, "unreadable stored JSON; using the default");
            unreadable::note(what);
            T::default()
        }),
    }
}

pub(super) fn enum_str<T: Serialize>(v: &T) -> String {
    match serde_json::to_value(v) {
        Ok(Value::String(s)) => s,
        _ => String::new(),
    }
}

pub(super) fn parse_enum<T: DeserializeOwned + Default>(s: &str) -> T {
    serde_json::from_value(Value::String(s.to_string())).unwrap_or_else(|_| {
        let name = std::any::type_name::<T>();
        unreadable::note(name.rsplit("::").next().unwrap_or(name));
        T::default()
    })
}

/// A stored number, or `default` for one that `T` can't hold.
fn number<T: TryFrom<i64>>(what: &str, n: i64, default: T) -> T {
    T::try_from(n).unwrap_or_else(|_| {
        unreadable::note(what);
        default
    })
}

/// A nullable JSON column: `None` for NULL, JSON null or text that isn't a `T`.
fn opt_json<T: DeserializeOwned>(what: &str, s: Option<String>) -> Option<T> {
    let s = s?;
    let r = serde_json::from_str::<Option<T>>(&s);
    if r.is_err() {
        unreadable::note(what);
    }
    r.ok().flatten()
}

/// A stored intent: `None` for SQL NULL; text that doesn't parse is kept as a JSON string, so it
/// never resolves (the row keeps its last definition) and is never rewritten as something else.
fn intent_json(s: Option<String>) -> Option<Value> {
    let s = s?;
    match serde_json::from_str::<Value>(&s) {
        Ok(Value::Null) => None,
        Ok(v) => Some(v),
        Err(e) => {
            tracing::warn!(error = %e, "a stored intent can't be read; keeping the last definition");
            Some(Value::String(s))
        }
    }
}

/// A profile's or an edge's `intent_json` (#71): an object is its intent. SQL NULL is none, and
/// the definition counts every field it holds as set (`stored_of`). Anything else (JSON `null`,
/// an array, a scalar, text that doesn't parse) is unreadable: kept as its own text, as a `Value::String`, so
/// the entity runs with its last definition, the row keeps it, and no view or write starts from
/// it until a save sets a whole intent.
fn object_intent(s: Option<String>) -> Option<Value> {
    let s = s?;
    match serde_json::from_str::<Value>(&s) {
        Ok(v) if v.is_object() => Some(v),
        Ok(_) => {
            tracing::warn!("a stored intent isn't an object; keeping the last definition");
            Some(Value::String(s))
        }
        Err(e) => {
            tracing::warn!(error = %e, "a stored intent can't be read; keeping the last definition");
            Some(Value::String(s))
        }
    }
}

fn to_json<T: Serialize>(v: &T) -> Result<String> {
    Ok(serde_json::to_string(v)?)
}

// ---------------------------------------------------------------------------------------------
// Loading

/// Whether the edge id is registered, without loading its settings.
pub(crate) fn edge_exists(conn: &Connection, edge: &str) -> rusqlite::Result<bool> {
    Ok(conn
        .query_row("SELECT 1 FROM edges WHERE id = ?1", [edge], |_| Ok(()))
        .optional()?
        .is_some())
}

/// Loads the whole model (settings included).
pub fn load_model(conn: &Connection) -> Result<Model> {
    load_parts(conn, None)
}

/// Loads the settings and one kind's entities only (listing and reading one collection needn't
/// materialise the whole model; README §2, Bounded).
pub fn load_kind(conn: &Connection, kind: EntityKind) -> Result<Model> {
    load_parts(conn, Some(kind))
}

/// One feed's definition as [`load_selected`] resolves it (its live defaults, `feed_live`), read
/// by its id alone: for a caller that needs only that feed (a write of a manual feed's file).
pub fn load_feed(conn: &Connection, id: &str) -> Result<Option<FeedDef>> {
    let f = conn
        .query_row(
            &format!("SELECT {FEED_COLUMNS} FROM feeds WHERE id = ?1"),
            [id],
            feed_row,
        )
        .optional()?;
    Ok(f.map(super::feed_live::refreshed_feed))
}

/// The `feeds` columns [`feed_row`] reads.
const FEED_COLUMNS: &str = "id, name, category, enabled, provider_id, file, format, format_options_json,
    modes_json, rule_policy_json, update_gates_json, intent_json, picket";

/// A feed as its `feeds` row stores it ([`FEED_COLUMNS`]), before its live defaults.
fn feed_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<FeedDef> {
    let id: String = r.get(0)?;
    let picket = r.get::<_, i64>(12)? != 0;
    Ok(FeedDef {
        // A provider's feed can have an id from before it was Picket's.
        system: picket
            || system::is_system(EntityKind::Feed, &id) && r.get::<_, Option<String>>(4)?.is_none(),
        picket,
        id,
        name: r.get(1)?,
        category: parse_enum(&r.get::<_, String>(2)?),
        enabled: r.get::<_, i64>(3)? != 0,
        provider: r.get(4)?,
        file: r.get(5)?,
        format: parse_enum(&r.get::<_, String>(6)?),
        format_options: json("feed format_options", r.get(7)?),
        modes: json("feed modes", r.get(8)?),
        rule_policy: json("feed rule_policy", r.get(9)?),
        update_gates: json("feed update_gates", r.get(10)?),
        stored: intent_json(r.get(11)?),
    })
}

pub fn load_selected(
    conn: &Connection,
    only: Option<EntityKind>,
    modules: &crate::modules::Catalogues,
) -> Result<Model> {
    let mut m = load_parts(conn, only)?;
    m.modules = modules.clone();
    // Live defaults (#12): each lookup provider resolved again from its intent, with this
    // release's code defaults and presets.
    let providers = std::mem::take(&mut m.lookup_providers);
    m.lookup_providers = providers
        .into_iter()
        .map(|(id, p)| {
            let p = super::live::refreshed(modules, p);
            unreadable::of("lookup provider", &id);
            (id, p)
        })
        .collect();
    // Feed providers and feeds (#70, `feed_live`), the same way.
    refresh_feeds(&mut m, modules);
    Ok(m)
}

/// Each feed provider and feed of `m` resolved again from its intent (`feed_live`).
fn refresh_feeds(m: &mut Model, modules: &crate::modules::Catalogues) {
    let providers = std::mem::take(&mut m.feed_providers);
    m.feed_providers = providers
        .into_iter()
        .map(|(id, p)| {
            let p = super::feed_live::refreshed_provider(modules, p);
            unreadable::of("feed provider", &id);
            (id, p)
        })
        .collect();
    let feeds = std::mem::take(&mut m.feeds);
    m.feeds = feeds
        .into_iter()
        .map(|(id, f)| {
            let f = super::feed_live::refreshed_feed(f);
            unreadable::of("feed", &id);
            (id, f)
        })
        .collect();
}

/// Writes each lookup provider's effective definition into its typed columns where it no longer
/// matches what they hold (#12): a release with other defaults or presets changes the
/// definitions of providers that inherit them, and SQL readers of those columns (verdict
/// retention's `cache_json`) see the change too. Run at start, before the runtime reads them.
/// Returns the providers whose definition changed.
pub fn refresh_effective(
    tx: &Transaction<'_>,
    at: jiff::Timestamp,
    modules: &crate::modules::Catalogues,
) -> Result<Vec<String>> {
    let raw = load_parts(tx, Some(EntityKind::LookupProvider))?;
    let mut changed = Vec::new();
    for (id, p) in raw.lookup_providers {
        let now = super::live::refreshed(modules, p.clone());
        if now != p {
            write_provider(tx, modules, &now)?;
            changed.push(id);
        }
    }
    // Upstreams and groups (#12, `net_live`): `load_parts` resolves them from their intents;
    // their rows are brought in line here.
    // A row whose intent can't be read keeps its text: it isn't rewritten.
    let unreadable = |s: &Option<Value>| matches!(s, Some(Value::String(_)));
    let m = load_parts(tx, Some(EntityKind::Upstream))?;
    for u in m
        .upstreams
        .values()
        .filter(|u| u.owner.is_none() && !unreadable(&u.stored))
    {
        write_upstream(tx, u)?;
    }
    for g in m.upstream_groups.values().filter(|g| !unreadable(&g.stored)) {
        write_group(tx, g)?;
    }
    // Profiles and edges (#71, `profile_live`, `edge_live`), the same way: a row whose effective
    // definition or intent differs from what it holds (a release's new default, a row with no
    // recorded intent) is written; the others are left as they are.
    let m = load_parts(tx, Some(EntityKind::Profile))?;
    let mut held = tx.prepare("SELECT body_json, intent_json FROM profiles WHERE id = ?1")?;
    for p in m.profiles.values().filter(|p| !unreadable(&p.stored)) {
        let now = profile_row(p)?;
        let was: Option<(String, Option<String>)> = held
            .query_row([&p.id], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()?;
        if was.as_ref() != Some(&(now.0.clone(), Some(now.1.clone()))) {
            write_profile(tx, p)?;
            // Another company may see the profile's queries now: its history says so.
            let held = was.and_then(|(body, _)| serde_json::from_str::<Value>(&body).ok());
            let held = held.map_or(Value::Null, |b| b["upstream_group"].clone());
            if held != p.edge.upstream_group.as_str() {
                let mut diff = journal::diff(
                    Some(&serde_json::json!({"upstream_group": held})),
                    Some(&serde_json::json!({"upstream_group": p.edge.upstream_group})),
                );
                diff["release"] = Value::from(picket_api::release_version());
                journal::record(tx, at, None, "release", EntityKind::Profile, &p.id, &diff)?;
            }
        }
    }
    let m = load_parts(tx, Some(EntityKind::Edge))?;
    let mut held = tx.prepare("SELECT settings_json, intent_json FROM edges WHERE id = ?1")?;
    for e in m.edges.values().filter(|e| !unreadable(&e.stored)) {
        let now = (
            to_json(&e.settings)?,
            intent_text(&e.stored, || super::edge_live::stored_of(e))?,
        );
        let was: Option<(String, Option<String>)> = held
            .query_row([&e.id], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()?;
        if was.as_ref() != Some(&(now.0.clone(), Some(now.1.clone()))) {
            write_edge(tx, e)?;
        }
    }
    Ok(changed)
}

/// What [`refresh_feeds_effective`] changed at a start.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FeedsRefreshed {
    pub providers: Vec<String>,
    pub feeds: Vec<String>,
}

/// Brings each feed provider's and feed's rows in line with its intent as this release resolves
/// it (#70, `feed_live`), with the effects of an edit: a feed provider whose source changed
/// gets new source generations and its scheduling state starts over, one whose trigger changed
/// has its schedule derived again, and its selection is applied again (so a waiting preset
/// install stops when its source changed, as for an edit); a feed whose parsing changed
/// re-ingests and one whose gates changed judges its waiting run again, from the rows, when the
/// feeds runtime loads them. Run at start, before the runtime reads them. Rows whose intent
/// can't be read or doesn't resolve keep their definition.
pub fn refresh_feeds_effective(
    tx: &Transaction<'_>,
    now: jiff::Timestamp,
    modules: &crate::modules::Catalogues,
) -> Result<FeedsRefreshed> {
    // Feeds come with their providers.
    let mut before = load_parts(tx, Some(EntityKind::Feed))?;
    before.modules = modules.clone();
    let mut after = before.clone();
    refresh_feeds(&mut after, modules);
    let mut out = FeedsRefreshed::default();
    // What a definition runs with, without its intent: a row adopted with no recorded intent
    // gets one written, and is no change of its own.
    let feed_of = |f: &FeedDef| FeedDef {
        stored: None,
        ..f.clone()
    };
    let provider_of = |p: &FeedProviderDef| FeedProviderDef {
        stored: None,
        ..p.clone()
    };
    for (id, f) in &after.feeds {
        let Some(old) = before.feeds.get(id) else { continue };
        if feed_of(old) != feed_of(f) {
            out.feeds.push(id.clone());
        }
        if old != f {
            write_feed(tx, f)?;
        }
    }
    let mut sources = Vec::new();
    for (id, p) in &after.feed_providers {
        let Some(old) = before.feed_providers.get(id) else {
            continue;
        };
        if provider_of(old) == provider_of(p) {
            if old != p {
                write_feed_provider(tx, modules, p)?;
            }
            continue;
        }
        // Its row, a new source generation, the scheduling state, as an edit's.
        super::change::persist_feed_provider(tx, now, &before, &after, id)?;
        out.providers.push(id.clone());
        if old.module != p.module || old.config != p.config {
            sources.push(id.clone());
        }
    }
    // A waiting preset install whose source changed stops, as an edit's save stops it. Nothing
    // else of the selection moves: `files` and `exclude` are the provider's own and never change
    // here, so no feed is created or deleted at start.
    for id in &sources {
        crate::feeds::presets::complete_in(tx, now, id, modules)?;
    }
    Ok(out)
}

fn load_parts(conn: &Connection, only: Option<EntityKind>) -> Result<Model> {
    // Feeds come with their providers (the feeds runtime and the feed pages need both).
    // Upstreams come with their groups: a group preset's members are built from the group
    // (`net_live::add_owned`).
    let want = |k: EntityKind| {
        only.is_none_or(|o| {
            o == k
                || (o == EntityKind::Feed && k == EntityKind::FeedProvider)
                || (o == EntityKind::Feed && k == EntityKind::SqsQueue)
                || (o == EntityKind::Upstream && k == EntityKind::UpstreamGroup)
        })
    };
    let mut m = Model {
        settings: settings::load(conn)?,
        ..Model::default()
    };
    // Before an object's row is read, which what was noted so far would be put down to.
    unreadable::of("Core's", "settings");

    if want(EntityKind::Edge) {
        let mut st =
            conn.prepare("SELECT id, name, key_sha256, settings_json, created_at, intent_json FROM edges")?;
        let rows = st.query_map([], |r| {
            Ok(EdgeDef {
                id: r.get(0)?,
                name: r.get(1)?,
                key: r.get(2)?,
                settings: json("edge settings", r.get(3)?),
                created_at: r.get(4)?,
                stored: object_intent(r.get(5)?),
            })
        })?;
        for e in rows {
            // Live defaults (#71): resolved again from its intent with this release's defaults.
            // The log retention is core's, as every edge's config has it.
            let mut e = super::edge_live::refreshed(e?);
            unreadable::of("edge", &e.id);
            e.settings.logging.retention_h = crate::edges::render::log_retention_h(&m.settings);
            m.edges.insert(e.id.clone(), e);
        }
    }

    if want(EntityKind::Profile) {
        let mut st =
            conn.prepare("SELECT id, name, dns_name, system, body_json, intent_json FROM profiles")?;
        let rows = st.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, Option<String>>(5)?,
            ))
        })?;
        for row in rows {
            let (id, name, dns_name, system, body, intent) = row?;
            let mut p: ProfileDef = json("profile body", Some(body));
            p.id = id;
            p.name = name;
            p.edge.dns_name = dns_name;
            p.system = system != 0;
            p.stored = object_intent(intent);
            // Live defaults (#71): resolved again from its intent with this release's defaults.
            let p = super::profile_live::refreshed(p);
            unreadable::of("profile", &p.id);
            m.profiles.insert(p.id.clone(), p);
        }
    }

    if want(EntityKind::Upstream) {
        let mut st = conn.prepare(
            "SELECT id, name, protocol, ip, port, tls_host, path, trust_store_id, operator, preset_json, intent_json, block_page_ips_json FROM upstreams",
        )?;
        let rows = st.query_map([], |r| {
            Ok(UpstreamDef {
                proxy: DirectConnection,
                id: r.get(0)?,
                name: r.get(1)?,
                protocol: parse_enum(&r.get::<_, String>(2)?),
                ip: r.get::<_, String>(3)?.parse().unwrap_or_else(|_| {
                    unreadable::note("upstream address");
                    std::net::IpAddr::from([0, 0, 0, 0])
                }),
                port: number("upstream port", r.get(4)?, 0),
                tls_host: r.get(5)?,
                path: r.get(6)?,
                trust_store: r.get(7)?,
                operator: r.get(8)?,
                preset: opt_json("upstream preset", r.get(9)?),
                owner: None,
                stored: intent_json(r.get(10)?),
                block_page_ips: opt_json("upstream block page addresses", r.get(11)?).unwrap_or_default(),
            })
        })?;
        for u in rows {
            // Live defaults (#12): resolved again from its intent with this release's presets.
            let u = super::net_live::refreshed_upstream(u?);
            unreadable::of("upstream", &u.id);
            m.upstreams.insert(u.id.clone(), u);
        }
    }

    if want(EntityKind::Proxy) {
        let mut st = conn.prepare("SELECT body_json FROM proxies")?;
        for row in st.query_map([], |r| r.get::<_, String>(0))? {
            let p: ProxyDef = serde_json::from_str(&row?)?;
            m.proxies.insert(p.id.clone(), p);
        }
    }
    if want(EntityKind::SqsQueue) {
        let mut st = conn.prepare(
            "SELECT id, name, queue_url, access_key_id, secret_access_key, proxy_id FROM sqs_queues",
        )?;
        let rows = st.query_map([], |r| {
            Ok(SqsQueueDef {
                id: r.get(0)?,
                name: r.get(1)?,
                queue_url: r.get(2)?,
                access_key_id: r.get(3)?,
                secret_access_key: r.get(4)?,
                proxy: r.get(5)?,
            })
        })?;
        for q in rows {
            let q = q?;
            m.sqs_queues.insert(q.id.clone(), q);
        }
    }
    if want(EntityKind::TrustStore) {
        let mut st = conn.prepare("SELECT id, name, pem, mozilla_roots FROM trust_stores")?;
        let rows = st.query_map([], |r| {
            Ok(TrustStoreDef {
                id: r.get(0)?,
                name: r.get(1)?,
                pem: r.get(2)?,
                mozilla_roots: r.get::<_, i64>(3)? != 0,
                certificates: vec![],
            })
        })?;
        for t in rows {
            let t = t?;
            m.trust_stores.insert(t.id.clone(), t);
        }
    }
    if want(EntityKind::UpstreamGroup) {
        let mut st =
            conn.prepare("SELECT id, name, strategy, optimistic, members_json, preset_json, exclude_json, intent_json, owned_json, proxy_id FROM upstream_groups")?;
        let rows = st.query_map([], |r| {
            let id: String = r.get(0)?;
            let system = super::system::is_system(EntityKind::UpstreamGroup, &id);
            Ok(UpstreamGroupDef {
                proxy: r.get(9)?,
                id,
                name: r.get(1)?,
                strategy: parse_enum(&r.get::<_, String>(2)?),
                optimistic: r.get::<_, i64>(3)? != 0,
                upstreams: json("group members", r.get(4)?),
                preset: opt_json("group preset", r.get(5)?),
                exclude: opt_json("group exclude", r.get(6)?).unwrap_or_default(),
                members: vec![],
                system,
                stored: intent_json(r.get(7)?),
                owned_last: opt_json("group owned members", r.get(8)?).unwrap_or_default(),
            })
        })?;
        for g in rows {
            let g = super::net_live::refreshed_group(g?);
            unreadable::of("upstream group", &g.id);
            m.upstream_groups.insert(g.id.clone(), g);
        }
        if want(EntityKind::Upstream) {
            super::net_live::add_owned(&mut m);
        }
    }

    if want(EntityKind::ForwardZone) {
        let mut st = conn.prepare("SELECT id, zone, group_id, fallback FROM forward_zones")?;
        let rows = st.query_map([], |r| {
            Ok(ForwardZoneDef {
                id: r.get(0)?,
                zone: r.get(1)?,
                group: r.get(2)?,
                fallback: parse_enum(&r.get::<_, String>(3)?),
            })
        })?;
        for z in rows {
            let z = z?;
            unreadable::of("forward zone", &z.id);
            m.forward_zones.insert(z.id.clone(), z);
        }
    }

    if want(EntityKind::FeedProvider) {
        let mut listings =
            conn.prepare("SELECT provider_id FROM feed_provider_state WHERE listing_json IS NOT NULL")?;
        m.listed_providers = listings
            .query_map([], |row| row.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        let mut st = conn.prepare(
            "SELECT id, name, enabled, system, module, config_json, trigger_json, files_json, exclude_json, proxy_id,
                    trust_store_id, preset_json, intent_json
             FROM feed_providers",
        )?;
        let rows = st.query_map([], |r| {
            let id: String = r.get(0)?;
            Ok(FeedProviderDef {
                system: r.get::<_, i64>(3)? != 0 || system::is_system(EntityKind::FeedProvider, &id),
                id,
                name: r.get(1)?,
                enabled: r.get::<_, i64>(2)? != 0,
                module: r.get(4)?,
                config: json("feed provider config", r.get(5)?),
                trigger: json("feed provider trigger", r.get(6)?),
                files: json("feed provider files", r.get(7)?),
                exclude: json("feed provider exclude", r.get(8)?),
                proxy: r.get(9)?,
                trust_store: r.get(10)?,
                preset: opt_json("feed provider preset", r.get(11)?),
                // SQL NULL: a row written without an intent (adopted); text that doesn't read is
                // kept as it is, so the provider keeps its definition (`intent_json`).
                stored: intent_json(r.get(12)?),
            })
        })?;
        for p in rows {
            let p = p?;
            unreadable::of("feed provider", &p.id);
            m.feed_providers.insert(p.id.clone(), p);
        }
    }

    if want(EntityKind::Feed) {
        let mut st = conn.prepare(&format!("SELECT {FEED_COLUMNS} FROM feeds"))?;
        let rows = st.query_map([], feed_row)?;
        for f in rows {
            let f = f?;
            unreadable::of("feed", &f.id);
            m.feeds.insert(f.id.clone(), f);
        }
    }

    if want(EntityKind::Bundle) {
        let mut feeds: BTreeMap<String, Vec<BundleFeed>> = BTreeMap::new();
        let mut st = conn.prepare(
            "SELECT bundle_id, feed_id, rule_types_json, tier, picket FROM bundle_feeds ORDER BY bundle_id, position, feed_id",
        )?;
        let mut picket: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for row in st.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Option<String>>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, i64>(4)? != 0,
            ))
        })? {
            let (b, f, rt, tier, by_picket) = row?;
            if by_picket {
                picket.entry(b.clone()).or_default().push(f.clone());
            }
            let rule_types = opt_json("rule types", rt);
            let tier = match tier.as_str() {
                "cold" => Some(Tier::Cold),
                "auto" => Some(Tier::Auto),
                "hot" => None, // the default
                _ => {
                    unreadable::note("tier");
                    None
                }
            };
            unreadable::of("bundle", &b);
            feeds.entry(b).or_default().push(BundleFeed {
                feed: f,
                rule_types,
                tier,
            });
        }
        let mut off: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut st = conn.prepare(
            "SELECT owner_id, entry_id FROM picket_off WHERE owner_kind = 'bundle' ORDER BY owner_id, entry_id",
        )?;
        for row in st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))? {
            let (b, f) = row?;
            off.entry(b).or_default().push(f);
        }
        let mut st = conn.prepare(
            r#"SELECT id, name, system, "purpose", max_shard_keys, hot_max_mib, description, trial_profile, trial_start_revision, pattern_budget_mib, ignore_set, ignore_bundle FROM bundles"#,
        )?;
        let rows = st.query_map([], |r| {
            Ok(BundleDef {
                id: r.get(0)?,
                name: r.get(1)?,
                system: r.get::<_, i64>(2)? != 0,
                purpose: parse_enum(&r.get::<_, String>(3)?),
                max_shard_keys: number("bundle shard size", r.get(4)?, 0),
                hot_max_mib: r.get::<_, Option<i64>>(5)?.and_then(|v| {
                    let limit = u32::try_from(v).ok();
                    if limit.is_none() {
                        unreadable::note("bundle memory limit");
                    }
                    limit
                }),
                description: r.get(6)?,
                trial_profile: r.get(7)?,
                trial_start_revision: r.get(8)?,
                pattern_budget_mib: r.get(9)?,
                ignore: match r.get::<_, i64>(10)? {
                    0 => None,
                    _ => Some(IgnoreChoice { bundle: r.get(11)? }),
                },
                revision: None,
                feeds: vec![],
                picket: vec![],
                picket_off: vec![],
            })
        })?;
        for b in rows {
            let mut b = b?;
            unreadable::of("bundle", &b.id);
            b.feeds = feeds.remove(&b.id).unwrap_or_default();
            b.picket = picket.remove(&b.id).unwrap_or_default();
            b.picket_off = off.remove(&b.id).unwrap_or_default();
            m.bundles.insert(b.id.clone(), b);
        }
    }

    if want(EntityKind::LookupProvider) {
        let mut st = conn.prepare(
            "SELECT id, name, module, config_json, before_answer_timeout_ms, after_answer_timeout_ms, fail_mode, retries,
                    recheck_json, scope_json, cache_json, limits_json, breaker_json, after_answer_max_attempts,
                    category, cache_generation, preset_json, last_self_test_json, intent_json, trust_store_id,
                    proxy_id, dns_group_id
             FROM lookup_providers",
        )?;
        let rows = st.query_map([], |r| {
            let mut settings = picket_api::edge_config::LookupSettings {
                before_answer_timeout_ms: number("provider timeout", r.get(4)?, 150),
                after_answer_timeout_ms: number("provider timeout", r.get(5)?, 10_000),
                fail_mode: parse_enum(&r.get::<_, String>(6)?),
                retries: r.get::<_, i64>(7)? != 0,
                ..Default::default()
            };
            settings.recheck = json("provider recheck", r.get(8)?);
            settings.scope = json("provider scope", r.get(9)?);
            settings.cache = json("provider cache", r.get(10)?);
            settings.limits = json("provider limits", r.get(11)?);
            settings.breaker = json("provider breaker", r.get(12)?);
            settings.after_answer_max_attempts = number("provider attempts", r.get(13)?, 5);
            Ok(LookupProviderDef {
                proxy: r.get(20)?,
                dns_group: r.get(21)?,
                trust_store: r.get(19)?,
                id: r.get(0)?,
                name: r.get(1)?,
                module: r.get(2)?,
                config: json("provider config", r.get(3)?),
                settings,
                category: parse_enum(&r.get::<_, String>(14)?),
                cache_generation: r.get(15)?,
                preset: opt_json("provider preset", r.get(16)?),
                last_self_test: r
                    .get::<_, Option<String>>(17)?
                    .and_then(|s| serde_json::from_str(&s).ok()),
                // SQL NULL: a row written without an intent (adopted). Text that doesn't read is
                // kept as it is (a string, which never resolves), so the provider keeps its
                // definition and nothing overwrites the intent with adopted overrides.
                stored: r.get::<_, Option<String>>(18)?.map(|s| {
                    serde_json::from_str(&s).unwrap_or_else(|e| {
                        tracing::warn!(error = %e, "a lookup provider's stored intent doesn't read; keeping its last definition");
                        Value::String(s)
                    })
                }),
            })
        })?;
        for p in rows {
            let p = p?;
            unreadable::of("lookup provider", &p.id);
            m.lookup_providers.insert(p.id.clone(), p);
        }
    }

    if want(EntityKind::Secret) {
        let mut st = conn.prepare("SELECT name, display_name, length(value_enc), revision FROM secrets")?;
        let rows = st.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, Option<String>>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, String>(3)?,
            ))
        })?;
        for row in rows {
            let (name, display_name, len, revision) = row?;
            m.secrets.insert(
                name.clone(),
                SecretMeta {
                    name,
                    display_name,
                    has_value: len > 1,
                    revision,
                },
            );
        }
    }
    Ok(m)
}

// ---------------------------------------------------------------------------------------------
// Writing rows (no validation: callers validate first)

/// Writes an edge's row: its effective settings and its intent (#71, `edge_live`). An intent that
/// can't be read is kept as it is, with the last settings. `created_at` is set by the save that
/// creates the edge.
pub fn write_edge(tx: &Transaction<'_>, e: &EdgeDef) -> Result<()> {
    crate::unifi::nat::retain_approvals(tx, e)?;
    tx.execute(
        "INSERT INTO edges(id, name, key_sha256, settings_json, created_at, intent_json) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT(id) DO UPDATE SET name = excluded.name, key_sha256 = excluded.key_sha256,
            settings_json = excluded.settings_json,
            intent_json = excluded.intent_json",
        params![
            e.id,
            e.name,
            e.key,
            to_json(&e.settings)?,
            e.created_at,
            intent_text(&e.stored, || super::edge_live::stored_of(e))?
        ],
    )?;
    Ok(())
}

/// What an `intent_json` column holds: an unreadable intent's own text, else the intent (`of`).
fn intent_text(stored: &Option<Value>, of: impl FnOnce() -> Value) -> Result<String> {
    match stored {
        Some(Value::String(raw)) => Ok(raw.clone()),
        _ => to_json(&of()),
    }
}

/// Writes a profile's row: its effective definition and its intent (#71, `profile_live`).
pub fn write_profile(tx: &Transaction<'_>, p: &ProfileDef) -> Result<()> {
    let (body, intent) = profile_row(p)?;
    tx.execute(
        "INSERT INTO profiles(id, name, dns_name, system, body_json, intent_json) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT(id) DO UPDATE SET name = excluded.name, dns_name = excluded.dns_name,
            body_json = excluded.body_json, intent_json = excluded.intent_json",
        params![p.id, p.name, p.edge.dns_name, p.system as i64, body, intent],
    )?;
    Ok(())
}

/// A profile's `body_json` and `intent_json`, as [`write_profile`] writes them.
fn profile_row(p: &ProfileDef) -> Result<(String, String)> {
    let mut body = serde_json::to_value(p)?;
    if let Value::Object(m) = &mut body {
        m.remove("id");
        m.remove("name");
        m.remove("dns_name");
        m.remove("system");
    }
    Ok((
        serde_json::to_string(&body)?,
        intent_text(&p.stored, || super::profile_live::stored_of(p))?,
    ))
}

/// Writes an upstream's row (its effective definition, preset and intent). A group's owned
/// member is never stored: every read builds it from the group (`net_live`).
pub fn write_upstream(tx: &Transaction<'_>, u: &UpstreamDef) -> Result<()> {
    if u.owner.is_some() {
        return Ok(());
    }
    let operator = u.operator.as_deref().map(super::net_live::normalize_operator);
    tx.execute(
        "INSERT INTO upstreams(id, name, protocol, ip, port, tls_host, path, trust_store_id, operator, preset_json, intent_json, block_page_ips_json)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
         ON CONFLICT(id) DO UPDATE SET name = excluded.name, protocol = excluded.protocol, ip = excluded.ip,
            port = excluded.port, tls_host = excluded.tls_host, path = excluded.path,
            trust_store_id = excluded.trust_store_id, operator = excluded.operator,
            preset_json = excluded.preset_json, intent_json = excluded.intent_json,
            block_page_ips_json = excluded.block_page_ips_json",
        params![
            u.id,
            u.name,
            enum_str(&u.protocol),
            u.ip.to_string(),
            i64::from(u.port),
            u.tls_host,
            u.path,
            u.trust_store,
            operator,
            u.preset.as_ref().map(to_json).transpose()?,
            to_json(&super::net_live::stored_of_upstream(u))?,
            to_json(&u.block_page_ips)?
        ],
    )?;
    Ok(())
}

pub fn write_proxy(tx: &Transaction<'_>, p: &ProxyDef) -> Result<()> {
    tx.execute(
        "INSERT INTO proxies(id, body_json) VALUES (?1, ?2)
         ON CONFLICT(id) DO UPDATE SET body_json = excluded.body_json",
        params![p.id, to_json(p)?],
    )?;
    Ok(())
}

pub fn write_sqs_queue(tx: &Transaction<'_>, q: &SqsQueueDef) -> Result<()> {
    tx.execute(
        "INSERT INTO sqs_queues(id, name, queue_url, access_key_id, secret_access_key, proxy_id)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT(id) DO UPDATE SET name = excluded.name, queue_url = excluded.queue_url,
             access_key_id = excluded.access_key_id, secret_access_key = excluded.secret_access_key,
             proxy_id = excluded.proxy_id",
        params![
            q.id,
            q.name,
            q.queue_url,
            q.access_key_id,
            q.secret_access_key,
            q.proxy
        ],
    )?;
    Ok(())
}

pub fn write_trust_store(tx: &Transaction<'_>, t: &TrustStoreDef) -> Result<()> {
    tx.execute(
        "INSERT INTO trust_stores(id, name, pem, mozilla_roots) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(id) DO UPDATE SET name = excluded.name, pem = excluded.pem,
             mozilla_roots = excluded.mozilla_roots",
        params![t.id, t.name, t.pem, i64::from(t.mozilla_roots)],
    )?;
    Ok(())
}

pub fn write_group(tx: &Transaction<'_>, g: &UpstreamGroupDef) -> Result<()> {
    tx.execute(
        "INSERT INTO upstream_groups(id, name, strategy, optimistic, members_json, preset_json, exclude_json, intent_json, owned_json, proxy_id)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
         ON CONFLICT(id) DO UPDATE SET name = excluded.name, strategy = excluded.strategy,
            optimistic = excluded.optimistic, members_json = excluded.members_json,
            preset_json = excluded.preset_json, exclude_json = excluded.exclude_json, intent_json = excluded.intent_json,
            owned_json = excluded.owned_json, proxy_id = excluded.proxy_id",
        params![
            g.id,
            g.name,
            enum_str(&g.strategy),
            g.optimistic as i64,
            to_json(&g.upstreams)?,
            g.preset.as_ref().map(to_json).transpose()?,
            to_json(&g.exclude)?,
            to_json(&super::net_live::stored_of_group(g))?,
            to_json(&super::net_live::owned(g))?,
            g.proxy
        ],
    )?;
    Ok(())
}

pub fn write_zone(tx: &Transaction<'_>, z: &ForwardZoneDef) -> Result<()> {
    tx.execute(
        "INSERT INTO forward_zones(id, zone, group_id, fallback) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(id) DO UPDATE SET zone = excluded.zone, group_id = excluded.group_id, fallback = excluded.fallback",
        params![z.id, z.zone, z.group, enum_str(&z.fallback)],
    )?;
    Ok(())
}

/// Writes a feed's row. A feed's `provider` and `file` never change: an update keeps the stored
/// ones (validation refuses a change before this).
pub fn write_feed(tx: &Transaction<'_>, f: &FeedDef) -> Result<()> {
    tx.execute(
        "INSERT INTO feeds(id, name, category, enabled, provider_id, file, format, format_options_json,
                           modes_json, rule_policy_json, update_gates_json, intent_json, picket)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
         ON CONFLICT(id) DO UPDATE SET name = excluded.name, category = excluded.category, enabled = excluded.enabled,
            format = excluded.format, format_options_json = excluded.format_options_json,
            modes_json = excluded.modes_json, rule_policy_json = excluded.rule_policy_json,
            update_gates_json = excluded.update_gates_json,
            intent_json = excluded.intent_json",
        params![
            f.id,
            f.name,
            f.category.as_str(),
            f.enabled as i64,
            f.provider,
            f.file,
            enum_str(&f.format),
            to_json(&f.format_options)?,
            to_json(&f.modes)?,
            to_json(&f.rule_policy.resolved(f.is_manual()))?,
            to_json(&f.update_gates)?,
            to_json(&super::feed_live::stored_of_feed(f))?,
            f.picket as i64
        ],
    )?;
    Ok(())
}

pub fn write_feed_provider(
    tx: &Transaction<'_>,
    modules: &crate::modules::Catalogues,
    p: &FeedProviderDef,
) -> Result<()> {
    let (plugin_identity, plugin_answer) = crate::modules::plugins::row_of(modules, p)?;
    // Whether the plugin read the provider last, and from where, counts until the built-in module takes over.
    let waits = modules.downloads.waiting(&p.module).is_some();
    tx.execute(
        "INSERT INTO feed_providers(id, name, enabled, system, module, config_json, trigger_json, files_json, exclude_json, proxy_id,
            trust_store_id, preset_json, intent_json, plugin_identity, plugin_answer_json)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)
         ON CONFLICT(id) DO UPDATE SET name = excluded.name, enabled = excluded.enabled, module = excluded.module,
            config_json = excluded.config_json, trigger_json = excluded.trigger_json, files_json = excluded.files_json,
            exclude_json = excluded.exclude_json, proxy_id = excluded.proxy_id, trust_store_id = excluded.trust_store_id,
            preset_json = excluded.preset_json, intent_json = excluded.intent_json,
            plugin_identity = CASE WHEN module = excluded.module AND (config_json = excluded.config_json OR ?16)
                THEN plugin_identity ELSE excluded.plugin_identity END,
            plugin_answer_json = CASE WHEN module = excluded.module AND (config_json = excluded.config_json OR ?16)
                THEN plugin_answer_json ELSE excluded.plugin_answer_json END",
        params![
            p.id,
            p.name,
            p.enabled as i64,
            p.system as i64,
            p.module,
            to_json(&p.config)?,
            to_json(&p.trigger)?,
            to_json(&p.files)?,
            to_json(&p.exclude)?,
            p.proxy,
            p.trust_store,
            p.preset.as_ref().map(to_json).transpose()?,
            to_json(&super::feed_live::stored_of_provider(p))?,
            plugin_identity,
            plugin_answer,
            waits,
        ],
    )?;
    tx.execute(
        "INSERT INTO feed_provider_state(provider_id) VALUES (?1) ON CONFLICT(provider_id) DO NOTHING",
        [&p.id],
    )?;
    Ok(())
}

pub fn write_bundle(tx: &Transaction<'_>, b: &BundleDef) -> Result<()> {
    tx.execute(
        r#"INSERT INTO bundles(id, name, system, "purpose", max_shard_keys, hot_max_mib, description, trial_profile, trial_start_revision, pattern_budget_mib, ignore_set, ignore_bundle)
           VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
           ON CONFLICT(id) DO UPDATE SET name = excluded.name, "purpose" = excluded."purpose",
              max_shard_keys = excluded.max_shard_keys, hot_max_mib = excluded.hot_max_mib,
              description = excluded.description,
              trial_profile = excluded.trial_profile, pattern_budget_mib = excluded.pattern_budget_mib, trial_start_revision = excluded.trial_start_revision,
              ignore_set = excluded.ignore_set, ignore_bundle = excluded.ignore_bundle"#,
        params![
            b.id,
            b.name,
            b.system as i64,
            b.purpose.as_str(),
            i64::try_from(b.max_shard_keys).unwrap_or(i64::MAX),
            b.hot_max_mib.map(i64::from),
            b.description,
            b.trial_profile,
            b.trial_start_revision,
            b.pattern_budget_mib,
            b.ignore.is_some(),
            b.ignore.as_ref().and_then(|i| i.bundle.as_deref()),
        ],
    )?;
    tx.execute("DELETE FROM bundle_feeds WHERE bundle_id = ?1", [&b.id])?;
    for (i, f) in b.feeds.iter().enumerate() {
        tx.execute(
            "INSERT OR IGNORE INTO bundle_feeds(bundle_id, feed_id, rule_types_json, tier, position, picket) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                b.id,
                f.feed,
                f.rule_types.as_ref().map(to_json).transpose()?,
                f.tier.unwrap_or(Tier::Hot).as_str(),
                i,
                b.picket.contains(&f.feed)
            ],
        )?;
    }
    // Those that were off keep why.
    tx.execute(
        "DELETE FROM picket_off WHERE owner_kind = 'bundle' AND owner_id = ?1
           AND entry_id NOT IN (SELECT value FROM json_each(?2))",
        params![b.id, to_json(&b.picket_off)?],
    )?;
    for f in &b.picket_off {
        tx.execute(
            "INSERT OR IGNORE INTO picket_off(owner_kind, owner_id, entry_id, why) VALUES ('bundle', ?1, ?2, 'admin')",
            params![b.id, f],
        )?;
    }
    Ok(())
}

pub fn write_provider(
    tx: &Transaction<'_>,
    modules: &crate::modules::Catalogues,
    p: &LookupProviderDef,
) -> Result<()> {
    let s = &p.settings;
    let (plugin_identity, plugin_answer) =
        crate::modules::lookup_plugins::row_of(modules, &p.module, &p.config)?;
    tx.execute(
        "INSERT INTO lookup_providers(id, name, module, config_json, before_answer_timeout_ms, after_answer_timeout_ms, fail_mode,
            retries, recheck_json, scope_json, cache_json, limits_json, breaker_json, after_answer_max_attempts, category,
            cache_generation, preset_json, last_self_test_json, intent_json, trust_store_id, proxy_id, dns_group_id,
            plugin_identity, plugin_answer_json)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22,
            ?23, ?24)
         ON CONFLICT(id) DO UPDATE SET name = excluded.name, module = excluded.module,
            config_json = excluded.config_json, before_answer_timeout_ms = excluded.before_answer_timeout_ms,
            after_answer_timeout_ms = excluded.after_answer_timeout_ms, fail_mode = excluded.fail_mode, retries = excluded.retries,
            recheck_json = excluded.recheck_json, scope_json = excluded.scope_json, cache_json = excluded.cache_json,
            limits_json = excluded.limits_json, breaker_json = excluded.breaker_json,
            after_answer_max_attempts = excluded.after_answer_max_attempts, category = excluded.category,
            cache_generation = excluded.cache_generation, preset_json = excluded.preset_json,
            intent_json = excluded.intent_json, trust_store_id = excluded.trust_store_id,
            proxy_id = excluded.proxy_id, dns_group_id = excluded.dns_group_id,
            plugin_identity = CASE WHEN module = excluded.module AND config_json = excluded.config_json
                THEN plugin_identity ELSE excluded.plugin_identity END,
            plugin_answer_json = CASE WHEN module = excluded.module AND config_json = excluded.config_json
                THEN plugin_answer_json ELSE excluded.plugin_answer_json END",
        params![
            p.id,
            p.name,
            p.module,
            to_json(&p.config)?,
            i64::from(s.before_answer_timeout_ms),
            i64::from(s.after_answer_timeout_ms),
            enum_str(&s.fail_mode),
            s.retries as i64,
            to_json(&s.recheck)?,
            to_json(&s.scope)?,
            to_json(&s.cache)?,
            to_json(&s.limits)?,
            to_json(&s.breaker)?,
            i64::from(s.after_answer_max_attempts),
            p.category.as_str(),
            p.cache_generation,
            p.preset.as_ref().map(to_json).transpose()?,
            p.last_self_test.as_ref().map(to_json).transpose()?,
            to_json(&super::live::stored_of(p))?,
            p.trust_store,
            p.proxy,
            p.dns_group,
            plugin_identity,
            plugin_answer
        ],
    )?;
    Ok(())
}

/// Stores a manual feed's file as a blob and points `manual_files` at it. `version` is the
/// first 16 hex characters of the file's BLAKE3, so only a save that changes the file changes
/// it (providers.md §3).
pub fn write_manual_file(
    tx: &Transaction<'_>,
    now: jiff::Timestamp,
    data_dir: &Path,
    feed_id: &str,
    content: &[u8],
) -> Result<String> {
    let b3 = crate::blobs::put(tx, now, data_dir, crate::blobs::kind::MANUAL_FILE, content)?;
    let version = picket_api::ids::short_id(&b3).to_string();
    tx.execute(
        "INSERT INTO manual_files(feed_id, blob, version, saved_at) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(feed_id) DO UPDATE SET blob = excluded.blob, version = excluded.version, saved_at = excluded.saved_at",
        params![feed_id, b3, version, crate::feeds::manual::next_saved_at(tx, now, feed_id)?],
    )?;
    Ok(version)
}

/// True when the manual feed has a current file.
pub fn has_manual_file(conn: &Connection, feed_id: &str) -> Result<bool> {
    Ok(conn
        .query_row("SELECT 1 FROM manual_files WHERE feed_id = ?1", [feed_id], |_| {
            Ok(())
        })
        .optional()?
        .is_some())
}

/// Reads a manual feed's current file.
pub fn read_manual_file(conn: &Connection, data_dir: &Path, feed_id: &str) -> Result<Option<Vec<u8>>> {
    let blob: Option<String> = conn
        .query_row(
            "SELECT blob FROM manual_files WHERE feed_id = ?1",
            [feed_id],
            |r| r.get(0),
        )
        .optional()?;
    match blob {
        Some(b) => crate::blobs::read(conn, data_dir, &b),
        None => Ok(None),
    }
}

// ---------------------------------------------------------------------------------------------
// Changes: each kind's create, replace and delete is in [`super::change`].

use super::change::invalid;
pub use super::change::{
    Actor, Committed, Effects, Op, Outcome, SaveOpts, SetOff, apply, apply_selected, apply_with, revision,
};

/// A hello is evidence only for the key that actually sent it. Restoring a backup
/// can replace a registration while preserving its operational status row.
pub(crate) fn lookup_report(
    conn: &Connection,
    edge: &str,
    key: Option<&str>,
) -> Result<Option<crate::edges::hub::HelloInfo>> {
    let mut report = conn.prepare_cached(
        "SELECT s.hello_json, e.key_sha256 FROM edge_status s JOIN edges e ON e.id = s.edge_id
         WHERE e.id = ?1 AND (?2 IS NULL OR e.key_sha256 = ?2)",
    )?;
    let stored = report
        .query_row(params![edge, key], |r| {
            let hello = r.get_ref(0)?.as_bytes_or_null()?.map(<[u8]>::to_vec);
            Ok((hello, r.get::<_, String>(1)?))
        })
        .optional()?;
    let Some((Some(hello), key)) = stored else {
        return Ok(None);
    };
    let read = |hello: &[u8]| -> serde_json::Result<Option<crate::edges::hub::HelloInfo>> {
        let hello: Value = serde_json::from_slice(hello)?;
        if hello["reported_key"].as_str() != Some(&key) {
            return Ok(None);
        }
        serde_json::from_value(hello).map(Some)
    };
    Ok(read(&hello).unwrap_or_else(|e| {
        tracing::warn!(edge, error = %e, "an edge's stored hello can't be read; it counts as none until the edge connects again");
        None
    }))
}

/// An unreported identity may be registered or restored. Its synchronous providers stay gated
/// at render and delivery until its first authenticated hello lists their modules.
pub fn edge_module_issues(conn: &Connection, model: &Model) -> Result<Vec<Issue>> {
    let mut issues = Vec::new();
    let required = crate::lookups::sync_providers(model);
    if required.is_empty() {
        return Ok(issues);
    }
    for edge in model.edges.values() {
        let Some(hello) = lookup_report(conn, &edge.id, Some(&edge.key))? else {
            continue;
        };
        let modules = Some(hello.lookup_modules.as_slice());
        for id in &required {
            let provider = &model.lookup_providers[id];
            if !crate::edges::render::supports_lookup(modules, &provider.module) {
                issues.push(Issue { severity: validate::Severity::Error, entity: "edge".into(), id:edge.id.clone(), field:None, code:"unavailable_lookup_module".into(),
                    message: format!("edge {:?} needs module {:?} for synchronous lookup provider {id:?}; install the module on that edge or change the attachment",edge.id,provider.module) });
            }
        }
    }
    Ok(issues)
}

/// An entity as the UI API returns it: a credential written in clear in a provider config (an
/// older release's save; saves refuse them now) is masked (README §2 Secrets; security.md §4).
pub fn for_ui(kind: EntityKind, mut v: Value) -> Value {
    for f in kind.credential_masked_fields() {
        if let Some(x) = v.get_mut(*f) {
            *x = super::credentials::mask(x);
        }
    }
    // A trust store's certificates as parsed (subject, issuer, validity), for the UI.
    if kind == EntityKind::TrustStore
        && let Some(pem) = v.get("pem").and_then(Value::as_str)
    {
        let certs = super::trust::summaries(pem);
        if let Some(o) = v.as_object_mut() {
            o.insert(
                "certificates".into(),
                serde_json::to_value(certs).unwrap_or(Value::Null),
            );
        }
    }
    if kind == EntityKind::Bundle {
        let rev = super::layers::revision_hex(super::change::bundle_revision_value(&v));
        if let Some(o) = v.as_object_mut() {
            o.insert("revision".into(), Value::String(rev));
        }
    }
    v
}

/// One entity as the UI API returns it ([`for_ui`]).
pub fn entity_for_ui(m: &Model, kind: EntityKind, id: &str) -> Option<Value> {
    m.entity_value(kind, id).map(|v| for_ui(kind, v))
}

/// Refuses a model change that introduces errors.
pub fn check(before: &Model, after: &Model, now: jiff::Timestamp) -> CoreResult<()> {
    let new = validate::change_errors(before, after, now);
    if new.is_empty() {
        Ok(())
    } else {
        Err(CoreError::Validation(new))
    }
}

/// The error code (`409`) of a settings write based on settings that changed since they were
/// read: its `base_version` is no longer the settings' version (ui/API-NEEDS A-50).
pub const SETTINGS_CHANGED: &str = "settings_changed";

/// Refuses a settings write whose `base` isn't `current`'s version (`409`,
/// [`SETTINGS_CHANGED`]); a write without one is unconditional.
pub fn check_settings_base(current: &settings::Snapshot, base: Option<&str>) -> CoreResult<()> {
    let Some(base) = base else {
        return Ok(());
    };
    let now = current.version();
    if now == base {
        return Ok(());
    }
    Err(CoreError::ConflictCode(
        SETTINGS_CHANGED,
        format!(
            "the settings changed since they were read (version {base}, now {now}); load them again and \
             make the change on the current values. Nothing changed"
        ),
    ))
}

/// Applies a settings patch (partial nested object; `null` resets a key).
pub fn apply_settings(
    tx: &Transaction<'_>,
    now: jiff::Timestamp,
    patch: &Value,
    actor: &Actor,
    allow_read_only: bool,
) -> CoreResult<settings::Snapshot> {
    apply_settings_from(tx, now, patch, actor, allow_read_only, None, &Default::default())
}

/// [`apply_settings`] of a patch made from the settings at version `base`: refused (`409`) when
/// they changed since ([`check_settings_base`]), checked in the write's own transaction.
pub fn apply_settings_from(
    tx: &Transaction<'_>,
    now: jiff::Timestamp,
    patch: &Value,
    actor: &Actor,
    allow_read_only: bool,
    base: Option<&str>,
    modules: &crate::modules::Catalogues,
) -> CoreResult<settings::Snapshot> {
    let before = load_selected(tx, None, modules)?;
    check_settings_base(&before.settings, base)?;
    let (new, rows) = before
        .settings
        .patched(patch, allow_read_only)
        .map_err(|e| invalid(format!("{e:#}")))?;
    let mut after = before.clone();
    after.settings = new.clone();
    check(&before, &after, now)?;
    settings::write_rows(tx, &rows).map_err(CoreError::Other)?;
    journal::record(
        tx,
        now,
        actor.ip.as_deref(),
        &actor.source,
        EntityKind::Settings,
        "settings",
        &journal::diff(Some(&before.settings.journal_value()), Some(&new.journal_value())),
    )?;
    Ok(new)
}

/// A local secret as the client read it, which a write names to be refused once it has changed.
#[derive(Clone, Debug, Default)]
pub struct SecretBase {
    pub revision: String,
    /// `None` when it had no display name. Compared only when the write sets the display name: one
    /// that only sets the value keeps it.
    pub display_name: Option<String>,
}

/// Payload and concurrency preconditions checked inside the [`update_secret`] transaction.
#[derive(Clone, Copy, Debug, Default)]
pub struct SecretUpdate<'a> {
    pub value: Option<&'a str>,
    pub display_name: Option<Option<&'a str>>,
    /// Refuse with `409 secret_exists` if a local secret with this key already exists.
    pub create_only: bool,
    /// Refuse with `409 secret_changed` unless a local secret exists as this names it.
    pub base: Option<&'a SecretBase>,
}

/// Creates or updates a local secret's value and/or display name.
///
/// - `update.value: Some(v)` creates or rotates the stored secret value (a new revision, renewing
///   affected UniFi controllers and proxy consumers); if `display_name` is `None`, any existing
///   display name is preserved.
/// - `update.value: None` updates only `display_name` on an existing local secret without touching
///   `value_enc`, `revision`, `updated_at`, UniFi controller generations, or proxy/SQS
///   consumers, preserving all `${secret:name}` references.
pub fn update_secret(
    tx: &Transaction<'_>,
    now: jiff::Timestamp,
    key: Option<&SecretsKey>,
    name: &str,
    update: SecretUpdate<'_>,
    actor: &Actor,
) -> CoreResult<SecretMeta> {
    let SecretUpdate {
        value,
        display_name,
        create_only,
        base,
    } = update;
    if !validate::is_slug(name) {
        return Err(invalid(format!(
            "{name:?} is not a valid secret name (1–64 of a-z, 0-9, - and _)"
        )));
    }
    if create_only && base.is_some() {
        return Err(invalid("create_only and revision cannot both be set"));
    }
    if value.is_none() && display_name.is_none() {
        return Err(invalid("provide value, display_name, or both"));
    }
    let normalized_label = match display_name {
        None => None,
        Some(None) => Some(None),
        Some(Some(raw)) => {
            let trimmed = raw.trim();
            if !validate::is_display_name(trimmed) {
                return Err(invalid(
                    "display_name must be 1–128 characters without control characters",
                ));
            }
            Some(Some(trimmed.to_string()))
        }
    };
    let existing: Option<(Option<String>, String)> = tx
        .query_row(
            "SELECT display_name, revision FROM secrets WHERE name = ?1",
            [name],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let existed = existing.is_some();
    if create_only && existed {
        return Err(CoreError::ConflictCode(
            "secret_exists",
            format!("secret {name:?} already exists; choose a different key or edit the existing secret"),
        ));
    }
    if let Some(base) = base {
        let same = existing.as_ref().is_some_and(|(label, revision)| {
            *revision == base.revision && (display_name.is_none() || *label == base.display_name)
        });
        if !same {
            return Err(CoreError::ConflictCode(
                "secret_changed",
                format!("secret {name:?} changed since it was read; reload it and make the change again"),
            ));
        }
    }

    let Some(value) = value else {
        let Some((_, revision)) = existing else {
            return Err(invalid("a secret value is required when creating a new secret"));
        };
        let label = normalized_label.flatten();
        tx.execute(
            "UPDATE secrets SET display_name = ?2 WHERE name = ?1",
            params![name, label],
        )?;
        journal::record(
            tx,
            now,
            actor.ip.as_deref(),
            &actor.source,
            EntityKind::Secret,
            name,
            &serde_json::json!({"op": "update", "display_name": label}),
        )?;
        return Ok(SecretMeta {
            name: name.to_string(),
            display_name: label,
            has_value: true,
            revision,
        });
    };

    if value.is_empty() {
        return Err(invalid(
            "a secret value can't be empty; delete the secret instead",
        ));
    }
    let sealed = secrets::seal(key, name, value).map_err(|e| invalid(format!("{e:#}")))?;
    if !existed {
        validate::check_new_id(EntityKind::Secret, "name", name)?;
        let n: i64 = tx.query_row("SELECT count(*) FROM secrets", [], |r| r.get(0))?;
        if usize::try_from(n).unwrap_or(usize::MAX) >= validate::max_entities(EntityKind::Secret) {
            return Err(CoreError::Validation(vec![validate::too_many(
                EntityKind::Secret,
            )]));
        }
    }
    let next_label = match normalized_label {
        Some(explicit) => explicit,
        None => existing.and_then(|(prev, _)| prev),
    };
    let revision = picket_api::ids::new_id64();
    // A new revision with every value set, the same value included: edges report the revision
    // they use, so a rotation is done only once they use this one (#169).
    tx.execute(
        "INSERT INTO secrets(name, display_name, value_enc, revision, updated_at) VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(name) DO UPDATE SET display_name = excluded.display_name, value_enc = excluded.value_enc,
            revision = excluded.revision, updated_at = excluded.updated_at",
        params![name, next_label, sealed, revision, crate::util::ts(&now)],
    )?;
    crate::unifi::store::secret_changed(tx, now, name)?;
    // Retire the affected feed providers' pools without resetting feed validators, and restart
    // the SQS polls whose proxy authenticates with it.
    let proxy_uses = "SELECT id FROM proxies
         WHERE json_extract(body_json, '$.authentication.username_secret') = ?1
            OR json_extract(body_json, '$.authentication.password_secret') = ?1
            OR json_extract(body_json, '$.authentication.client_key_secret') = ?1";
    tx.execute(
        &format!(
            "UPDATE feed_provider_state SET proxy_gen = proxy_gen + 1 WHERE provider_id IN
             (SELECT id FROM feed_providers WHERE proxy_id IN ({proxy_uses}))"
        ),
        [format!("${{secret:{name}}}")],
    )?;
    tx.execute(
        &format!(
            "UPDATE sqs_queue_state SET gen = random() WHERE queue_id IN
             (SELECT id FROM sqs_queues WHERE proxy_id IN ({proxy_uses}))"
        ),
        [format!("${{secret:{name}}}")],
    )?;
    journal::record(
        tx,
        now,
        actor.ip.as_deref(),
        &actor.source,
        EntityKind::Secret,
        name,
        &serde_json::json!({"op": if existed { "update" } else { "create" }, "value": "<redacted>", "display_name": next_label}),
    )?;
    Ok(SecretMeta {
        name: name.to_string(),
        display_name: next_label,
        has_value: true,
        revision,
    })
}

/// Deletes a secret; refused while a lookup provider or a feed references it.
pub fn delete_secret(
    tx: &Transaction<'_>,
    now: jiff::Timestamp,
    name: &str,
    actor: &Actor,
) -> CoreResult<()> {
    let m = load_model(tx)?;
    if !m.secrets.contains_key(name) {
        return Err(CoreError::NotFound(format!("no secret {name:?}")));
    }
    if let Some(p) = m
        .lookup_providers
        .values()
        .find(|p| p.secret_refs().iter().any(|r| r == name))
    {
        return Err(CoreError::Conflict(format!(
            "lookup provider {:?} references secret {name:?}",
            p.id
        )));
    }
    if let Some(p) = m
        .feed_providers
        .values()
        .find(|p| p.secret_refs().iter().any(|r| r == name))
    {
        return Err(CoreError::Conflict(format!(
            "feed provider {:?} references secret {name:?}",
            p.id
        )));
    }
    if crate::unifi::store::secret_in_use(tx, name)? {
        return Err(CoreError::Conflict(format!(
            "a UniFi controller's API key is secret {name:?}"
        )));
    }
    if let Some(proxy) = m.proxies.values().find(|p| {
        p.authentication
            .as_ref()
            .is_some_and(|auth| auth.secret_fields().any(|(_, secret)| secret == name))
    }) {
        return Err(CoreError::Conflict(format!(
            "proxy {:?} references secret {name:?}",
            proxy.id
        )));
    }
    if let Some(q) = m
        .sqs_queues
        .values()
        .find(|q| q.secret_refs().iter().any(|r| r == name))
    {
        return Err(CoreError::Conflict(format!(
            "SQS queue {:?} references secret {name:?}",
            q.id
        )));
    }
    super::change::delete_rows(tx, now, EntityKind::Secret, name)?;
    journal::record(
        tx,
        now,
        actor.ip.as_deref(),
        &actor.source,
        EntityKind::Secret,
        name,
        &serde_json::json!({"op": "delete"}),
    )?;
    Ok(())
}

/// Lists entity values of `kind` as the UI API returns them ([`for_ui`]), in id order.
pub fn list_values(m: &Model, kind: EntityKind) -> Vec<(String, Value)> {
    entity_values(m, kind)
        .into_iter()
        .map(|(id, v)| (id, for_ui(kind, v)))
        .collect()
}

fn entity_values(m: &Model, kind: EntityKind) -> Vec<(String, Value)> {
    fn vals<T: Serialize>(map: &BTreeMap<String, T>) -> Vec<(String, Value)> {
        map.iter()
            .filter_map(|(k, v)| serde_json::to_value(v).ok().map(|v| (k.clone(), v)))
            .collect()
    }
    match kind {
        EntityKind::Edge => vals(&m.edges),
        EntityKind::Profile => vals(&m.profiles),
        EntityKind::Upstream => vals(&m.upstreams),
        EntityKind::Proxy => vals(&m.proxies),
        EntityKind::SqsQueue => vals(&m.sqs_queues),
        EntityKind::TrustStore => vals(&m.trust_stores),
        EntityKind::UpstreamGroup => vals(&m.upstream_groups),
        EntityKind::ForwardZone => vals(&m.forward_zones),
        EntityKind::FeedProvider => vals(&m.feed_providers),
        EntityKind::Feed => vals(&m.feeds),
        EntityKind::Bundle => vals(&m.bundles),
        EntityKind::LookupProvider => vals(&m.lookup_providers),
        EntityKind::Secret => vals(&m.secrets),
        EntityKind::Settings => vec![],
    }
}

/// Opens a connection and runs `f` in a transaction (CLI tools, tests).
pub fn with_tx<T>(conn: &mut Connection, f: impl FnOnce(&Transaction<'_>) -> CoreResult<T>) -> CoreResult<T> {
    let tx = conn.transaction().context("begin").map_err(CoreError::Other)?;
    let v = f(&tx)?;
    tx.commit()?;
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A stored hello counts for the key that sent it. One that can't be understood is none, whatever is
    /// wrong with it, so it stops no save. A read that fails is an error.
    #[test]
    fn a_stored_hello_that_cannot_be_understood_counts_as_none() {
        let mut c = Connection::open_in_memory().unwrap();
        crate::db::schema::create(&mut c, &crate::db::schema::CORE).unwrap();
        c.execute_batch(
            "INSERT INTO edges(id, name, key_sha256, settings_json, created_at) VALUES ('e', 'e', 'k', '{}', '');
             INSERT INTO edge_status(edge_id) VALUES ('e');",
        )
        .unwrap();
        let arch = |key: Option<&str>| lookup_report(&c, "e", key).unwrap().map(|hello| hello.arch);
        for (hello, sent) in [
            (r#"'{"arch": "x86_64", "reported_key": "k"}'"#, true),
            (r#"'{"arch": "x86_64", "reported_key": "another"}'"#, false),
            (r#"'{"arch": 1, "reported_key": "k"}'"#, false),
            (r#"'{"arch": "x86_64", "reported_key": 1}'"#, false),
            ("'{'", false),
            ("CAST(x'7bff' AS TEXT)", false),
            ("NULL", false),
        ] {
            c.execute(&format!("UPDATE edge_status SET hello_json = {hello}"), [])
                .unwrap();
            let want = sent.then(|| "x86_64".to_owned());
            assert_eq!(arch(None), want, "{hello}");
            assert_eq!(arch(Some("k")), want, "{hello}");
            assert_eq!(arch(Some("another")), None, "{hello}");
        }
        c.execute_batch(
            "ALTER TABLE edge_status RENAME TO stored;
             CREATE VIEW edge_status AS SELECT edge_id, json_extract('{', '$.x') AS hello_json FROM stored;",
        )
        .unwrap();
        lookup_report(&c, "e", None).unwrap_err();
    }
}
