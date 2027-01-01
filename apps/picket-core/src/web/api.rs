//! The UI API, `/api/ui/v1/…` (api.md §7): REST CRUD for every entity of core.md §2, settings,
//! the admin password, edges and pending keys, each edge's live status and requests (Update,
//! flushes, revokes), identity, alerts, the change journal, jobs, metrics charts. The feeds'
//! own routes (status, "Check now", runs, entries, manual files, presets) are
//! [`crate::feeds::api`]'s.
//!
//! Lists use cursor pagination: `?cursor=…&limit=…` → `{items, next_cursor}` (`limit` default
//! 100, at most 500). Errors use `{"error": {"code", "message"}}`.
//!
//! Every route is added once, with its OpenAPI operation, to the list [`routes`] returns: the
//! router serves that list and `web::openapi` documents it (docs/decisions/0007).

use std::collections::BTreeMap;

use axum::Json;
use axum::Router;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use picket_api::ids::FINGERPRINT_PATH_PATTERN;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::error::{ApiError, ApiJson, ApiPath, ApiQuery, ApiResult, NoOtherNames};
use super::openapi::{self, Op, Routes, SchemaFn};
use super::protect::PeerAddr;
use super::session;
use crate::alerts::{Alert, AlertFilter, HistoryEntry};
use crate::config::layers::REVISION_PATTERN;
use crate::config::model::{self, EdgeDef, EntityKind, PendingEdge, SecretMeta};
use crate::config::validate::Issue;
use crate::config::{Actor, Op as Change, Outcome, store};
use crate::edges::StatusSummary;
use crate::state::SharedState;

/// One generically handled entity collection.
#[derive(Clone, Copy)]
pub struct EntityRoute {
    pub kind: EntityKind,
    /// The collection's path segment.
    pub path: &'static str,
    /// The entity's schema (its OpenAPI component) and a page of them.
    pub schema: SchemaFn,
    pub page: SchemaFn,
    pub title: &'static str,
}

impl std::fmt::Debug for EntityRoute {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EntityRoute").field("path", &self.path).finish()
    }
}

/// An [`EntityRoute`] of entity type `T`.
const fn entity<T: JsonSchema>(kind: EntityKind, path: &'static str, title: &'static str) -> EntityRoute {
    EntityRoute {
        kind,
        path,
        schema: openapi::schema::<T>,
        page: openapi::page::<T>,
        title,
    }
}

/// Every collection with plain CRUD (edges and secrets have their own routes).
pub const ENTITY_ROUTES: &[EntityRoute] = &[
    entity::<model::ProfileDef>(EntityKind::Profile, "profiles", "Profiles"),
    entity::<model::ProxyDef>(EntityKind::Proxy, "proxies", "Proxies"),
    entity::<model::SqsQueueDef>(EntityKind::SqsQueue, "sqs-queues", "SQS queues"),
    entity::<model::TrustStoreDef>(EntityKind::TrustStore, "trust-stores", "Trust stores"),
    entity::<model::UpstreamDef>(EntityKind::Upstream, "upstreams", "Upstreams"),
    entity::<model::UpstreamGroupDef>(EntityKind::UpstreamGroup, "upstream-groups", "Upstream groups"),
    entity::<model::ForwardZoneDef>(EntityKind::ForwardZone, "forward-zones", "Forward zones"),
    entity::<model::FeedProviderDef>(EntityKind::FeedProvider, "feed-providers", "Feed providers"),
    entity::<model::FeedDef>(EntityKind::Feed, "feeds", "Feeds"),
    entity::<model::BundleDef>(EntityKind::Bundle, "bundles", "Bundles"),
    entity::<model::LookupProviderDef>(EntityKind::LookupProvider, "lookup-providers", "Lookup providers"),
];

pub const DEFAULT_LIMIT: usize = 100;
pub const MAX_LIMIT: usize = 500;

/// A `limit` (page size) query parameter (api.md §7 cursor pagination; README §2 Untrusted
/// input: checked for range, and a value out of it refused, not quietly changed): `default` when
/// left out, else 1 to `max`, or `400` (`bad_request`, "limit: 1 to `max`"). Every `limit` the UI
/// API reads is checked so (`GET logs` in `logs::query::search`, the rest here), and each query
/// struct declares the same bounds (`#[schemars(range(..))]`) for the OpenAPI document.
pub fn limit_param(limit: Option<usize>, default: usize, max: usize) -> ApiResult<usize> {
    match limit {
        None => Ok(default),
        Some(n) if (1..=max).contains(&n) => Ok(n),
        Some(_) => Err(ApiError::bad_request(format!("limit: 1 to {max}"))),
    }
}

/// `?cursor=…&limit=…`
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
pub struct PageQuery {
    /// The `next_cursor` of the previous page.
    #[schemars(length(min = 1))]
    pub cursor: Option<String>,
    /// Items per page (default 100, 1 to 500; else 400).
    #[schemars(range(min = 1, max = MAX_LIMIT))]
    pub limit: Option<usize>,
}

// `PageQuery::limit`'s description states them.
const _: () = assert!(DEFAULT_LIMIT == 100 && MAX_LIMIT == 500);

impl PageQuery {
    /// The page size ([`limit_param`]: `400` out of range).
    pub fn limit(&self) -> ApiResult<usize> {
        limit_param(self.limit, DEFAULT_LIMIT, MAX_LIMIT)
    }
    fn after(&self) -> ApiResult<Option<String>> {
        match &self.cursor {
            None => Ok(None),
            Some(c) => decode_cursor(c)
                .map(Some)
                .ok_or_else(|| ApiError::bad_request("bad cursor")),
        }
    }
}

/// A page of items.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct Page<T> {
    pub items: Vec<T>,
    /// Pass as `cursor` for the next page; null on the last page.
    pub next_cursor: Option<String>,
}

/// A page of a time-scoped list (A-1): the range it was read in, when `from` was sent.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct RangedPage<T> {
    pub items: Vec<T>,
    /// Pass as `cursor` for the next page; null on the last page.
    pub next_cursor: Option<String>,
    /// The range read; null without `from`.
    pub range: Option<super::range::RangeUsed>,
}

pub fn encode_cursor(key: &str) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(key)
}

/// The text a cursor carries; `None` for one this API can't have given, the empty one
/// included (#413).
pub fn decode_cursor(c: &str) -> Option<String> {
    if c.is_empty() {
        return None;
    }
    let b = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(c).ok()?;
    String::from_utf8(b).ok()
}

/// Pages a list in the order of its string keys ([`page_by`]).
fn page_by_key<T>(items: Vec<(String, T)>, q: &PageQuery) -> ApiResult<Page<T>> {
    page_by(items, q, |c| Some(c.to_string()), Clone::clone)
}

/// Pages `items` in the order of their keys: sorted here, then continued after the cursor's key,
/// so a page and its cursor always follow one ordering (a cursor compared in another order than
/// the list's skips entries, #179). `show` writes a key as the cursor's text and `parse` reads
/// it back (`None`: `400`, "bad cursor").
fn page_by<K: Ord, T>(
    mut items: Vec<(K, T)>,
    q: &PageQuery,
    parse: impl Fn(&str) -> Option<K>,
    show: impl Fn(&K) -> String,
) -> ApiResult<Page<T>> {
    let after = match q.after()? {
        Some(c) => Some(parse(&c).ok_or_else(|| ApiError::bad_request("bad cursor"))?),
        None => None,
    };
    let limit = q.limit()?;
    items.sort_by(|a, b| a.0.cmp(&b.0));
    let mut it = items
        .into_iter()
        .filter(|(k, _)| after.as_ref().is_none_or(|a| k > a))
        .peekable();
    let mut out = Vec::new();
    let mut last = None;
    while out.len() < limit {
        match it.next() {
            Some((k, v)) => {
                last = Some(k);
                out.push(v);
            }
            None => break,
        }
    }
    let next_cursor = if it.peek().is_some() {
        last.map(|k| encode_cursor(&show(&k)))
    } else {
        None
    };
    Ok(Page {
        items: out,
        next_cursor,
    })
}

pub(crate) fn actor(peer: Option<axum::Extension<PeerAddr>>) -> Actor {
    Actor::ui(peer.map(|p| crate::net::canonical_ip(p.0.0.ip()).to_string()))
}

// ---------------------------------------------------------------------------------------------
// Generic entity handlers

async fn list_entities(state: SharedState, kind: EntityKind, q: PageQuery) -> ApiResult<Json<Page<Value>>> {
    let m = state.config.model_of(kind).await?;
    Ok(Json(page_by_key(store::list_values(&m, kind), &q)?))
}

async fn get_entity(state: SharedState, kind: EntityKind, id: String) -> ApiResult<Json<Value>> {
    let m = state.config.model_of(kind).await?;
    store::entity_for_ui(&m, kind, &id)
        .map(Json)
        .ok_or_else(|| ApiError::not_found(format!("no {} {id:?}", kind.as_str())))
}

/// `PUT lookup-providers/{id}`'s query string (providers.md §4).
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
pub struct LookupSaveQuery {
    /// The `revision` of the resolved view (`GET …/{id}/resolved`) the body was composed from. The
    /// save is refused with `409 intent_changed` unless the provider still has it, so nothing
    /// written since that read is lost. A flush or a self-test doesn't change it. Left out, the save
    /// is unconditional.
    #[schemars(regex(pattern = REVISION_PATTERN))]
    pub base_revision: Option<String>,
    /// `true` moves the provider's cache generation on, clearing its cached verdicts on every
    /// edge and core. Left out or `false`, the save keeps them, a change to the module config
    /// included: only an explicit `true` clears.
    #[serde(default, deserialize_with = "crate::feeds::api::query_bool")]
    pub clear_cached_verdicts: Option<bool>,
    #[serde(flatten)]
    pub accept: AcceptQuery,
    #[serde(flatten)]
    #[schemars(skip)]
    pub no_others: NoOtherNames,
}

pub(crate) fn parse_revision(param: &str, value: Option<&str>) -> ApiResult<Option<[u8; 16]>> {
    match value {
        None => Ok(None),
        Some(r) => crate::config::layers::parse_revision(r).map(Some).ok_or_else(|| {
            ApiError::bad_request(format!("{param}: 32 hex digits, a revision core returned"))
        }),
    }
}

/// Conditional save query string for resolved-view entities (profiles, edges, feeds, feed providers).
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
pub struct IntentSaveQuery {
    /// The `revision` of the resolved view (`GET …/{id}/resolved`) the body was composed from. The
    /// save is refused with `409 intent_changed` unless the entity still has it, so nothing
    /// written since that read is lost. Left out, the save is unconditional.
    #[schemars(regex(pattern = REVISION_PATTERN))]
    pub base_revision: Option<String>,
    #[serde(flatten)]
    pub accept: AcceptQuery,
    #[serde(flatten)]
    #[schemars(skip)]
    pub no_others: NoOtherNames,
}

impl IntentSaveQuery {
    pub(crate) fn opts(&self) -> ApiResult<crate::config::SaveOpts> {
        Ok(crate::config::SaveOpts {
            base_revision: parse_revision("base_revision", self.base_revision.as_deref())?,
            accept_subdomains: self.accept.parse()?,
            ..Default::default()
        })
    }
}

/// The query string of a save with no other option than its base (upstreams, upstream groups, proxies, SQS
/// queues, trust stores, forward zones).
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
pub struct BaseQuery {
    /// The `revision` that the body was composed from: the resolved view's (`GET …/{id}/resolved`) for an
    /// upstream or an upstream group, else the one `GET …/{id}` returns. The save is refused with
    /// `409 intent_changed` unless the entity still has it, so nothing written since that read is
    /// lost. Left out, the save is unconditional.
    #[schemars(regex(pattern = REVISION_PATTERN))]
    pub base_revision: Option<String>,
    #[serde(flatten)]
    #[schemars(skip)]
    pub no_others: NoOtherNames,
}

/// `PUT bundles/{id}`'s query string. A misspelt check would be skipped, so an unknown name is refused.
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BundleSaveQuery {
    /// The `revision` of the bundle (`GET bundles/{id}`) the body was composed from. The save is
    /// refused with `409 intent_changed` unless the bundle still has it, so nothing written since
    /// that read is lost. Left out, the save is unconditional.
    #[schemars(regex(pattern = REVISION_PATTERN))]
    pub base_revision: Option<String>,
    /// Refuse the save with `409 broad_blocks_review` when members or rule types it adds to a
    /// block bundle, or entries that are no longer ignored, would make blocks of a whole top-level domain, a public suffix or most names
    /// effective, `details` naming them. Send it again without this once they are reviewed.
    #[serde(default)]
    pub review_broad: bool,
    /// Feeds that read bare names, or `$all`, `$document` and `$popup` rules in DNS, with their subdomains may let those through in the allow bundles
    /// and lookup exclusions this save puts them in: `details.accept` of the `409
    /// subdomains_review` that named the feeds, their new places and some of the names. Without it
    /// such a save is refused with that, and again when it opens others than those named.
    // Not a flattened `AcceptQuery`: serde doesn't support that with `deny_unknown_fields`.
    #[schemars(regex(pattern = REVISION_PATTERN))]
    pub accept_subdomains: Option<String>,
}

impl BundleSaveQuery {
    pub(crate) fn opts(&self) -> ApiResult<crate::config::SaveOpts> {
        Ok(crate::config::SaveOpts {
            base_revision: parse_revision("base_revision", self.base_revision.as_deref())?,
            accept_subdomains: crate::feeds::attach::Accept::parse(self.accept_subdomains.as_deref())?,
            ..Default::default()
        })
    }
}

/// The query option of a save that can put a feed in an allow bundle or a lookup exclusion.
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
pub struct AcceptQuery {
    /// Feeds that read bare names, or `$all`, `$document` and `$popup` rules in DNS, with their subdomains may let those through in the allow bundles
    /// and lookup exclusions this save puts them in: `details.accept` of the `409
    /// subdomains_review` that named the feeds, their new places and some of the names. Without it
    /// such a save is refused with that, and again when it opens others than those named.
    #[schemars(regex(pattern = REVISION_PATTERN))]
    pub accept_subdomains: Option<String>,
}

impl AcceptQuery {
    pub(crate) fn parse(&self) -> ApiResult<crate::feeds::attach::Accept> {
        crate::feeds::attach::Accept::parse(self.accept_subdomains.as_deref())
    }
}

fn affects_crosscheck_independence(kind: EntityKind) -> bool {
    matches!(
        kind,
        EntityKind::Profile | EntityKind::ForwardZone | EntityKind::Upstream | EntityKind::UpstreamGroup
    )
}

async fn reconcile_crosscheck_if_needed(state: &SharedState, kind: EntityKind) {
    if affects_crosscheck_independence(kind)
        && let Err(e) = crate::dnssec::crosscheck::reconcile_pause(state).await
    {
        tracing::warn!(error = %format!("{e:#}"), "reconciling crosscheck_paused alert failed");
    }
}
/// A `409` of a save that puts a feed in a new place ([`crate::feeds::attach`]).
const SUBDOMAINS_REVIEW: &str = "`conflict`: it exists already. `subdomains_review`: without `accept_subdomains`, the feeds that read bare names, or `$all`, `$document` and `$popup` rules in DNS, with their subdomains and that the save puts in an allow bundle or a lookup exclusion. Nothing changed.";

async fn create_entity(
    state: SharedState,
    kind: EntityKind,
    actor: Actor,
    accept: AcceptQuery,
    body: Value,
) -> ApiResult<Response> {
    let opts = crate::config::SaveOpts {
        accept_subdomains: accept.parse()?,
        ..Default::default()
    };
    let out = state
        .config
        .apply_with(kind, Change::Create(body), actor, opts)
        .await?;
    reconcile_crosscheck_if_needed(&state, kind).await;
    let out = crate::edges::effects::fill(&state, out).await;
    Ok((StatusCode::CREATED, Json(out)).into_response())
}

async fn update_entity(
    state: SharedState,
    kind: EntityKind,
    actor: Actor,
    id: String,
    opts: crate::config::SaveOpts,
    body: Value,
) -> ApiResult<Json<Outcome>> {
    let out = state
        .config
        .apply_with(kind, Change::Update(id, body), actor, opts)
        .await?;
    reconcile_crosscheck_if_needed(&state, kind).await;
    Ok(Json(crate::edges::effects::fill(&state, out).await))
}

async fn delete_entity(
    state: SharedState,
    kind: EntityKind,
    actor: Actor,
    id: String,
) -> ApiResult<Json<Outcome>> {
    let out = state.config.apply(kind, Change::Delete(id), actor, None).await?;
    reconcile_crosscheck_if_needed(&state, kind).await;
    Ok(Json(crate::edges::effects::fill(&state, out).await))
}

/// `upstream-groups` → `UpstreamGroups` (operation ids).
fn camel(path: &str) -> String {
    path.split('-')
        .map(|w| {
            let mut c = w.chars();
            match c.next() {
                Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
                None => String::new(),
            }
        })
        .collect()
}

/// The description of a write that takes a profile's or edge's intent (#71,
/// `docs/decisions/0220-shared-configuration-and-live-defaults.md`), for the entity at `/{path}`.
/// `whole` names the objects it stores whole.
fn intent_body(what: &str, path: &str, whole: &[&str]) -> String {
    let whole = if whole.is_empty() {
        String::new()
    } else {
        let names: Vec<String> = whole.iter().map(|k| format!("`{k}`")).collect();
        format!(
            " {} are stored whole: a field left out of one is filled in when it is saved and pinned there.",
            names.join(" and ")
        )
    };
    format!(
        "The body is the {what}'s intent, not its full definition: its managed fields plus the settings it sets explicitly. \
         A setting left out inherits from the defaults and presets, and follows them when they change; \
         a setting sent, even with the value it would inherit, is pinned at that value. \
         To change a {what}, send back `stored` from `GET /{path}/{{id}}/resolved` with your edits: \
         sending back the definition `GET /{path}/{{id}}` returns pins every inherited setting.{whole}"
    )
}

/// A collection's CRUD routes: list and create at `/{path}`, get, replace and delete at
/// `/{path}/{id}`.
fn entity_routes(r: EntityRoute) -> Routes {
    let kind = r.kind;
    let base = format!("/{}", r.path);
    let item = format!("{base}/{{id}}");
    let (tag, camel, title) = (r.path, camel(r.path), r.title.to_lowercase());
    let mut put = Op::put(
        &item,
        format!("put{camel}"),
        format!("Replace one of the {title}"),
        tag,
    )
    .body_with(r.schema)
    .ok::<Outcome>();
    let intent = (kind == EntityKind::Profile).then(|| {
        let whole: Vec<&str> = crate::config::profile_live::LEAVES
            .iter()
            .map(|(k, _)| *k)
            .collect();
        intent_body("profile", r.path, &whole)
    });
    let mut create = Op::post(
        &base,
        format!("create{camel}"),
        format!("Create one of the {title}"),
        tag,
    )
    .body_with(r.schema)
    .ok::<Outcome>()
    .status("201");
    if matches!(
        kind,
        EntityKind::Bundle | EntityKind::Profile | EntityKind::LookupProvider
    ) {
        create = create.query::<AcceptQuery>().err("409", SUBDOMAINS_REVIEW);
    }
    if let Some(d) = intent {
        put = put.description(d.clone());
        create = create.description(d);
    }
    let routes = Routes::new()
        .route(
            Op::get(&base, format!("list{camel}"), format!("List {title}"), tag)
                .query::<PageQuery>()
                .ok_with(r.page),
            move |State(s): State<SharedState>, ApiQuery(q): ApiQuery<PageQuery>| list_entities(s, kind, q),
        )
        .route(
            create,
            move |State(s): State<SharedState>,
                  peer: Option<axum::Extension<PeerAddr>>,
                  ApiQuery(q): ApiQuery<AcceptQuery>,
                  ApiJson(body): ApiJson<Value>| create_entity(s, kind, actor(peer), q, body),
        )
        .route(
            Op::get(
                &item,
                format!("get{camel}"),
                format!("Get one of the {title}"),
                tag,
            )
            .ok_with(r.schema),
            move |State(s): State<SharedState>, ApiPath(id): ApiPath<String>| get_entity(s, kind, id),
        )
        .route(
            Op::delete(
                &item,
                format!("delete{camel}"),
                format!("Delete one of the {title}"),
                tag,
            )
            .ok::<Outcome>(),
            move |State(s): State<SharedState>,
                  peer: Option<axum::Extension<PeerAddr>>,
                  ApiPath(id): ApiPath<String>| delete_entity(s, kind, actor(peer), id),
        );
    // The save options a kind takes, each read from its own query string.
    match kind {
        EntityKind::LookupProvider => routes.route(
            put.query::<LookupSaveQuery>().err(
                "409",
                "`intent_changed`: base_revision no longer matches the lookup provider; read its resolved view again. `subdomains_review`: see `accept_subdomains`. Nothing changed.",
            ),
            move |State(s): State<SharedState>,
                  peer: Option<axum::Extension<PeerAddr>>,
                  ApiPath(id): ApiPath<String>,
                  ApiQuery(q): ApiQuery<LookupSaveQuery>,
                  ApiJson(body): ApiJson<Value>| async move {
                let opts = crate::config::SaveOpts {
                    base_revision: parse_revision("base_revision", q.base_revision.as_deref())?,
                    clear_cached_verdicts: q.clear_cached_verdicts,
                    accept_subdomains: q.accept.parse()?,
                    ..Default::default()
                };
                update_entity(s, kind, actor(peer), id, opts, body).await
            },
        ),
        EntityKind::Profile | EntityKind::Feed | EntityKind::FeedProvider => {
            let conflict_desc = match kind {
                EntityKind::Profile => "`intent_changed`: base_revision no longer matches the profile; read its resolved view again. `subdomains_review`: see `accept_subdomains`. Nothing changed.",
                EntityKind::Feed => "`intent_changed`: base_revision no longer matches the feed; read its resolved view again. `subdomains_review`: see `accept_subdomains`. Nothing changed.",
                EntityKind::FeedProvider => "`intent_changed`: base_revision no longer matches the feed provider; read its resolved view again. Nothing changed.",
                _ => unreachable!(),
            };
            routes.route(
                put.query::<IntentSaveQuery>().err("409", conflict_desc),
                move |State(s): State<SharedState>,
                      peer: Option<axum::Extension<PeerAddr>>,
                      ApiPath(id): ApiPath<String>,
                      ApiQuery(q): ApiQuery<IntentSaveQuery>,
                      ApiJson(body): ApiJson<Value>| async move {
                    let opts = q.opts()?;
                    update_entity(s, kind, actor(peer), id, opts, body).await
                },
            )
        }
        EntityKind::Bundle => routes.route(
            put.query::<BundleSaveQuery>().err(
                "409",
                "`intent_changed`: base_revision no longer matches the bundle; read it again. `broad_blocks_review`: with `review_broad`, the broad blocks the change would make effective. `subdomains_review`: see `accept_subdomains`. Nothing changed.",
            ),
            move |State(s): State<SharedState>,
                  peer: Option<axum::Extension<PeerAddr>>,
                  ApiPath(id): ApiPath<String>,
                  ApiQuery(q): ApiQuery<BundleSaveQuery>,
                  ApiJson(body): ApiJson<Value>| async move {
                let opts = q.opts()?;
                if q.review_broad
                    && let Some(found) =
                        crate::compiler::broad::review_bundle(&s, &id, body.clone(), opts).await?
                {
                    return Err(ApiError::broad_blocks(&found));
                }
                update_entity(s, kind, actor(peer), id, opts, body).await
            },
        ),
        _ => routes.route(
            put.query::<BaseQuery>().err(
                "409",
                "`intent_changed`: base_revision no longer matches the entity; read it again. Nothing changed.",
            ),
            move |State(s): State<SharedState>,
                  peer: Option<axum::Extension<PeerAddr>>,
                  ApiPath(id): ApiPath<String>,
                  ApiQuery(q): ApiQuery<BaseQuery>,
                  ApiJson(body): ApiJson<Value>| async move {
                let opts = crate::config::SaveOpts {
                    base_revision: parse_revision("base_revision", q.base_revision.as_deref())?,
                    ..Default::default()
                };
                update_entity(s, kind, actor(peer), id, opts, body).await
            },
        ),
    }
}

// ---------------------------------------------------------------------------------------------
// Secrets (write-only values)

fn deserialize_opt_string<'de, D>(d: D) -> Result<Option<Option<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<String>::deserialize(d).map(Some)
}

#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SecretValue {
    /// The secret value; stored encrypted, never returned. Required when creating a new secret;
    /// omit or send null to update only `display_name` without rotating the stored value or
    /// revision.
    #[serde(default)]
    pub value: Option<String>,
    /// Optional human-readable label for a local secret (1–128 characters without control
    /// characters), shown in the UI while `${secret:name}` references keep using `name`.
    /// Omit to keep the current display name; send null to clear it back to `name`.
    #[serde(default, deserialize_with = "deserialize_opt_string")]
    #[schemars(with = "Option<String>")]
    pub display_name: Option<Option<String>>,
}

async fn list_secrets(
    State(s): State<SharedState>,
    ApiQuery(q): ApiQuery<PageQuery>,
) -> ApiResult<Json<Page<crate::edges::secrets::SecretView>>> {
    let items = crate::edges::secrets::views(&s)
        .await?
        .into_iter()
        .map(|v| (v.name.clone(), v))
        .collect();
    Ok(Json(page_by_key(items, &q)?))
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct SecretPutQuery {
    /// When true, refuse with `409 secret_exists` if a local secret with this key already exists.
    #[serde(default)]
    create_only: bool,
    /// When set, refuse with `409 secret_changed` unless a local secret exists with this revision.
    #[serde(default)]
    revision: Option<String>,
    /// With `revision` and a new `display_name`: the display name the client read, left out when
    /// there was none. Refuse with `409 secret_changed` when the secret has another one now: a
    /// rename doesn't change the revision.
    #[serde(default)]
    base_display_name: Option<String>,
}

async fn put_secret(
    State(s): State<SharedState>,
    peer: Option<axum::Extension<PeerAddr>>,
    ApiPath(name): ApiPath<String>,
    ApiQuery(q): ApiQuery<SecretPutQuery>,
    ApiJson(body): ApiJson<SecretValue>,
) -> ApiResult<Json<SecretMeta>> {
    let display_name = q.base_display_name;
    let base = q.revision.map(|revision| store::SecretBase {
        revision,
        display_name,
    });
    let meta = s
        .config
        .update_secret(
            name,
            body.value,
            body.display_name,
            q.create_only,
            base,
            actor(peer),
        )
        .await?;
    Ok(Json(meta))
}

async fn delete_secret(
    State(s): State<SharedState>,
    peer: Option<axum::Extension<PeerAddr>>,
    ApiPath(name): ApiPath<String>,
) -> ApiResult<StatusCode> {
    s.config.delete_secret(name, actor(peer)).await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------------------------
// Edges

/// An edge with its status.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct EdgeView {
    #[serde(flatten)]
    pub edge: EdgeDef,
    pub status: Option<StatusSummary>,
    /// The UniFi controller's ID of the gateway the edge runs on, which addresses the edge's page.
    /// Null until core has a complete read of the edge's controller; kept when the controller's
    /// settings change.
    pub gateway_id: Option<String>,
}

async fn edge_views(s: &SharedState) -> ApiResult<Vec<(String, EdgeView)>> {
    let m = s.config.model().await?;
    let statuses: BTreeMap<String, StatusSummary> = crate::edges::statuses(s)
        .await?
        .into_iter()
        .map(|mut st| {
            // A-51: when `edge_offline`'s delay started, as the watcher counts it.
            let created = m.edges.get(&st.edge).and_then(|e| e.created_at.as_deref());
            let (since, after) = crate::edges::status::offline_accounting(s, &st.edge, created);
            st.online = since.is_none();
            st.offline_since = since.map(|t| crate::util::ts(&t));
            st.alert_after_s = after;
            (st.edge.clone(), st)
        })
        .collect();
    let gateways =
        s.db.read(|c| crate::unifi::store::gateways(c).map_err(crate::error::CoreError::from))
            .await?;
    Ok(m.edges
        .values()
        .map(|e| {
            (
                e.id.clone(),
                EdgeView {
                    edge: e.clone(),
                    status: statuses.get(&e.id).cloned(),
                    gateway_id: gateways.get(&e.id).cloned(),
                },
            )
        })
        .collect())
}

async fn list_edges(
    State(s): State<SharedState>,
    ApiQuery(q): ApiQuery<PageQuery>,
) -> ApiResult<Json<Page<EdgeView>>> {
    Ok(Json(page_by_key(edge_views(&s).await?, &q)?))
}

async fn get_edge(State(s): State<SharedState>, ApiPath(id): ApiPath<String>) -> ApiResult<Json<EdgeView>> {
    edge_views(&s)
        .await?
        .into_iter()
        .find(|(k, _)| *k == id)
        .map(|(_, v)| Json(v))
        .ok_or_else(|| ApiError::not_found(format!("no edge {id:?}")))
}

async fn add_edge(
    State(s): State<SharedState>,
    peer: Option<axum::Extension<PeerAddr>>,
    ApiJson(body): ApiJson<Value>,
) -> ApiResult<Response> {
    // The body is the edge's intent (#71): a setting it leaves out inherits.
    if !body.is_object() {
        return Err(ApiError::unprocessable("invalid edge: a JSON object"));
    }
    let out = crate::edges::add_intent(&s.config, body, actor(peer)).await?;
    Ok((StatusCode::CREATED, Json(out)).into_response())
}

async fn update_edge(
    State(s): State<SharedState>,
    peer: Option<axum::Extension<PeerAddr>>,
    ApiPath(id): ApiPath<String>,
    ApiQuery(q): ApiQuery<IntentSaveQuery>,
    ApiJson(mut body): ApiJson<Value>,
) -> ApiResult<Json<Outcome>> {
    // Keys can be replaced in the UI (core.md §4); keep them canonical.
    if let Some(k) = body.get("key").and_then(Value::as_str) {
        let k = crate::edges::normalize_key(k)?;
        body["key"] = Value::String(k);
    }
    let opts = q.opts()?;
    let out = s
        .config
        .apply_with(EntityKind::Edge, Change::Update(id, body), actor(peer), opts)
        .await?;
    Ok(Json(crate::edges::effects::fill(&s, out).await))
}

async fn delete_edge(
    State(s): State<SharedState>,
    peer: Option<axum::Extension<PeerAddr>>,
    ApiPath(id): ApiPath<String>,
) -> ApiResult<Json<Outcome>> {
    let out = s
        .config
        .apply(EntityKind::Edge, Change::Delete(id), actor(peer), None)
        .await?;
    Ok(Json(crate::edges::effects::fill(&s, out).await))
}

/// The last published configuration core retains while serving an update-only response.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct RetainedConfig {
    /// The retained config's id: BLAKE3 of its canonical bytes.
    pub id: String,
    /// When core first published that config.
    pub published_at: String,
    /// The retained config object as stored (carries `${secret:name}` references, never secret values).
    pub config: Value,
}

/// The config core serves an edge now, exactly as the edge gets it, with the manifest that names
/// it (`docs/decisions/0131-delivery-channels-and-secrets.md`), any retained configuration kept
/// separate during an update-only response, and why a newer config is held back while it is.
/// Neither holds a secret value: the config carries `${secret:name}` references, and the manifest
/// names the sealed envelope by id.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct ConfigPreview {
    /// The config's id: BLAKE3 of the bytes core serves (what the edge reports running). None
    /// while core serves no config in the current response.
    pub id: Option<String>,
    /// When core first published that config.
    pub published_at: Option<String>,
    /// The config as served; null while core serves no config in the current response.
    pub config: Value,
    /// The manifest's id: the `ETag` the edge fetches it under (`have.fetched`).
    pub manifest_id: Option<String>,
    /// The manifest as served: the config's id (or null for an update-only response), the
    /// envelope's id and key (never a value), the bundle and verdict-set heads, the release offer
    /// and the requests; null while core serves the edge none.
    pub manifest: Value,
    /// The last published configuration core retains for recovery and filtering while serving an
    /// update-only response (`manifest.config` is null); null otherwise.
    pub retained: Option<RetainedConfig>,
    /// Bundles its profiles reference that have no head yet; empty while core serves no config in
    /// the current response.
    pub missing_heads: Vec<String>,
    /// Secrets its sync providers reference that have no value; empty while core serves no config
    /// in the current response.
    pub missing_secrets: Vec<String>,
    /// Why core holds a newer config back (with the whole manifest, unless it is a budget hold),
    /// while it does.
    pub held: Option<crate::edges::publish::Held>,
    /// Bundles the edge's memory budgets keep on an older version, or out of the manifest.
    pub kept_bundles: Vec<crate::edges::publish::KeptBundle>,
}

async fn edge_config(
    State(s): State<SharedState>,
    ApiPath(id): ApiPath<String>,
) -> ApiResult<Json<ConfigPreview>> {
    let m = s.config.model().await?;
    let Some(edge) = m.edges.get(&id) else {
        return Err(ApiError::not_found(format!("no edge {id:?}")));
    };
    let preview = s.edges.publisher.preview(&s, &id, &edge.key).await?;
    // The served bytes themselves, so the view is what the edge gets: the config holds no secret
    // value (render masks a credential written in clear), and the manifest names the envelope.
    let parsed = |b: &[u8]| serde_json::from_slice::<Value>(b).unwrap_or(Value::Null);
    let mut held = preview.decision.held;
    if let Some(h) = &mut held {
        h.message = crate::edges::publish::named(&s.db, std::mem::take(&mut h.message)).await;
    }
    let mut out = ConfigPreview {
        id: None,
        published_at: None,
        config: Value::Null,
        manifest_id: None,
        manifest: Value::Null,
        retained: None,
        missing_heads: Vec::new(),
        missing_secrets: Vec::new(),
        held,
        kept_bundles: preview.decision.kept,
    };
    match preview.response {
        crate::edges::publish::SelectedResponse::Policy(served) => {
            out.id = Some(served.config_id.clone());
            out.published_at = Some(served.config_published_at.clone());
            out.config = parsed(&served.config_bytes);
            out.manifest_id = Some(served.id.clone());
            out.manifest = parsed(&served.bytes);
            out.missing_heads.clone_from(&served.missing_heads);
            out.missing_secrets.clone_from(&served.missing_secrets);
        }
        crate::edges::publish::SelectedResponse::UpdateOnly { update, retained } => {
            out.manifest_id = Some(update.id);
            out.manifest = parsed(&update.bytes);
            out.retained = retained.map(|p| RetainedConfig {
                id: p.config_id.clone(),
                published_at: p.config_published_at.clone(),
                config: parsed(&p.config_bytes),
            });
        }
        crate::edges::publish::SelectedResponse::None => {}
    }
    Ok(Json(out))
}

/// A request made to an edge (Update, a flush, a revoke): its id, pending until the edge's
/// `applied` carries it.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct RequestMade {
    pub request_id: String,
}

/// `POST edges/{id}/flush`: flush the DNS cache, or one lookup provider's RAM tier.
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FlushRequest {
    /// A lookup provider id: flush its RAM tier on this edge; left out: the DNS cache.
    #[serde(default)]
    pub provider: Option<String>,
}

async fn edge_status(
    State(s): State<SharedState>,
    ApiPath(id): ApiPath<String>,
) -> ApiResult<Json<crate::edges::status::EdgeStatusView>> {
    Ok(Json(crate::edges::status::view(&s, &id).await?))
}

/// What one store holds now (A-1 `GET coverage`).
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct StoreCoverage {
    /// The oldest instant the store holds data for; null while it holds none.
    pub retained_from: Option<String>,
    /// How long it keeps data (its retention setting); null for a store kept until deleted.
    pub retention_s: Option<u64>,
    /// The interval its samples come at, for a sampled store.
    pub sample_s: Option<u64>,
}

/// `GET coverage`: what each time-scoped store holds now, for the range picker and for "logs and
/// metrics cover different spans" notes.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct Coverage {
    /// The query log (`/logs`, `/top`, `/query-summary`, `/trial-results`, `/devices`).
    pub query_logs: StoreCoverage,
    /// When the query log began, as far as Core can tell: retention deleted nothing from before it, unless its
    /// time was once shorter.
    pub logs_began: Option<String>,
    /// The metrics (`/metrics`).
    pub metrics: StoreCoverage,
    /// Alerts (resolved alerts age out under `retention.long_term`; open alerts stay until resolved).
    pub alerts: StoreCoverage,
    /// DNSSEC validation results.
    pub dnssec_results: StoreCoverage,
}

async fn coverage(State(s): State<SharedState>) -> ApiResult<Json<Coverage>> {
    let settings = s.settings();
    let store = s.logs.writer().store().clone();
    let logs = tokio::task::spawn_blocking(move || store.list())
        .await
        .map_err(anyhow::Error::from)??;
    let oldest_log = logs.first().map(|(h, _)| *h);
    let oldest_point: Option<i64> = s
        .metrics_db
        .read(|c| {
            Ok::<_, crate::error::CoreError>(c.query_row("SELECT min(ts) FROM samples", [], |r| r.get(0))?)
        })
        .await?;
    let (since, alerts, dnssec): (String, Option<String>, Option<String>) =
        s.db.read(|c| {
            Ok::<_, crate::error::CoreError>((
                c.query_row("SELECT since FROM dataset", [], |r| r.get(0))?,
                c.query_row("SELECT min(first_seen) FROM alerts", [], |r| r.get(0))?,
                c.query_row("SELECT min(at) FROM dnssec_results", [], |r| r.get(0))?,
            ))
        })
        .await?;
    let cutoff = crate::util::window_start(s.clock.now(), settings.retention.short_term.as_duration());
    let logs_began = crate::util::parse_ts(&since).map(|since| {
        // The hour of the setup began before it. An older one holds what a gateway delivered later.
        let setup_hour = crate::logs::partition::hour_start(&since);
        let first = oldest_log.filter(|hour| *hour != setup_hour).unwrap_or(since);
        // Retention can have deleted the first records of data that is older than it.
        crate::util::ts(&if since < cutoff { first.min(since) } else { first })
    });
    Ok(Json(Coverage {
        logs_began,
        query_logs: StoreCoverage {
            retained_from: oldest_log.map(|hour| crate::util::ts(&hour.max(cutoff))),
            retention_s: Some(settings.retention.short_term.as_secs()),
            sample_s: None,
        },
        metrics: StoreCoverage {
            retained_from: oldest_point
                .and_then(|ms| jiff::Timestamp::from_millisecond(ms).ok())
                .map(|t| crate::util::ts(&t)),
            retention_s: Some(settings.retention.short_term.as_secs()),
            sample_s: Some(30),
        },
        alerts: StoreCoverage {
            retained_from: alerts,
            retention_s: Some(settings.retention.long_term.as_secs()),
            sample_s: None,
        },
        dnssec_results: StoreCoverage {
            retained_from: dnssec,
            retention_s: Some(settings.retention.short_term.as_secs()),
            sample_s: None,
        },
    }))
}

/// `GET rollout`: for every edge, what core publishes against what the edge runs (#119).
async fn rollout(State(s): State<SharedState>) -> ApiResult<Json<crate::edges::rollout::FleetRollout>> {
    Ok(Json(crate::edges::rollout::fleet(&s).await?))
}

/// `POST edges/{id}/update`: install the release core offers.
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
pub struct EdgeUpdateRequest {
    /// Install the offered release although the edge runs a newer one. Without it, a request
    /// that would downgrade the edge is refused (409): after a core rollback an edge keeps its
    /// newer release until an operator decides to bring it back to core's.
    #[serde(default)]
    pub downgrade: bool,
}

async fn edge_update(
    State(s): State<SharedState>,
    ApiPath(id): ApiPath<String>,
    ApiJson(body): ApiJson<EdgeUpdateRequest>,
) -> ApiResult<Json<RequestMade>> {
    let request_id = crate::edges::requests::install_now(&s, &id, body.downgrade).await?;
    Ok(Json(RequestMade { request_id }))
}

async fn edge_flush(
    State(s): State<SharedState>,
    ApiPath(id): ApiPath<String>,
    ApiJson(body): ApiJson<FlushRequest>,
) -> ApiResult<Json<RequestMade>> {
    let request_id = crate::edges::requests::flush(&s, &id, body.provider).await?;
    Ok(Json(RequestMade { request_id }))
}

async fn create_sensor_token(
    State(s): State<SharedState>,
    ApiPath(id): ApiPath<String>,
    ApiJson(_): ApiJson<Value>,
) -> ApiResult<Json<crate::edges::sensor::SensorToken>> {
    Ok(Json(crate::edges::sensor::create(&s, &id).await?))
}

async fn remove_sensor_token(
    State(s): State<SharedState>,
    ApiPath(id): ApiPath<String>,
) -> ApiResult<StatusCode> {
    crate::edges::sensor::remove(&s, &id).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn edge_revoke_allow(
    State(s): State<SharedState>,
    ApiPath((id, allow)): ApiPath<(String, String)>,
    ApiJson(_): ApiJson<Value>,
) -> ApiResult<Json<RequestMade>> {
    let request_id = crate::edges::requests::revoke_allow(&s, &id, &allow).await?;
    Ok(Json(RequestMade { request_id }))
}

async fn edge_grant_allow(
    State(s): State<SharedState>,
    ApiPath(id): ApiPath<String>,
    ApiJson(body): ApiJson<crate::edges::grants::GrantBody>,
) -> ApiResult<Json<crate::edges::grants::GrantAnswer>> {
    let mut answer = crate::edges::grants::create(&s, &id, body).await?;
    answer.grant.device_id = crate::unifi::known_devices(&s)
        .await?
        .id(Some(&answer.grant.edge), answer.grant.device.as_deref());
    Ok(Json(answer))
}

async fn allow_grants(
    State(s): State<SharedState>,
    ApiQuery(q): ApiQuery<crate::edges::grants::GrantQuery>,
) -> ApiResult<Json<Page<crate::edges::grants::AllowGrant>>> {
    let limit = limit_param(q.limit, DEFAULT_LIMIT, MAX_LIMIT)?;
    let after = match &q.cursor {
        None => None,
        Some(c) => Some(decode_cursor(c).ok_or_else(|| ApiError::bad_request("bad cursor"))?),
    };
    let clock = s.clock.clone();
    let (mut items, next) =
        s.db.read(move |c| {
            Ok::<_, anyhow::Error>(crate::edges::grants::list(
                c,
                &q,
                limit,
                after.as_deref(),
                &clock,
            )?)
        })
        .await?;
    let known = crate::unifi::known_devices(&s).await?;
    for g in &mut items {
        g.device_id = known.id(Some(&g.edge), g.device.as_deref());
    }
    Ok(Json(Page {
        items,
        next_cursor: next.map(|k| encode_cursor(&k)),
    }))
}

/// `GET metrics?series=…&window=…&edge=…` (api.md §7).
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
pub struct MetricsQuery {
    /// Series names, comma-separated (at most 32): the MetricSeries names, with map keys and
    /// .p50/.p99/.count added as MetricSeries describes
    pub series: String,
    /// 1h, 6h, 24h or 72h, ending now (default 24h); not with from and to
    #[schemars(extend("enum" = crate::metrics::query::WINDOWS))]
    pub window: Option<String>,
    /// all (default), each, or an edge id
    pub edge: Option<String>,
    #[serde(flatten)]
    pub range: super::range::RangeQuery,
}

/// The heartbeat sample interval: no chart step is finer (A-1).
const SAMPLE_S: i64 = 30;

async fn metrics_chart(
    State(s): State<SharedState>,
    ApiQuery(q): ApiQuery<MetricsQuery>,
) -> ApiResult<Json<crate::metrics::query::Chart>> {
    let now = s.clock.now();
    let range = q.range.parse(q.window.is_some(), now)?;
    let window = q.window.as_deref().unwrap_or("24h");
    let w = crate::metrics::query::Window::parse(window)
        .ok_or_else(|| ApiError::bad_request("window is 1h, 6h, 24h or 72h"))?;
    let series: Vec<String> = q
        .series
        .split(',')
        .map(str::trim)
        .filter(|x| !x.is_empty())
        .map(String::from)
        .collect();
    if series.is_empty() {
        return Err(ApiError::bad_request("name at least one series"));
    }
    let edges = crate::metrics::query::EdgeSel::parse(q.edge.as_deref());
    let retention = crate::util::sat_i64(s.settings().retention.short_term.as_secs());
    let (series2, edges2) = (series.clone(), edges.clone());
    let mut chart = match range {
        None => {
            let now = now.as_millisecond();
            s.metrics_db
                .read(move |c| crate::metrics::query::chart(c, &series2, w, &edges2, now, retention))
                .await?
        }
        Some(r) => {
            let retained = now - jiff::SignedDuration::from_secs(retention);
            let (r, clipped) = r.retained(retained)?;
            let step = super::range::step_for(r.secs(), SAMPLE_S);
            let span =
                crate::metrics::query::ChartSpan::range(r.from.as_millisecond(), r.to.as_millisecond(), step);
            let used = super::range::RangeUsed::new(r, Some(retained), clipped).step(step);
            s.metrics_db
                .read(move |c| crate::metrics::query::chart_span(c, &series2, span, &edges2, used))
                .await?
        }
    };
    // A-2: the lines worth drawing, from today's configuration.
    let reqs: Vec<_> = series
        .iter()
        .filter_map(|x| crate::metrics::query::parse_series(x))
        .collect();
    let known: Vec<String> = s.config.model().await?.edges.keys().cloned().collect();
    let dir = s.data_dir.clone();
    let disk_total = tokio::task::spawn_blocking(move || crate::run::disk_space(&dir))
        .await
        .ok()
        .and_then(Result::ok)
        .map(|(_, total)| total);
    chart.boundaries = crate::metrics::boundaries::for_chart(&s, &reqs, &edges, &known, disk_total);
    Ok(Json(chart))
}

fn fp_from_path(fp: &str) -> ApiResult<String> {
    let hash = picket_api::ids::parse_fingerprint_path(fp).ok_or_else(|| {
        ApiError::bad_request("the key in the path is the fingerprint's hash as unpadded base64url")
    })?;
    Ok(picket_api::ids::fingerprint_from_hash(&hash))
}

async fn list_pending(
    State(s): State<SharedState>,
    ApiQuery(q): ApiQuery<PageQuery>,
) -> ApiResult<Json<Page<PendingEdge>>> {
    // Newest first (`last_seen`), then by key; the cursor is both (#179).
    let items = crate::edges::list_pending(&s.db)
        .await?
        .into_iter()
        .map(|p| ((std::cmp::Reverse(p.last_seen.clone()), p.key.clone()), p))
        .collect();
    let page = page_by(
        items,
        &q,
        |c| {
            let (seen, key) = c.split_once('|')?;
            Some((std::cmp::Reverse(seen.to_string()), key.to_string()))
        },
        |(seen, key)| format!("{}|{key}", seen.0),
    )?;
    Ok(Json(page))
}

#[derive(Clone, Debug, Deserialize, JsonSchema)]
pub struct ApproveEdge {
    pub name: String,
}

async fn approve_pending(
    State(s): State<SharedState>,
    peer: Option<axum::Extension<PeerAddr>>,
    ApiPath(fp): ApiPath<String>,
    ApiJson(body): ApiJson<ApproveEdge>,
) -> ApiResult<Response> {
    let key = fp_from_path(&fp)?;
    // The edge's intent (#71): its name; every setting inherits.
    let edge = serde_json::json!({"name": body.name});
    let out = crate::edges::approve_pending_intent(&s.config, &key, edge, actor(peer)).await?;
    Ok((StatusCode::CREATED, Json(out)).into_response())
}

async fn delete_pending(State(s): State<SharedState>, ApiPath(fp): ApiPath<String>) -> ApiResult<StatusCode> {
    let key = fp_from_path(&fp)?;
    if crate::edges::delete_pending(&s.db, &key).await? {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::not_found("no pending edge with that key"))
    }
}

// ---------------------------------------------------------------------------------------------
// Settings, identity, account

/// Settings with what can't be changed here, and the LAN CA's state.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct SettingsView {
    pub settings: crate::settings::Settings,
    /// The settings' version: pass it as `base_version` to `PUT settings`, which then refuses
    /// the write (409, `settings_changed`) if the settings changed since. It changes with every
    /// write that changes a value (a LAN CA rotation included) or `stored`.
    pub version: String,
    /// The compiled-in release keys (`release_keys`).
    pub release_keys: Vec<String>,
    /// Keys the UI can't change: none now (a `lanca.zones` change rotates the LAN CA root;
    /// see `lanca`).
    pub read_only: Vec<String>,
    /// The LAN CA: its zones, root fingerprint and the state of the last rotation (previous
    /// roots still in use, by which edges).
    pub lanca: crate::lanca::rotation::LancaView,
    /// The settings keys that have a stored value (A-11): a key not listed takes its default,
    /// even where the value shown equals it. `null` in `PUT settings` removes a key's value.
    /// Each schema property says when a change takes effect: `x-picket.applies` `restart`
    /// (when picket-core restarts); a property without it applies at once.
    pub stored: Vec<String>,
    /// `PUT settings`: what the change sets in motion, as a configuration write's
    /// `Outcome.effects`. Null on a read, for an empty patch or a LAN CA
    /// rotation, and where core could not work them out.
    pub effects: Option<crate::config::store::Effects>,
    /// True while independent DNS checks are enabled and paused by provider overlap.
    pub crosscheck_paused: bool,
    /// Provider overlaps currently pausing independent DNS checks (empty when not paused).
    pub crosscheck_conflicts: Vec<crate::config::validate::CrosscheckConflict>,
}

async fn settings_view(state: &SharedState, s: crate::settings::Snapshot) -> ApiResult<SettingsView> {
    let refs = state.config.refs();
    Ok(SettingsView {
        effects: None,
        version: s.version(),
        stored: s.stored.into_iter().collect(),
        settings: s.settings,
        release_keys: crate::settings::release_keys(),
        read_only: Vec::new(),
        lanca: crate::lanca::rotation::view(state).await?,
        crosscheck_paused: refs.crosscheck_paused(),
        crosscheck_conflicts: refs.crosscheck_conflicts.clone(),
    })
}

async fn get_settings(State(s): State<SharedState>) -> ApiResult<Json<SettingsView>> {
    let settings = (*s.settings()).clone();
    Ok(Json(settings_view(&s, settings).await?))
}

/// `PUT settings`' query string.
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SettingsSaveQuery {
    /// `version` from the GET settings the change was made from: the write is refused (409,
    /// `settings_changed`, nothing changes) when the settings changed since. Without it the write
    /// is unconditional.
    pub base_version: Option<String>,
}

/// `PUT settings`. A patch whose `lanca.zones` names other zones than the current root's rotates
/// the LAN CA with the rest of the patch (`lanca::rotation`) when it also names the current root in
/// `lanca.rotate_from`, so a rotation is always asked for explicitly. `lanca.zones: null` asks for
/// the default zones, as `null` resets any other key, and takes the same path. Without
/// `lanca.rotate_from` (or with `null`, which counts as left out, as a patch's null sets nothing
/// that isn't a setting) `422`; with a root that is no longer the current one `409` with code
/// `lanca_root_changed` (`lanca::rotation::ROOT_CHANGED`: reload and decide again); `503` while
/// the clock isn't synchronised, `422` for names the new zones wouldn't cover or any other
/// problem, and nothing changes on a refusal. The same zones (a UI saving the whole object, an old
/// tab's merged form) pass, and `rotate_from` is ignored then. `lanca.zones` or `lanca.rotate_from`
/// sent both nested and dotted is `422` (#1569).
async fn put_settings(
    State(s): State<SharedState>,
    peer: Option<axum::Extension<PeerAddr>>,
    ApiQuery(q): ApiQuery<SettingsSaveQuery>,
    ApiJson(mut patch): ApiJson<Value>,
) -> ApiResult<Json<SettingsView>> {
    let base = q.base_version.filter(|b| !b.is_empty());
    // Both spellings of one key would leave one to be dropped or refused later, depending on the
    // zones: refuse the patch before anything is read from it.
    let mut take = |key: &str| {
        let nested = patch
            .get_mut("lanca")
            .and_then(|l| l.as_object_mut())
            .and_then(|l| l.remove(key));
        let dotted = patch
            .as_object_mut()
            .and_then(|p| p.remove(&format!("lanca.{key}")));
        match (nested, dotted) {
            (Some(_), Some(_)) => Err(ApiError::unprocessable(format!(
                "lanca.{key} is given twice, nested in lanca and as \"lanca.{key}\": send it once. \
                 Nothing changed"
            ))),
            (nested, dotted) => Ok(nested.or(dotted)),
        }
    };
    let zones = take("zones")?;
    let rotate_from = take("rotate_from")?;
    if patch
        .get("lanca")
        .and_then(Value::as_object)
        .is_some_and(|l| l.is_empty())
        && let Some(p) = patch.as_object_mut()
    {
        p.remove("lanca");
    }
    if let Some(z) = zones {
        let z: Vec<String> = if z.is_null() {
            crate::settings::LancaSettings::default().zones
        } else {
            serde_json::from_value(z)
                .map_err(|_| ApiError::unprocessable("lanca.zones is a list of DNS names"))?
        };
        let z = crate::lanca::normalize_zones(&z).map_err(|e| ApiError::unprocessable(format!("{e:#}")))?;
        let current = s.lanca.load_full();
        if !crate::lanca::same_zones(current.zones(), &z) {
            let from = match rotate_from.filter(|f| !f.is_null()) {
                Some(Value::String(f)) => f,
                Some(_) => {
                    return Err(ApiError::unprocessable(
                        "lanca.rotate_from is the current LAN CA root's fingerprint (SHA256:…)",
                    ));
                }
                None => {
                    return Err(ApiError::unprocessable(format!(
                        "lanca.zones {} would replace the LAN CA root (zones {}) with a new one that \
                         every device must trust again. To rotate, send lanca.rotate_from \
                         with the current root's fingerprint (lanca.fingerprint in GET settings) in \
                         the same request; to keep the root, leave lanca.zones out or send its zones. \
                         Nothing changed",
                        z.join(", "),
                        current.zones().join(", ")
                    )));
                }
            };
            let new = crate::lanca::rotation::rotate_from_base(&s, z, patch, from, actor(peer), base).await?;
            if let Err(e) = crate::dnssec::crosscheck::reconcile_pause(&s).await {
                tracing::warn!(error = %format!("{e:#}"), "reconciling crosscheck_paused alert failed");
            }
            return Ok(Json(settings_view(&s, new).await?));
        }
    }
    if patch.as_object().is_some_and(|p| p.is_empty()) {
        // Nothing to write, but a stale base is refused all the same, as any write from it.
        let current = s.config.settings().as_ref().clone();
        crate::config::store::check_settings_base(&current, base.as_deref())?;
        return Ok(Json(settings_view(&s, current).await?));
    }
    let (new, done) = s.config.patch_settings_from(patch, actor(peer), base).await?;
    if let Err(e) = crate::dnssec::crosscheck::reconcile_pause(&s).await {
        tracing::warn!(error = %format!("{e:#}"), "reconciling crosscheck_paused alert failed");
    }
    let effects = crate::edges::effects::committed(&s, &done).await;
    Ok(Json(SettingsView {
        effects,
        ..settings_view(&s, new).await?
    }))
}

/// `POST lanca/rotate`: explicitly replaces the LAN CA root (keeping the current zones when
/// `zones` is omitted or unchanged, or rotating to new `zones`).
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RotateLanca {
    /// The current LAN CA root's fingerprint (`lanca.fingerprint` in `GET settings`), confirming
    /// rotation to a new root that every device must trust again.
    pub rotate_from: String,
    /// Optional permitted DNS zones for the new root; omit to keep the current zones.
    #[serde(default)]
    pub zones: Option<Vec<String>>,
}

async fn rotate_lanca(
    State(s): State<SharedState>,
    peer: Option<axum::Extension<PeerAddr>>,
    ApiQuery(q): ApiQuery<SettingsSaveQuery>,
    ApiJson(body): ApiJson<RotateLanca>,
) -> ApiResult<Json<SettingsView>> {
    let base = q.base_version.filter(|b| !b.is_empty());
    let zones = match body.zones {
        Some(z) => {
            crate::lanca::normalize_zones(&z).map_err(|e| ApiError::unprocessable(format!("{e:#}")))?
        }
        None => crate::lanca::effective_zones(&s.lanca.load(), &s.settings()),
    };
    let new =
        crate::lanca::rotation::rotate_explicit_from_base(&s, zones, body.rotate_from, actor(peer), base)
            .await?;
    Ok(Json(settings_view(&s, new).await?))
}

/// A backup file's schema (`instance/backup`).
fn backup_file_schema(c: &mut super::openapi::Components) -> serde_json::Value {
    c.define("BackupFile", |_| {
        serde_json::json!({
            "type": "string",
            "format": "binary",
            "description": "An instance backup: a tar archive compressed as one zstd frame (decision record 0240). Its first entry is manifest.json; core restores a backup of its own release, and of the earlier ones it upgrades from."
        })
    })
}

/// Core's identity and LAN CA.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct IdentityInfo {
    /// Core's key fingerprint `SHA256:…`, which edges pin.
    pub fingerprint: String,
    pub instance_id: String,
    pub version: String,
    /// The current LAN CA root's zones (`lanca.zones`; a change rotates the root).
    pub lanca_zones: Vec<String>,
    /// The current LAN CA root's fingerprint (`SHA256:` and the hex SHA-256 of its certificate,
    /// as `lanca.fingerprint` in `GET settings`); a rotation replaces it (a `lanca` UI event).
    pub lanca_fingerprint: String,
    /// The current root's download path on the downloads port (`services.root`; also on
    /// `services.downloads_http` when set).
    pub lanca_download: String,
    /// The path on the same ports of the rules file with every Suricata feed's signatures.
    pub suricata_rules: String,
    /// The service ports this run listens on, to link downloads and the metrics export.
    pub services: super::ServiceUrls,
    /// False while no UI is embedded in this build.
    pub ui_embedded: bool,
    /// True when this request came over plain HTTP (`web.tls` `off` when core started; a saved
    /// change applies at the next start): credentials cross the network in clear.
    pub plain_http: bool,
    /// Stable for one Core process, even when a clock correction changes the start time estimate.
    pub boot_id: String,
    /// When this core process started (A-51): no delay that core counts itself (an edge
    /// offline, a condition it watches) is counted from before it.
    pub started_at: String,
    /// The dataset core serves: a new id after each instance recovery (decision record 0240).
    /// A page that read another one discards what it read; its changes, sent with
    /// `X-Picket-Dataset`, are refused (`409 dataset_replaced`).
    pub dataset: String,
}

async fn identity(
    State(s): State<SharedState>,
    conn: Option<axum::Extension<super::ConnTls>>,
    uri: axum::http::Uri,
    headers: axum::http::HeaderMap,
) -> Json<IdentityInfo> {
    // The connection's own scheme: a saved `web.tls` changes the port only at the next start.
    let tls = session::conn_tls(&s, conn.as_ref().map(|c| &c.0));
    let authority = super::protect::request_authority(&uri, &headers);
    let lanca = s.lanca.load();
    let lanca_zones = crate::lanca::effective_zones(&lanca, &s.settings());
    Json(IdentityInfo {
        fingerprint: s.identity.fingerprint.clone(),
        instance_id: s.marker.instance_id.clone(),
        version: picket_api::release_version().into(),
        lanca_zones,
        lanca_fingerprint: lanca.fingerprint(),
        boot_id: s.metrics.core_boot.clone(),
        started_at: crate::util::ts(&s.edges.core_started_at(&s.clock)),
        lanca_download: "/lanca/ca.crt".into(),
        suricata_rules: crate::lists::rules::Target::All.path(),
        services: super::service_urls(&s, authority.as_deref(), tls),
        ui_embedded: super::assets::embedded(),
        plain_http: !tls,
        dataset: s.recovery.dataset.clone(),
    })
}

/// The signed-in account's details and saved UI preferences.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct AccountView {
    /// The account name (`admin`).
    pub user: String,
    /// What verified its credentials (`local`).
    pub provider: String,
    /// Saved UI theme override (`light` or `dark`), or `null` to follow the browser.
    pub theme: Option<super::auth::UiTheme>,
    /// Whether tables show Compact rows; `false`, the default, is normal density.
    pub compact_rows: bool,
    /// True while the account still uses the generated initial password from `picket-core init`.
    pub initial_password: bool,
    /// When the local password was last set (RFC 3339), if stored by core.
    pub password_changed_at: Option<String>,
}

/// The `theme` of `PUT account/preferences`: `light`, `dark`, or `null` to follow the browser.
#[derive(Clone, Copy, Debug, PartialEq, Eq, JsonSchema)]
#[schemars(transparent)]
pub struct ThemeChoice(pub Option<super::auth::UiTheme>);

impl<'de> Deserialize<'de> for ThemeChoice {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;

        impl serde::de::Visitor<'_> for Visitor {
            type Value = ThemeChoice;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("`\"light\"`, `\"dark\"`, or `null`")
            }

            fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(ThemeChoice(None))
            }

            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                match v {
                    "light" => Ok(ThemeChoice(Some(super::auth::UiTheme::Light))),
                    "dark" => Ok(ThemeChoice(Some(super::auth::UiTheme::Dark))),
                    other => Err(E::unknown_variant(other, &["light", "dark"])),
                }
            }
        }

        // `deserialize_any` rejects a missing field while still accepting explicit `null`.
        deserializer.deserialize_any(Visitor)
    }
}

/// Request body for `PUT account/preferences`: the preferences to change, at least one. A field
/// left out keeps its saved value, so saving one preference never overwrites another.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(transform = preference_fields, extend("minProperties" = 1))]
pub struct AccountPreferences {
    /// Theme override (`light` or `dark`), or `null` to follow the browser.
    #[serde(default, deserialize_with = "present")]
    #[schemars(with = "ThemeChoice")]
    pub theme: Option<ThemeChoice>,
    /// Whether tables show Compact rows.
    #[serde(default, deserialize_with = "present")]
    #[schemars(with = "bool")]
    pub compact_rows: Option<bool>,
}

/// A left-out field keeps its preference: it has no default value to send.
fn preference_fields(schema: &mut schemars::Schema) {
    let props = schema
        .get_mut("properties")
        .and_then(serde_json::Value::as_object_mut);
    for prop in props.into_iter().flat_map(|p| p.values_mut()) {
        if let Some(prop) = prop.as_object_mut() {
            prop.remove("default");
        }
    }
}

/// A field present in the body: only a missing field leaves its preference alone. A `theme` of
/// `null` clears the theme; `compact_rows` refuses `null`.
fn present<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

fn account_view(who: &session::Authenticated, rec: super::auth::AccountRecord) -> AccountView {
    AccountView {
        user: who.identity.subject.clone(),
        provider: who.identity.provider.as_str().to_string(),
        theme: rec.theme,
        compact_rows: rec.compact_rows,
        initial_password: rec.initial_password,
        password_changed_at: (!rec.changed_at.is_empty()).then_some(rec.changed_at),
    }
}

async fn get_account(
    State(s): State<SharedState>,
    auth: Option<axum::Extension<session::Authenticated>>,
) -> Result<Json<AccountView>, ApiError> {
    let Some(axum::Extension(who)) = auth else {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "unauthenticated",
            "sign in first",
        ));
    };
    let rec = s.auth.account(&who.identity).await?;
    Ok(Json(account_view(&who, rec)))
}

async fn put_account_preferences(
    State(s): State<SharedState>,
    auth: Option<axum::Extension<session::Authenticated>>,
    ApiJson(body): ApiJson<AccountPreferences>,
) -> Result<Json<AccountView>, ApiError> {
    let Some(axum::Extension(who)) = auth else {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "unauthenticated",
            "sign in first",
        ));
    };
    if body.theme.is_none() && body.compact_rows.is_none() {
        return Err(ApiError::unprocessable(
            "name at least one preference: theme or compact_rows",
        ));
    }
    let change = super::auth::PreferenceChange {
        theme: body.theme.map(|t| t.0),
        compact_rows: body.compact_rows,
    };
    let rec = s.auth.set_preferences(&who.identity, change).await?;
    Ok(Json(account_view(&who, rec)))
}

/// The largest `POST account/password` body: two passwords of [`super::auth::MAX_PASSWORD`]
/// bytes even with every character `\u`-escaped, and the rest of the object.
pub const PASSWORD_CHANGE_BODY_LIMIT: usize = 16 * 1024;

#[derive(Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PasswordChange {
    /// The password now.
    pub current: String,
    /// Non-empty, at most 1024 bytes, no control characters.
    pub new: String,
}

impl std::fmt::Debug for PasswordChange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PasswordChange").finish_non_exhaustive()
    }
}

/// `POST account/password`: the signed-in administrator's current password is checked like a
/// sign-in (the failed-sign-in limit and its count), then replaced (`AuthState::set_password`:
/// `409` when another change came first). Every session ends and this browser gets a new one in
/// `Set-Cookie`.
async fn change_password(
    State(s): State<SharedState>,
    peer: Option<axum::Extension<PeerAddr>>,
    conn: Option<axum::Extension<super::ConnTls>>,
    auth: Option<axum::Extension<session::Authenticated>>,
    headers: axum::http::HeaderMap,
    ApiJson(body): ApiJson<PasswordChange>,
) -> Result<Response, ApiError> {
    let Some(axum::Extension(who)) = auth else {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "unauthenticated",
            "sign in first",
        ));
    };
    if who.identity.provider != super::auth::Provider::Local {
        return Err(ApiError::forbidden("this account's password isn't kept by core"));
    }
    // A new password that breaks the rules is refused before the current one costs a check.
    super::auth::check_new_password(&body.new).map_err(ApiError::unprocessable)?;
    let ip = peer
        .map(|p| p.0.0.ip())
        .unwrap_or(std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED));
    let current = match s.auth.verify(ip, &who.identity.subject, &body.current).await {
        Ok(v) => v,
        Err(super::auth::Refused::Failed) => {
            return Err(ApiError::forbidden("the current password is wrong"));
        }
        Err(r) => return Ok(session::refused(r)),
    };
    let settings_state = s.clone();
    let (token, _) = s
        .auth
        .set_password_with(
            &s.data_dir,
            current,
            &body.new,
            move || session::PolicySnapshot::from_settings(settings_state.settings()),
            Some(ip.to_string()),
        )
        .await?;
    tracing::info!(peer = %ip, "the UI admin password changed: every other session ended");
    let tls = session::conn_tls(&s, conn.as_ref().map(|c| &c.0));
    let mut r = StatusCode::NO_CONTENT.into_response();
    r.headers_mut().insert(
        axum::http::header::SET_COOKIE,
        session::set_cookie(tls, session::https_page(&headers), &token),
    );
    Ok(r)
}

// ---------------------------------------------------------------------------------------------
// Config issues, journal, export

async fn config_issues(State(s): State<SharedState>) -> ApiResult<Json<Page<Issue>>> {
    Ok(Json(Page {
        items: s.config.issues().await?,
        next_cursor: None,
    }))
}

/// One journal row (diffs are redacted).
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct ConfigChange {
    pub id: i64,
    pub at: String,
    pub source_ip: Option<String>,
    pub entity: String,
    pub entity_id: String,
    pub diff: Value,
}

/// The longest `entity` and `entity_id` filters.
const MAX_ENTITY: usize = 64;
const MAX_ENTITY_ID: usize = 256;

/// `GET config-changes`: the change journal, newest first, optionally of one object and in a
/// range (A-32, A-1).
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
pub struct ConfigChangeQuery {
    /// The `next_cursor` of the previous page.
    #[schemars(length(min = 1))]
    pub cursor: Option<String>,
    /// Items per page (default 100, 1 to 500; else 400).
    #[schemars(range(min = 1, max = MAX_LIMIT))]
    pub limit: Option<usize>,
    /// Only changes of this kind of object (`profile`, `feed`, `settings`, …: the rows'
    /// `entity`).
    #[schemars(length(max = MAX_ENTITY))]
    pub entity: Option<String>,
    /// Only changes of this object (with `entity`; the rows' `entity_id`).
    #[schemars(length(max = MAX_ENTITY_ID))]
    pub entity_id: Option<String>,
    #[serde(flatten)]
    pub range: super::range::RangeQuery,
}

/// A page of the journal, with the range it covers when one was asked for.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct ConfigChangePage {
    pub items: Vec<ConfigChange>,
    /// Pass as `cursor` for the next page; null on the last page.
    pub next_cursor: Option<String>,
    /// The range read; null without `from`. The journal keeps changes for
    /// `retention.short_term`: a range from before that is clipped, one wholly before it is
    /// `422 range_not_retained`.
    pub range: Option<super::range::RangeUsed>,
}

async fn config_changes(
    State(s): State<SharedState>,
    ApiQuery(q): ApiQuery<ConfigChangeQuery>,
) -> ApiResult<Json<ConfigChangePage>> {
    let page = PageQuery {
        cursor: q.cursor.clone(),
        limit: q.limit,
    };
    let limit = page.limit()?;
    let before: i64 = match page.after()? {
        Some(c) => c.parse().map_err(|_| ApiError::bad_request("bad cursor"))?,
        None => i64::MAX,
    };
    let entity = q.entity.clone().filter(|e| !e.is_empty());
    let entity_id = q.entity_id.clone().filter(|e| !e.is_empty());
    if entity_id.is_some() && entity.is_none() {
        return Err(ApiError::bad_request("entity_id is only taken with entity"));
    }
    if entity.as_ref().is_some_and(|e| e.len() > MAX_ENTITY)
        || entity_id.as_ref().is_some_and(|e| e.len() > MAX_ENTITY_ID)
    {
        return Err(ApiError::bad_request("entity and entity_id: names"));
    }
    let now = s.clock.now();
    let retention = crate::util::sat_i64(s.settings().retention.short_term.as_secs());
    let retained = now - jiff::SignedDuration::from_secs(retention);
    let range = match q.range.parse(false, now)? {
        Some(r) => Some(r.retained(retained)?),
        None => None,
    };
    let (from, to) = (
        range.map(|(r, _)| crate::util::ts(&r.from)),
        range.map(|(r, _)| crate::util::ts(&r.to)),
    );
    let rows: Vec<ConfigChange> =
        s.db.read(move |c| {
            let mut st = c.prepare(
                "SELECT id, at, source_ip, entity, entity_id, diff_json FROM config_changes
                 WHERE id < ?1 AND (?3 IS NULL OR entity = ?3) AND (?4 IS NULL OR entity_id = ?4)
                   AND (?5 IS NULL OR at >= ?5) AND (?6 IS NULL OR at < ?6)
                 ORDER BY id DESC LIMIT ?2",
            )?;
            let v = st
                .query_map(
                    rusqlite::params![before, limit + 1, entity, entity_id, from, to],
                    |r| {
                        let entity: String = r.get(3)?;
                        let raw_diff: Value =
                            serde_json::from_str(&r.get::<_, String>(5)?).unwrap_or(Value::Null);
                        let diff = crate::config::journal::redact_stored_diff(&entity, &raw_diff);
                        Ok(ConfigChange {
                            id: r.get(0)?,
                            at: r.get(1)?,
                            source_ip: r.get(2)?,
                            entity,
                            entity_id: r.get(4)?,
                            diff,
                        })
                    },
                )?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok::<_, crate::error::CoreError>(v)
        })
        .await?;
    let mut items = rows;
    let next_cursor = if items.len() > limit {
        items.truncate(limit);
        items.last().map(|r| encode_cursor(&r.id.to_string()))
    } else {
        None
    };
    Ok(Json(ConfigChangePage {
        items,
        next_cursor,
        range: range.map(|(r, clipped)| super::range::RangeUsed::new(r, Some(retained), clipped)),
    }))
}

// ---------------------------------------------------------------------------------------------
// Alerts

#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
pub struct AlertQuery {
    #[serde(flatten)]
    pub filter: AlertFilter,
    /// From and to: alerts whose `[first_seen, last_seen]` overlaps the range (A-1).
    #[serde(flatten)]
    pub range: super::range::RangeQuery,
    // Not a flattened `PageQuery`: a flattened number arrives as text, which the query string
    // deserializer can't read as one.
    /// The `next_cursor` of the previous page.
    #[schemars(length(min = 1))]
    pub cursor: Option<String>,
    /// Items per page (default 100, 1 to 500; else 400).
    #[schemars(range(min = 1, max = MAX_LIMIT))]
    pub limit: Option<usize>,
}

async fn list_alerts(
    State(s): State<SharedState>,
    ApiQuery(mut q): ApiQuery<AlertQuery>,
) -> ApiResult<Json<RangedPage<Alert>>> {
    if q.filter
        .kind
        .as_deref()
        .is_some_and(|k| !crate::alerts::is_known_kind(k))
    {
        return Err(ApiError::bad_request("kind: an alert kind (GET alert-kinds)"));
    }
    let range = q.range.parse(false, s.clock.now())?;
    q.filter.overlaps = range.map(|r| (crate::util::ts(&r.from), crate::util::ts(&r.to)));
    let page = PageQuery {
        cursor: q.cursor.clone(),
        limit: q.limit,
    };
    let limit = page.limit()?;
    let after = match page.after()? {
        Some(c) => {
            Some(crate::alerts::AlertCursor::parse(&c).ok_or_else(|| ApiError::bad_request("bad cursor"))?)
        }
        None => None,
    };
    let mut items = s.alerts.list(q.filter, after, limit + 1).await?;
    let next_cursor = if items.len() > limit {
        items.truncate(limit);
        items
            .last()
            .map(|a| encode_cursor(&crate::alerts::AlertCursor::of(a).encode()))
    } else {
        None
    };
    // Open alerts stay indefinitely; resolved alerts age out under retention.long_term from resolved_at.
    Ok(Json(RangedPage {
        items,
        next_cursor,
        range: range.map(|r| super::range::RangeUsed::new(r, None, false)),
    }))
}

#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct AlertDetail {
    pub alert: Alert,
    /// Every raise and resolve core keeps: the first row and the newest, 1,000 in all.
    pub history: Vec<HistoryEntry>,
    /// History rows core dropped between the first row and the kept newest (A-61): 0 when
    /// `history` is whole, else the gap after its first row.
    pub history_dropped: i64,
    /// The device context of the edge's record that raised the alert first, worked
    /// out at that record's time and kept with the alert (#729); null otherwise.
    pub device_context: Option<crate::unifi::topology::DeviceContext>,
    /// The controller's ID now of the device the alert's `details.device` names by its MAC; null
    /// when it names none, or none lists it.
    pub device_id: Option<String>,
}

async fn get_alert(State(s): State<SharedState>, ApiPath(id): ApiPath<i64>) -> ApiResult<Json<AlertDetail>> {
    let (alert, history, history_dropped, device_context) =
        s.db.read(move |c| {
            let tx = c.unchecked_transaction()?;
            let (alert, history, history_dropped) = crate::alerts::Alerts::get_in(&tx, id)?;
            let device_context = crate::unifi::topology::load(&tx, id)?;
            tx.commit()?;
            Ok::<_, crate::error::CoreError>((alert, history, history_dropped, device_context))
        })
        .await?;
    let text = |k: &str| alert.details.get(k).and_then(Value::as_str);
    let edge = text("edge").or(alert.edge.as_deref());
    let device_id = crate::unifi::known_devices(&s).await?.id(edge, text("device"));
    Ok(Json(AlertDetail {
        device_id,
        alert,
        history,
        history_dropped,
        device_context,
    }))
}

async fn resolve_alert(State(s): State<SharedState>, ApiPath(id): ApiPath<i64>) -> ApiResult<Json<Alert>> {
    Ok(Json(s.alerts.resolve_id(id).await?))
}

async fn reopen_alert(State(s): State<SharedState>, ApiPath(id): ApiPath<i64>) -> ApiResult<Json<Alert>> {
    Ok(Json(s.alerts.reopen_id(id).await?))
}

async fn delete_alert(State(s): State<SharedState>, ApiPath(id): ApiPath<i64>) -> ApiResult<StatusCode> {
    match s.alerts.delete(vec![id]).await? {
        0 => Err(ApiError::not_found(format!("no alert {id}"))),
        _ => Ok(StatusCode::NO_CONTENT),
    }
}

#[derive(Clone, Debug, Deserialize, JsonSchema)]
pub struct AlertIds {
    pub ids: Vec<i64>,
}

#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct Deleted {
    pub deleted: usize,
}

async fn delete_alerts(
    State(s): State<SharedState>,
    ApiJson(body): ApiJson<AlertIds>,
) -> ApiResult<Json<Deleted>> {
    Ok(Json(Deleted {
        deleted: s.alerts.delete(body.ids).await?,
    }))
}

// ---------------------------------------------------------------------------------------------
// Jobs

#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct JobsView {
    /// Identifies this running scheduler instance (changes on core restart or instance recovery),
    /// scoping `snapshot_seq` so snapshots from different processes are never ordered together.
    pub snapshot_epoch: String,
    /// Monotonic snapshot sequence within `snapshot_epoch`, updated atomically with every field of
    /// `JobsView` so `GET jobs` and `job` WebSocket frames compare cleanly.
    pub snapshot_seq: u64,
    pub light_depth: usize,
    pub light_dropped: u64,
    pub heavy_depth: usize,
    pub heavy_dropped: u64,
    pub heavy_completed: u64,
    pub heavy_failed: u64,
    pub heavy_running: Option<String>,
}

/// The lanes' state now (`GET jobs`, and each `job` event's fields).
pub fn jobs_view(s: &crate::state::AppState) -> JobsView {
    let snap = s.scheduler.snapshot();
    JobsView {
        snapshot_epoch: snap.epoch,
        snapshot_seq: snap.seq,
        light_depth: snap.light_depth,
        light_dropped: snap.light_dropped,
        heavy_depth: snap.heavy_depth,
        heavy_dropped: snap.heavy_dropped,
        heavy_completed: snap.heavy_completed,
        heavy_failed: snap.heavy_failed,
        heavy_running: snap.heavy_running,
    }
}

async fn jobs(State(s): State<SharedState>) -> Json<JobsView> {
    Json(jobs_view(&s))
}

async fn openapi() -> Response {
    (
        [(axum::http::header::CONTENT_TYPE, "application/json")],
        super::openapi::document_json(),
    )
        .into_response()
}

async fn browser_lists(State(s): State<SharedState>) -> ApiResult<Json<Vec<crate::lists::ListView>>> {
    Ok(Json(crate::lists::views(&s).await?))
}

async fn not_found() -> ApiError {
    ApiError::not_found("no such UI API endpoint")
}

/// A method the route doesn't take: `405` in the API's error shape (api.md §7); axum adds the
/// route's `Allow`.
async fn method_not_allowed(method: axum::http::Method) -> ApiError {
    ApiError::new(
        StatusCode::METHOD_NOT_ALLOWED,
        "method_not_allowed",
        format!("this UI API endpoint doesn't take {method}"),
    )
}

/// Every `/api/ui/v1` route with its OpenAPI operation (`web::openapi`): the router serves them
/// and the document describes them.
pub fn routes() -> Routes {
    let mut r = Routes::new()
        .route(
            Op::get("/openapi.json", "getOpenApi", "This document: the UI API's OpenAPI 3.1 contract", "system")
                .ok_with(|_| json!({"type": "object", "description": "An OpenAPI 3.1 document."})),
            openapi,
        )
        .route(
            Op::get(
                "/events",
                "uiEvents",
                "The UI WebSocket: a GET with the WebSocket upgrade headers and the page's own Origin; each text frame is one UiEventFrame",
                "system",
            )
            .status("101")
            .status_desc("Switching Protocols: the connection is a WebSocket of UiEventFrame text frames")
            .ok_with(super::events::frame_schema)
            .err_plain("400", "The request isn't a WebSocket upgrade (the `Connection`, `Upgrade`, `Sec-WebSocket-Version` or `Sec-WebSocket-Key` header is missing or wrong).")
            .err_plain("403", "`forbidden: bad Origin`: the Origin isn't the page's own (`https://` and the Host; `http://` with web.tls off).")
            .err_plain("503", "`too many event streams` (`text/plain`): core already serves as many UI WebSockets as it allows.")
            .err("503", "`unavailable` (`application/json`): the session policy is updating; try again after `Retry-After`."),
            super::events::upgrade,
        )
        .route(
            Op::get(
                "/coverage",
                "getCoverage",
                "What each time-scoped store holds now: the oldest instant kept and the retention (A-1)",
                "system",
            )
            .ok::<Coverage>(),
            coverage,
        )
        .route(
            Op::get("/identity", "getIdentity", "Core's identity fingerprint and LAN CA", "system").ok::<IdentityInfo>(),
            identity,
        )
        .route(
            Op::get(
                "/instance/backup",
                "downloadBackup",
                "A backup of the instance (decision record 0240): a .tar.zst archive of a snapshot of core.db and the files it names, with core's identity, the LAN CA and secrets.key, streamed as it is written. It holds key material: keep it as private as the data directory. 409 while another backup is downloaded; 507 without room on the data disk for the snapshot; a download that takes no data for 60 s is ended and fails",
                "settings",
            )
            .ok_raw(crate::recovery::api::MEDIA, backup_file_schema)
            .err("409", "Another backup is being downloaded (`busy`).")
            .err("507", "The data disk has too little free space for the backup's snapshot."),
            crate::recovery::api::get_backup,
        )
        .route(
            Op::get(
                "/instance/recovery",
                "getRecovery",
                "Recent instance recoveries and core upgrades (decision record 0240)",
                "settings",
            )
            .ok::<crate::recovery::api::RecoveryView>(),
            crate::recovery::api::get_recovery,
        )
        .route(
            Op::get("/settings", "getSettings", "All settings", "settings").ok::<SettingsView>(),
            get_settings,
        )
        .route(
            Op::put(
                "/settings",
                "putSettings",
                "Change settings: a partial nested object; null resets a key. Other lanca.zones rotate the LAN CA root with the rest of the patch, only together with lanca.rotate_from naming the current root's fingerprint (422 without it or with null; 409 lanca_root_changed when it is no longer the current root; 503 while core's clock isn't synchronised; 422 for names in use the new zones wouldn't cover, or any other problem; nothing changes on a refusal). The current zones, sent again, change nothing",
                "settings",
            )
            .query::<SettingsSaveQuery>()
            .body_with(openapi::settings_patch)
            .ok::<SettingsView>()
            .err(
                "409",
                "Refused, by `error.code`: `settings_changed`: base_version is no longer the settings' version (another write changed them since they were read): load GET settings again and make the change on the current values. A LAN CA rotation was refused: `lanca_root_changed`: lanca.rotate_from no longer names the current root (another change replaced it): reload GET settings and decide again. What listeners serve never holds a rotation up (lanca.listeners shows it). Nothing changed.",
            )
            .err(
                "422",
                "`invalid` or `validation`: other lanca.zones without lanca.rotate_from (or with null), zones a LAN CA can't hold, names in use the new zones wouldn't cover, a delay in alerts.delays for a kind that takes none (delay.applicable false in GET alert-kinds; the issue names the kind), or any other problem with the patch. Nothing changed.",
            )
            .err(
                "503",
                "`unavailable`: core's wall clock isn't synchronised, so no new LAN CA root is made (lanca.clock_synced). Nothing changed.",
            ),
            put_settings,
        )
        .route(
            Op::post(
                "/lanca/rotate",
                "rotateLanca",
                "Explicitly replace the LAN CA root, keeping the current zones when zones is omitted or unchanged, or switching to new zones; requires rotate_from naming the current root's fingerprint",
                "settings",
            )
            .query::<SettingsSaveQuery>()
            .body::<RotateLanca>()
            .ok::<SettingsView>()
            .err(
                "409",
                "`lanca_root_changed` when rotate_from no longer names the current root, or `settings_changed` when base_version is stale. Nothing changed.",
            )
            .err(
                "422",
                "`invalid` or `validation`: empty or invalid zones, or names in use the new zones would not cover. Nothing changed.",
            )
            .err(
                "503",
                "`unavailable`: core's wall clock isn't synchronised, so no new LAN CA root is made. Nothing changed.",
            ),
            rotate_lanca,
        )
        .route_with(
            Op::post(
                "/session",
                "signIn",
                "Sign in (needs no session): checks the password and starts a session, whose token comes only in the HttpOnly session cookie (`__Host-picket-session` over TLS, `picket-session` with web.tls off; SameSite=Strict). A session the request presented ends",
                "session",
            )
            .public()
            .body::<session::Login>()
            .ok::<session::SessionView>()
            .err(
                "400",
                "`bad_request`: the request carried more than 32 matching session cookies; nothing changed.",
            )
            .err(
                "401",
                "`invalid_credentials`: wrong user or password, counted toward the failed-sign-in limit (5 in a minute from one address block it for a minute).",
            )
            .err(
                "429",
                "`too_many_requests`: this address is blocked after failed sign-ins, or has too many sign-ins checking at once (`Retry-After`).",
            )
            .err(
                "503",
                "Too many concurrent password checks (`busy`) or a session policy update (`unavailable`). Both responses include `Retry-After`.",
            )
            .err("413", "`bad_body`: the body is over 8 KiB."),
            session::login,
            // Read before any session: a small bound, so stalled sign-ins can't hold much memory.
            |m| m.layer(axum::extract::DefaultBodyLimit::max(session::SIGN_IN_BODY_LIMIT)),
        )
        .route(
            Op::get(
                "/session",
                "getSession",
                "The session this request used: who, since when, and when it ends at the latest (401 when signed out). With activity=false the read doesn't renew the session's idle time",
                "session",
            )
            .query::<session::SessionQuery>()
            .ok::<session::SessionView>(),
            session::current,
        )
        .route(
            Op::delete(
                "/session",
                "signOut",
                "Sign out (needs no session): ends every session the request presents, if any, and clears its cookie. Only this 204 confirms the sign-out. With session, nothing is ended unless every current session presented is the one it names",
                "session",
            )
            .public()
            .query::<session::SignOutQuery>()
            .no_content()
            .err(
                "400",
                "`bad_request`: the request carried more than 32 matching session cookies, and no cookie was set. Without `session`, sessions within the first 32 were ended, but complete sign-out could not be confirmed; with `session`, nothing was signed out.",
            )
            .err("409", "`session_mismatch`: the request presents a current session other than the one `session` names (another tab signed in since, replacing or beside it); nothing was signed out and no cookie was set. `session_unconfirmed`: the request presents no cookie for the session `session` names, so core couldn't confirm it ended; nothing was signed out and no cookie was set.")
            .err(
                "503",
                "`unavailable`: with `session`, a session policy update kept core from telling whether another presented session is current. Nothing was signed out; includes `Retry-After`.",
            ),
            session::logout,
        )
        .route(
            Op::get(
                "/account",
                "getAccount",
                "The signed-in account's details, first-run initial-password status, and saved UI preferences (theme, Compact rows)",
                "account",
            )
            .ok::<AccountView>(),
            get_account,
        )
        .route(
            Op::put(
                "/account/preferences",
                "putAccountPreferences",
                "Save the signed-in account's UI preferences named in the body (theme: null follows the browser); the others are kept",
                "account",
            )
            .body::<AccountPreferences>()
            .ok::<AccountView>()
            .err(
                "422",
                "`invalid`: the body names no preference, or a value core doesn't take; nothing was saved.",
            ),
            put_account_preferences,
        )
        .route_with(
            Op::post(
                "/account/password",
                "changePassword",
                "Change the admin password; the current password is checked like a sign-in. Every session ends, and this browser gets a new one in the response's Set-Cookie",
                "account",
            )
            .body::<PasswordChange>()
            .no_content()
            .err(
                "403",
                "`forbidden`: the current password is wrong (counted toward the failed-sign-in limit). Nothing changed.",
            )
            .err(
                "409",
                "`conflict`: another change replaced the password after the current one was checked. Nothing changed; every session has ended with that change.",
            )
            .err(
                "422",
                "`invalid`: the new password breaks the rules (non-empty, at most 1024 bytes, no control characters). Nothing changed.",
            )
            .err(
                "429",
                "`too_many_requests`: this address is blocked after failed sign-ins, or has too many checks at once (`Retry-After`).",
            )
            .err(
                "503",
                "Too many concurrent password checks (`busy`) or a session policy update (`unavailable`). Both responses include `Retry-After`.",
            )
            .err("413", "`bad_body`: the body is over 16 KiB."),
            change_password,
            |m| m.layer(axum::extract::DefaultBodyLimit::max(PASSWORD_CHANGE_BODY_LIMIT)),
        )
        .route(
            Op::get(
                "/config/issues",
                "getConfigIssues",
                "Current configuration problems, all in one page (no cursor or limit)",
                "settings",
            )
            .ok_with(issue_page),
            config_issues,
        )
        .route(
            Op::get(
                "/config-changes",
                "listConfigChanges",
                "The change journal, newest first; of one object with entity and entity_id, in a range with from and to",
                "settings",
            )
            .query::<ConfigChangeQuery>()
            .ok::<ConfigChangePage>(),
            config_changes,
        )
        .route(
            Op::get(
                "/secrets",
                "listSecrets",
                "Secrets by name, never their values (write-only): the source that provides each, its revision, and where it stands on each edge that needs it (applied once the edge reports using that revision)",
                "secrets",
            )
            .query::<PageQuery>()
            .ok_with(openapi::page::<crate::edges::secrets::SecretView>),
            list_secrets,
        )
        .route(
            Op::put(
                "/secrets/{name}",
                "putSecret",
                "Create or update a local secret's value and/or display name: setting value produces a new revision sent sealed to each edge that needs it; updating only display_name preserves the stored value, revision and `${secret:name}` references (409 secret_exists when create_only=true and a local secret exists; 409 read_only_source for a name another source provides)",
                "secrets",
            )
            .query::<SecretPutQuery>()
            .body::<SecretValue>()
            .ok::<SecretMeta>()
            .err(
                "409",
                "Refused, by `error.code`: `secret_exists` when `create_only=true` and a local secret already exists, or `read_only_source` for a name another source provides.",
            ),
            put_secret,
        )
        .route(
            Op::delete(
                "/secrets/{name}",
                "deleteSecret",
                "Delete a secret (409 while a provider names it; 409 read_only_source for a name another source provides)",
                "secrets",
            )
            .no_content(),
            delete_secret,
        )
        .route(
            Op::get("/edges", "listEdges", "Edges with their status", "edges")
                .query::<PageQuery>()
                .ok_with(openapi::page::<EdgeView>),
            list_edges,
        )
        .route(
            Op::post("/edges", "addEdge", "Add an edge by name and key", "edges")
                .description(intent_body("edge", "edges", &[]))
                .body::<EdgeDef>()
                .ok::<Outcome>()
                .status("201"),
            add_edge,
        )
        .route(
            Op::get("/edges/pending", "listPendingEdges", "Unknown keys that tried to connect, newest first (last_seen)", "edges")
                .query::<PageQuery>()
                .ok_with(openapi::page::<PendingEdge>),
            list_pending,
        )
        .route(
            Op::delete("/edges/pending/{fp}", "deletePendingEdge", "Forget a pending key", "edges")
                .pattern_param("fp", FINGERPRINT_PATH_PATTERN)
                .no_content(),
            delete_pending,
        )
        .route(
            Op::post(
                "/edges/pending/{fp}/approve",
                "approvePendingEdge",
                "Approve a pending key as a new edge",
                "edges",
            )
            .pattern_param("fp", FINGERPRINT_PATH_PATTERN)
            .body::<ApproveEdge>()
            .ok::<Outcome>()
            .status("201"),
            approve_pending,
        )
        .route(
            Op::get("/edges/{id}", "getEdge", "One edge", "edges").ok::<EdgeView>(),
            get_edge,
        )
        .route(
            Op::put("/edges/{id}", "putEdge", "Replace an edge's settings (or key)", "edges")
                .description(intent_body("edge", "edges", &[]))
                .query::<IntentSaveQuery>()
                .err("409", "`intent_changed`: base_revision no longer matches the edge; read its resolved view again. Nothing changed.")
                .body::<EdgeDef>()
                .ok::<Outcome>(),
            update_edge,
        )
        .route(
            Op::delete("/edges/{id}", "deleteEdge", "Delete an edge", "edges").ok::<Outcome>(),
            delete_edge,
        )
        .route(
            Op::get(
                "/edges/{id}/config",
                "previewEdgeConfig",
                "The config core serves the edge now, the manifest naming it, and why a newer config is held back",
                "edges",
            )
            .ok::<ConfigPreview>(),
            edge_config,
        )
        .route(
            Op::get(
                "/rollout",
                "getRollout",
                "Per edge: each config, bundle head and verdict-set head core names, whether the edge runs it, and why not yet",
                "edges",
            )
            .ok::<crate::edges::rollout::FleetRollout>(),
            rollout,
        )
        .route(
            Op::get(
                "/edges/{id}/status",
                "getEdgeStatus",
                "The edge's live state: session, last heartbeat, conditions, convergence, versions, requests",
                "edges",
            )
            .ok::<crate::edges::status::EdgeStatusView>(),
            edge_status,
        )
        .route(
            Op::post(
                "/edges/{id}/update",
                "updateEdge",
                "Update: install the offered release now (release.install_now); a downgrade only with `downgrade`",
                "edges",
            )
            .body::<EdgeUpdateRequest>()
            .ok::<RequestMade>()
            .err(
                "409",
                "`would_downgrade`: the edge runs a newer release than core offers and `downgrade` wasn't true; `conflict`: core offers no release, or none for the edge's architecture, or the edge's architecture isn't known yet. Nothing was requested.",
            ),
            edge_update,
        )
        .route(
            Op::post(
                "/edges/{id}/flush",
                "flushEdge",
                "Flush the edge's DNS cache, or one lookup provider's RAM tier (409 not_on_edge for a provider the edge doesn't run: no profile uses it for lookups while answering)",
                "edges",
            )
            .body::<FlushRequest>()
            .ok::<RequestMade>(),
            edge_flush,
        )
        .route(
            Op::post(
                "/edges/{id}/sensor-token",
                "createSensorToken",
                "Make a token for the network sensor that sends the edge the names it sees, shown this once; one made before stops working once the edge runs the new config",
                "edges",
            )
            .body_with(openapi::empty)
            .ok::<crate::edges::sensor::SensorToken>(),
            create_sensor_token,
        )
        .route(
            Op::delete(
                "/edges/{id}/sensor-token",
                "removeSensorToken",
                "Take the edge's network sensor its access: the edge takes no names once it runs the new config",
                "edges",
            )
            .no_content(),
            remove_sensor_token,
        )
        .route(
            Op::post(
                "/edges/{id}/allows/{allow}/revoke",
                "revokeAllow",
                "Revoke a temporary allow on the edge (unknown ids count toward the 1,024 pending-revoke limit)",
                "edges",
            )
            .body_with(openapi::empty)
            .ok::<RequestMade>()
            .err("409", "`revoke_list_full`: this edge already has 1,024 pending revokes; retry after acknowledgement or a logged end. `conflict`: the allow has already ended."),
            edge_revoke_allow,
        )
        .route(
            Op::post(
                "/edges/{id}/allows",
                "grantAllow",
                "Ask the edge for a temporary allow lifting a logged block (A-26): listed in its config object until it reports the allow made or refused (GET allow-grants); 200 with the record's live grant (created: false) when it has one",
                "edges",
            )
            .body::<crate::edges::grants::GrantBody>()
            .ok::<crate::edges::grants::GrantAnswer>()
            .err(
                "409",
                "`not_a_block`: the record is not a block with a block id; `profile_gone`: its profile no longer exists; `too_long`: over the profile's temporary_allows.max_duration; `config_held`: core holds back a newer configuration, and the one the edge runs doesn't permit this allow; `too_many_grants`: as many grants as an edge's object carries already wait. Nothing was asked for.",
            )
            .err(
                "403",
                "The blocked query has no verified device MAC address or is the gateway's own, the device is no longer authorised for the profile, or a governing profile doesn't permit temporary allows (temporary_allows.self_service is false or max_duration is below 60 seconds).",
            )
            .err(
                "503",
                "The gateway has no configured UniFi controller, or its UniFi assignment is unavailable or expired.",
            ),
            edge_grant_allow,
        )
        .route(
            Op::get(
                "/allow-grants",
                "listAllowGrants",
                "Temporary allows asked for from core, newest first, with what became of each (requested, made, refused, expired, revoked)",
                "edges",
            )
            .query::<crate::edges::grants::GrantQuery>()
            .ok_with(openapi::page::<crate::edges::grants::AllowGrant>),
            allow_grants,
        )
        .route(
            Op::get("/metrics", "getMetrics", "Chart series over a window", "system")
                .query::<MetricsQuery>()
                .uses(openapi::metric_series)
                .ok::<crate::metrics::query::Chart>(),
            metrics_chart,
        )
        .route(
            Op::get(
                "/alerts",
                "listAlerts",
                "Alerts, open first then by severity (critical, warning, info) and newest seen; with from and to, those whose first_seen..last_seen overlaps the range",
                "alerts",
            )
                .query::<AlertQuery>()
                .ok::<RangedPage<Alert>>(),
            list_alerts,
        )
        .route(
            Op::delete("/alerts", "deleteAlerts", "Delete alerts in bulk", "alerts")
                .body::<AlertIds>()
                .ok::<Deleted>(),
            delete_alerts,
        )
        .route(
            Op::get(
                "/alerts/counts",
                "getAlertCounts",
                "Exact alert counts by area, severity and kind (A-20); state open or resolved, else every alert",
                "alerts",
            )
            .query::<super::attention::CountsQuery>()
            .ok::<crate::alerts::AlertCounts>(),
            super::attention::counts,
        )
        .route(
            Op::post(
                "/alerts/resolve",
                "resolveAlerts",
                "Resolve alerts by hand in bulk (A-9): {ids} (1 to 1000); open ones are resolved, resolved ones stay; answers the ids resolved and the ids no alert has",
                "alerts",
            )
            .body::<AlertIds>()
            .ok::<super::attention::Resolved>(),
            super::attention::resolve,
        )
        .route(
            Op::get(
                "/attention",
                "getAttention",
                "What needs a person (A-20): open alerts grouped by cause, what waits without an alert (configuration problems, edge keys, secrets without a value, core's clock), conditions on their way to an alert, and exact open-alert counts",
                "alerts",
            )
            .ok::<super::attention::Attention>(),
            super::attention::attention,
        )
        .route(
            Op::get(
                "/references",
                "getReferences",
                "What names an object and what it names (A-6), each with the field and how it is used, from the whole configuration",
                "settings",
            )
            .query::<super::impact::ReferencesQuery>()
            .ok::<crate::config::refs::References>(),
            super::impact::references,
        )
        .route(
            Op::post("/preview", "previewQuery", "Preview a query on core without DNS, provider, grant or log side effects", "devices")
                .body::<super::preview::PreviewBody>()
                .ok::<super::preview::Preview>()
                .err("400", "Invalid preview input or proposed change")
                .err("404", "No such edge")
                .err("409", "policy_not_ready: no published edge configuration")
                .err("422", "invalid: request fields or proposed configuration failed validation")
                .err("410", "version_not_retained: historical policy inputs are gone"),
            super::preview::preview,
        )
        .route(
            Op::post(
                "/profiles/{id}/check-name",
                "checkProfileName",
                "What the profile's lists, forward zones and lookups do with a name, and with the names and addresses of an answer, by the feeds as they stand now; no edge is asked",
                "profiles",
            )
            .body::<super::check_name::CheckNameBody>()
            .ok::<super::check_name::NameCheck>()
            .err("400", "Invalid name, query type or answer value")
            .err("404", "No such profile"),
            super::check_name::check_name,
        )
        .route(
            Op::get("/alerts/{id}", "getAlert", "An alert with its history", "alerts")
                .int_param("id")
                .ok::<AlertDetail>(),
            get_alert,
        )
        .route(
            Op::delete("/alerts/{id}", "deleteAlert", "Delete an alert", "alerts")
                .int_param("id")
                .no_content(),
            delete_alert,
        )
        .route(
            Op::post("/alerts/{id}/resolve", "resolveAlert", "Resolve an alert by hand", "alerts")
                .int_param("id")
                .ok::<Alert>(),
            resolve_alert,
        )
        .route(
            Op::post("/alerts/{id}/reopen", "reopenAlert", "Reopen an alert that was resolved by hand; an open one stays as it is", "alerts")
                .int_param("id")
                .err("409", "`conflict`: core resolved the alert, or its cause cleared since it was resolved by hand.")
                .ok::<Alert>(),
            reopen_alert,
        )
        .route(
            Op::get("/diagnostics/sources", "listDiagnosticSources", "Diagnostic sources: core and each edge, with its connectivity", "system")
                .ok::<Vec<super::diagnostics::DiagSource>>(),
            super::diagnostics::sources,
        )
        .route(
            Op::get("/diagnostics/core", "getCoreDiagnostics", "Core's diagnostic lines, newest first", "system")
                .query::<super::diagnostics::DiagQuery>()
                .ok::<crate::diag::DiagPage>(),
            super::diagnostics::core,
        )
        .route(
            Op::get("/diagnostics/edges/{id}", "getEdgeDiagnostics", "One page of a connected edge's diagnostic lines, newest first, read from the edge", "system")
                .query::<super::diagnostics::EdgeDiagQuery>()
                .err("404", "`not_found`: no such edge.")
                .err("503", "`offline`: the edge isn't connected, or its session ended before it answered. `busy`: diagnostics are being read from this edge or others already.")
                .err("504", "`timed_out`: the edge didn't answer in time.")
                .ok::<super::diagnostics::EdgeDiagPage>(),
            super::diagnostics::edge,
        )
        .route(
            Op::get("/diagnostics/edges/{id}/export", "exportEdgeDiagnostics", "A connected edge's diagnostic lines from the last 72 hours as a text file of at most 10 MiB, oldest first, read from the edge", "system")
                .query::<super::diagnostics::EdgeDiagExportQuery>()
                .err("404", "`not_found`: no such edge.")
                .err("503", "`offline`: the edge isn't connected. `busy`: an export of this edge is being made, or diagnostics are being read from it or others.")
                .err("504", "`timed_out`: the edge didn't answer in time.")
                .ok_raw(&["text/plain"], super::diagnostics::edge_export_schema),
            super::diagnostics::edge_export,
        )
        .route(
            Op::get("/diagnostics/core/export", "exportCoreDiagnostics", "Core's diagnostic lines from the last 72 hours as a text file of at most 10 MiB, oldest first", "system")
                .query::<super::diagnostics::DiagExportQuery>()
                .ok_raw(&["text/plain"], super::diagnostics::export_schema),
            super::diagnostics::core_export,
        )
        .route(Op::get("/queues","listQueues","Background queues and windowed drops","system").query::<super::queues::QueueQuery>().ok::<Vec<crate::queues::report::QueueRow>>(),super::queues::list)
        .route(Op::get("/queues/{id}","getQueue","Queue retries, timing and heavy job progress","system").query::<super::queues::QueueQuery>().ok::<super::queues::QueueDetail>(),super::queues::detail)
        .route(
            Op::get("/jobs", "getJobs", "Job lane depths and counters", "system").ok::<JobsView>(),
            jobs,
        )
        .route(
            Op::get(
                "/browser-extension",
                "listBrowserExtensionBuilds",
                "The browser extension builds in the package, with SHA-256 sums and download paths",
                "system",
            )
            .ok::<super::browser_extension::BrowserExtensionBuilds>(),
            super::browser_extension::list,
        )
        .route(
            Op::get(
                "/browser-lists",
                "listBrowserLists",
                "Every browser list core serves, with its counts",
                "bundles",
            )
            .ok_with(openapi::list::<crate::lists::ListView>),
            browser_lists,
        );
    for er in ENTITY_ROUTES {
        r = r.merge(entity_routes(*er));
    }
    r.merge(crate::feeds::api::routes())
        .merge(crate::feeds::discovery::routes())
        .merge(crate::plugins::api::routes())
        .merge(crate::feeds::activity::routes())
        .merge(crate::compiler::api::routes())
        .merge(crate::logs::api::routes())
        .merge(crate::lookups::api::routes())
        .merge(crate::web::net_live::routes())
        .merge(crate::web::local_live::routes())
        .merge(crate::dnssec::api::routes())
        .merge(crate::alerts::kinds::routes())
        .merge(crate::unifi::api::routes())
        .merge(crate::web::trials::routes())
}

/// `IssuePage`: every current problem at once (`GET config/issues` takes no cursor or limit).
fn issue_page(c: &mut openapi::Components) -> Value {
    let page = openapi::page::<Issue>(c);
    c.describe(
        "IssuePage",
        "Every current configuration problem, in one page: the call takes no cursor or limit, and next_cursor is always null.",
    );
    page
}

/// The `/api/ui/v1` router: [`routes`], with the API's own answers for a path or method it
/// doesn't serve.
pub fn router() -> Router<SharedState> {
    routes()
        .into_router()
        .method_not_allowed_fallback(method_not_allowed)
        .fallback(not_found)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paging() {
        let items: Vec<(String, u32)> = (0..7).map(|i| (format!("k{i}"), i)).collect();
        let q = PageQuery {
            cursor: None,
            limit: Some(3),
        };
        let p1 = page_by_key(items.clone(), &q).unwrap();
        assert_eq!(p1.items, vec![0, 1, 2]);
        let q2 = PageQuery {
            cursor: p1.next_cursor.clone(),
            limit: Some(3),
        };
        let p2 = page_by_key(items.clone(), &q2).unwrap();
        assert_eq!(p2.items, vec![3, 4, 5]);
        let q3 = PageQuery {
            cursor: p2.next_cursor.clone(),
            limit: Some(3),
        };
        let p3 = page_by_key(items, &q3).unwrap();
        assert_eq!(p3.items, vec![6]);
        assert!(p3.next_cursor.is_none());
        assert!(
            page_by_key(
                Vec::<(String, u32)>::new(),
                &PageQuery {
                    cursor: Some("!!".into()),
                    limit: None
                }
            )
            .is_err()
        );
    }
}
