//! The UI API routes for bundles (core.md §12 Bundles, Safety checks; api.md §7), beside the
//! generic CRUD of bundle definitions:
//!
//! | Route | |
//! |---|---|
//! | `GET bundle-status` | every bundle's build status |
//! | `GET bundles/{id}/status` | one bundle: status, head, feed runs, stats, shards, the heads edges are named |
//! | `GET bundles/{id}/versions` | its versions, newest first (cursor pagination) |
//! | `GET bundles/{id}/warnings?feed=…&kind=…` | its open guardrail alerts and compile-time warnings, with counts by kind (UI need A-40) |
//! | `GET bundles/{id}/public-suffixes?feed=…` | every public suffix the bundle blocks below the top level, per feed, with its rules and lines (the full list behind each grouped warning, #49; cursor pagination) |
//! | `POST bundles/{id}/build` | build now (heavy lane, P0) |
//! | `GET bundles/{id}/explain?name=…&qtype=…&source_addr=…&client=…&tags=…` | how the bundle's current rules decide a name or address, with picket-rules' reference matcher |
//!
//! Text from feeds (rule text) is returned as data; the UI renders it as text only (core.md §12).

use std::collections::BTreeMap;
use std::net::IpAddr;

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use rusqlite::OptionalExtension;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::source::View;
use super::spec::{self, Spec};
use crate::entries::{Entries, EntrySource, HEAD};
use crate::scheduler::Priority;
use crate::state::SharedState;
use crate::web::api::{Page, PageQuery, decode_cursor, encode_cursor};
use crate::web::error::{ApiError, ApiPath, ApiQuery, ApiResult};
use crate::web::openapi::{self, Op, Routes};

/// The most rules an explanation reads (keys at the name's suffixes, patterns, IP rules).
const EXPLAIN_MAX_RULES: usize = 200_000;

/// One bundle's detail.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct BundleDetail {
    #[serde(flatten)]
    pub status: super::BundleStatus,
    /// Per shard: part, shard number, keys, base, chain length, overlay entries, in-memory bytes.
    pub shards: Vec<ShardView>,
    pub ip_shards: Vec<IpShardView>,
    /// Per edge whose config names the bundle: the head core names (`published`), what the
    /// edge reports running (`applied`), the state and why not yet (UI need A-3; the same item
    /// as `GET /rollout`).
    pub edges: BTreeMap<String, crate::edges::rollout::RolloutItem>,
    /// A block bundle's last tiering dry run: how many blocks of the log window would have
    /// come from cold under its proposed split (bundles.md §2 Tiering).
    pub dry_run: Option<super::tier::DryRun>,
    /// Whether its safety checks ran (UI need A-42): a block bundle's against each warn and allow
    /// bundle concerned, a warn or allow bundle's of each block bundle it concerns; empty for a
    /// bundle in no such pair.
    pub safety_checks: Vec<super::warn::SafetyCheck>,
}

#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct ShardView {
    pub part: String,
    pub shard: u32,
    pub keys: u64,
    pub base: Option<String>,
    pub deltas: u64,
    pub overlay_entries: u64,
    pub mem_bytes: u64,
    pub disk_bytes: u64,
    pub created_at: Option<String>,
}

#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct IpShardView {
    pub ip_shard: String,
    pub runs: u64,
    pub base: Option<String>,
    pub deltas: u64,
    pub overlay_entries: u64,
    pub mem_bytes: u64,
}

/// One version.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct VersionView {
    pub head: String,
    pub published_at: String,
    pub feed_runs: BTreeMap<String, i64>,
    pub definition_hash: String,
    pub stats: Option<serde_json::Value>,
    pub current: bool,
    pub last_used_at: Option<String>,
}

/// One compile-time warning (bundles.md §3).
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct SafetyFinding {
    pub id: i64,
    /// `warn` (a warn bundle matched) or `allow` (an allow bundle overrides it).
    pub kind: String,
    pub by_bundle: Option<String>,
    pub by_feed: Option<String>,
    pub value: String,
    pub feed: Option<String>,
    /// The block entry's rule text.
    pub raw: Option<String>,
    pub bundle: Option<String>,
    pub first_seen: String,
    pub last_seen: String,
    pub status: String,
}

#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct BundleSafetyFindings {
    pub alerts: Vec<crate::alerts::Alert>,
    pub findings: Page<SafetyFinding>,
    /// The open warnings `feed=` selects, by kind (`kind=` does not narrow them).
    pub counts: SafetyFindingCounts,
}

/// Open warnings by kind (UI need A-40).
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct SafetyFindingCounts {
    pub warn: u64,
    pub allow: u64,
    /// Always true: counted in full.
    pub complete: bool,
}

/// `warn` or `allow`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum SafetyFindingKind {
    Warn,
    Allow,
}

/// `?feed=…&kind=…&cursor=…&limit=…`
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
pub struct SafetyFindingsQuery {
    /// Only the warnings on this feed's entries, or raised by its entries (a warn or allow
    /// bundle's member).
    pub feed: Option<String>,
    /// Only this kind.
    pub kind: Option<SafetyFindingKind>,
    /// The `next_cursor` of the previous page.
    pub cursor: Option<String>,
    /// Items per page (default 100, 1 to 500; else 400).
    #[schemars(range(min = 1, max = crate::web::api::MAX_LIMIT))]
    pub limit: Option<usize>,
}

/// `?feed=…&cursor=…&limit=…`
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
pub struct PublicSuffixQuery {
    /// Only this feed's suffixes.
    pub feed: Option<String>,
    /// The `next_cursor` of the previous page.
    pub cursor: Option<String>,
    /// Items per page (default 100, 1 to 500; else 400).
    #[schemars(range(min = 1, max = crate::web::api::MAX_LIMIT))]
    pub limit: Option<usize>,
}

/// `?feed=…&suffix=…&cursor=…&limit=…`
#[derive(Clone, Debug, Deserialize, JsonSchema)]
pub struct PublicSuffixRulesQuery {
    /// The feed.
    pub feed: String,
    /// The public suffix.
    pub suffix: String,
    /// The `next_cursor` of the previous page.
    pub cursor: Option<String>,
    /// Items per page (default 100, 1 to 500; else 400).
    #[schemars(range(min = 1, max = crate::web::api::MAX_LIMIT))]
    pub limit: Option<usize>,
}

/// How many of a suffix's rules a [`PublicSuffixView`] lists (issue 115): the rest come a page
/// at a time from `GET bundles/{id}/public-suffixes/rules`, so a page of suffixes stays bounded
/// however many rules name one.
pub const PUBLIC_SUFFIX_RULES: usize = 10;

/// One public suffix a bundle blocks below the top level, from one feed.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct PublicSuffixView {
    pub feed: String,
    pub suffix: String,
    /// The feed's first rules blocking it (more than one when several rules name it), at most
    /// 10; `rules_cursor` pages through the rest.
    pub rules: Vec<PublicSuffixRule>,
    /// How many of the feed's rules block it, over every page.
    pub rule_count: u64,
    /// Pass as `cursor` to `GET bundles/{id}/public-suffixes/rules` for the rules after
    /// `rules`; null when `rules` holds them all.
    pub rules_cursor: Option<String>,
}

/// One rule behind a public-suffix block: its text and source line, as the feed lists it now.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct PublicSuffixRule {
    pub rule: Option<String>,
    pub line: Option<i64>,
}

/// The public suffixes a bundle blocks below the top level, ordered by feed then suffix, with
/// the exact totals behind the grouped warnings.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct PublicSuffixes {
    /// Distinct (feed, suffix) pairs in all, over every page.
    pub total: u64,
    pub items: Vec<PublicSuffixView>,
    /// Pass as `cursor` for the next page; null on the last page.
    pub next_cursor: Option<String>,
}

/// `?name=…&qtype=…&source_addr=…&client=…&tags=…`
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
pub struct ExplainQuery {
    /// A DNS name, or an address (matched as an answer address).
    pub name: String,
    /// The query type (default A).
    pub qtype: Option<String>,
    /// The client's address ($client).
    pub source_addr: Option<String>,
    /// The client entry's name ($client).
    pub client: Option<String>,
    /// The client entry's tags, comma-separated ($ctag).
    pub tags: Option<String>,
    /// A version of the bundle (a query record's head, 16 to 64 hex characters: a shorter
    /// prefix is `400`): explain with that version's members and feed runs, "as decided then",
    /// instead of the feeds as they stand now. `410 version_not_retained` when core no longer
    /// keeps it (A-17).
    pub head: Option<String>,
}

/// What an explanation read (A-17).
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct Represents {
    /// `head`: the version `head=` named; `current_feeds`: the feeds as they stand now (the
    /// published head may be older).
    pub kind: String,
    /// The version's whole head id (`head`).
    pub head: Option<String>,
    /// When the version was published (`head`).
    pub built_at: Option<String>,
}

/// How the bundle's rules decide.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct Explanation {
    pub bundle: String,
    pub name: String,
    /// The reference matcher's outcome (`none`, `block`, `exception`, `allow`, `in_scope`, a
    /// rewrite or host mapping).
    pub outcome: serde_json::Value,
    pub step: Option<String>,
    pub matches: Vec<ExplainMatch>,
    /// The feed runs read (the feeds as they stand now, or the version's with `head=`).
    pub feed_runs: BTreeMap<String, i64>,
    pub represents: Represents,
}

#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct ExplainMatch {
    pub feed: String,
    pub rule: String,
    pub line: Option<i64>,
    /// `decisive`, `also_matched` or `overridden`.
    pub role: serde_json::Value,
    pub level: Option<String>,
}

#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct BuildQueued {
    pub bundle: String,
    pub queued: bool,
    /// Restart-safe identity for this accepted build request (`<incarnation>:<seq>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
}

async fn all_status(State(s): State<SharedState>) -> ApiResult<Json<Vec<super::BundleStatus>>> {
    Ok(Json(super::statuses(&super::BuildCx::of(&s)).await?))
}

async fn bundle_status(
    State(s): State<SharedState>,
    ApiPath(id): ApiPath<String>,
) -> ApiResult<Json<BundleDetail>> {
    let building = s.compiler.busy_bundles();
    let b = id.clone();
    #[cfg(feature = "testkit")]
    let pause = s.compiler.take_status_read_pause();
    let Some((status, shards, ip_shards, dry_run, safety_checks)) = s
        .db
        .read(move |c| {
            // Hold one SQLite read snapshot across `bundles` (definition + incarnation),
            // `bundle_builds`, `bundle_shards`, `bundle_ip_shards`, `alerts`, and safety checks so
            // a concurrent delete that seals an unowned row can never tear across reads.
            let tx = c.unchecked_transaction()?;
            let Some(inc) = super::store::incarnation(&tx, &b)? else {
                return Ok::<_, anyhow::Error>(None);
            };
            #[cfg(feature = "testkit")]
            if let Some(pause) = pause {
                pause();
            }
            let model = crate::config::store::load_model(&tx)?;
            let Some(def) = model.bundles.get(&b) else {
                return Ok(None);
            };
            let row = super::store::build_row(&tx, &b)?;
            let stale_row = row
                .as_ref()
                .is_some_and(|r| !super::store::row_matches_incarnation(&r.state, Some(inc)));
            let open_alerts: i64 = tx.query_row(
                "SELECT count(*) FROM alerts WHERE state = 'open' AND bundle_id = ?1",
                [&b],
                |r| r.get(0),
            )?;
            let status = super::status_from_row(def, Some(inc), row.as_ref(), building.contains(&b), open_alerts);
            let has_live_shards = !stale_row && row.as_ref().is_some_and(|r| r.head_id.is_some());
            let (shards, ips) = if !has_live_shards {
                (Vec::new(), Vec::new())
            } else {
                let mut st = tx.prepare(
                    "SELECT part, shard, keys, base_blake3, deltas, overlay_entries, mem_bytes, disk_bytes, created_at
                     FROM bundle_shards WHERE bundle_id = ?1 ORDER BY part DESC, shard",
                )?;
                let shards = st
                    .query_map([&b], |r| {
                        Ok(ShardView {
                            part: r.get(0)?,
                            shard: u32::try_from(r.get::<_, i64>(1)?).unwrap_or(0),
                            keys: crate::util::nonneg(r.get(2)?),
                            base: r.get(3)?,
                            deltas: crate::util::nonneg(r.get(4)?),
                            overlay_entries: crate::util::nonneg(r.get(5)?),
                            mem_bytes: crate::util::nonneg(r.get(6)?),
                            disk_bytes: crate::util::nonneg(r.get(7)?),
                            created_at: r.get(8)?,
                        })
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                let mut st = tx.prepare(
                    "SELECT ip_shard, runs, base_blake3, deltas, overlay_entries, mem_bytes FROM bundle_ip_shards
                     WHERE bundle_id = ?1 ORDER BY ip_shard",
                )?;
                let ips = st
                    .query_map([&b], |r| {
                        Ok(IpShardView {
                            ip_shard: r.get(0)?,
                            runs: crate::util::nonneg(r.get(1)?),
                            base: r.get(2)?,
                            deltas: crate::util::nonneg(r.get(3)?),
                            overlay_entries: crate::util::nonneg(r.get(4)?),
                            mem_bytes: crate::util::nonneg(r.get(5)?),
                        })
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                (shards, ips)
            };
            let dry = super::tier::last_dry_run_for(&tx, &b, inc)?;
            let checks = super::warn::safety_checks(&tx, &model, &b, &building)?;
            Ok::<_, anyhow::Error>(Some((status, shards, ips, dry, checks)))
        })
        .await?
    else {
        return Err(ApiError::not_found("no such bundle"));
    };
    let edges = crate::edges::rollout::fleet(&s)
        .await?
        .edges
        .into_iter()
        .filter_map(|e| {
            let item = e.rollout.bundles.into_iter().find(|b| b.target == id)?;
            Some((e.edge, item))
        })
        .collect();
    Ok(Json(BundleDetail {
        status,
        shards,
        ip_shards,
        edges,
        dry_run,
        safety_checks,
    }))
}

async fn versions(
    State(s): State<SharedState>,
    ApiPath(id): ApiPath<String>,
    ApiQuery(q): ApiQuery<PageQuery>,
) -> ApiResult<Json<Page<VersionView>>> {
    let limit = q.limit()?;
    let after = match &q.cursor {
        Some(c) if !c.is_empty() => {
            Some(decode_cursor(c).ok_or_else(|| ApiError::bad_request("bad cursor"))?)
        }
        _ => None,
    };
    let b = id.clone();
    let (rows, current) =
        s.db.read(move |c| {
            let tx = c.unchecked_transaction()?;
            let current = super::store::current_head(&tx, &b)?;
            let mut st = tx.prepare(
                "SELECT head_id, published_at, feed_runs_json, definition_hash, stats_json, last_used_at
                 FROM bundle_versions WHERE bundle_id = ?1 AND (?2 IS NULL OR (published_at || head_id) < ?2)
                 ORDER BY published_at DESC, head_id DESC LIMIT ?3",
            )?;
            let rows = st
                .query_map(rusqlite::params![b, after, limit + 1], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, Option<String>>(4)?,
                        r.get::<_, Option<String>>(5)?,
                    ))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok::<_, anyhow::Error>((rows, current))
        })
        .await?;
    let more = rows.len() > limit;
    let items: Vec<VersionView> = rows
        .into_iter()
        .take(limit)
        .map(|(h, p, f, d, st, lu)| VersionView {
            current: current.as_deref() == Some(h.as_str()),
            head: h,
            published_at: p,
            feed_runs: spec::parse_runs(&f),
            definition_hash: d,
            stats: st.and_then(|x| serde_json::from_str(&x).ok()),
            last_used_at: lu,
        })
        .collect();
    let next_cursor = more
        .then(|| {
            items
                .last()
                .map(|v| encode_cursor(&format!("{}{}", v.published_at, v.head)))
        })
        .flatten();
    Ok(Json(Page { items, next_cursor }))
}

async fn warnings(
    State(s): State<SharedState>,
    ApiPath(id): ApiPath<String>,
    ApiQuery(q): ApiQuery<SafetyFindingsQuery>,
) -> ApiResult<Json<BundleSafetyFindings>> {
    let model = s.config.model().await?;
    let def = model
        .bundles
        .get(&id)
        .ok_or_else(|| ApiError::not_found("no such bundle"))?;
    let alerts = s
        .alerts
        .list(
            crate::alerts::AlertFilter {
                bundle: Some(id.clone()),
                state: Some(crate::alerts::AlertState::Open),
                ..Default::default()
            },
            None,
            500,
        )
        .await?;
    let limit = crate::web::api::limit_param(
        q.limit,
        crate::web::api::DEFAULT_LIMIT,
        crate::web::api::MAX_LIMIT,
    )?;
    let after: i64 = match &q.cursor {
        Some(c) if !c.is_empty() => decode_cursor(c)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| ApiError::bad_request("bad cursor"))?,
        _ => 0,
    };
    // A block bundle lists the warnings on its entries; a warn or allow bundle the ones it raised.
    let by = !matches!(def.purpose, crate::config::model::BundlePurpose::Block);
    let b = id.clone();
    let kind = q.kind.map(|k| match k {
        SafetyFindingKind::Warn => "warn",
        SafetyFindingKind::Allow => "allow",
    });
    let feed = q.feed.clone();
    let (rows, counts) = s
        .db
        .read(move |c| {
            let col = if by { "by_bundle_id" } else { "bundle_id" };
            let mut counts = SafetyFindingCounts {
                warn: 0,
                allow: 0,
                complete: true,
            };
            let mut st = c.prepare(&format!(
                "SELECT kind, count(*) FROM warnings WHERE {col} = ?1 AND status = 'open'
                 AND (?2 IS NULL OR feed_id = ?2 OR by_feed_id = ?2) GROUP BY kind"
            ))?;
            for r in st.query_map(rusqlite::params![b, feed], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
            })? {
                let (k, n) = r?;
                match k.as_str() {
                    "warn" => counts.warn = crate::util::nonneg(n),
                    "allow" => counts.allow = crate::util::nonneg(n),
                    _ => {}
                }
            }
            let mut st = c.prepare(&format!(
                "SELECT id, kind, by_bundle_id, by_feed_id, value, feed_id, raw, bundle_id, first_seen, last_seen, status
                 FROM warnings WHERE {col} = ?1 AND status = 'open' AND id > ?2
                 AND (?4 IS NULL OR feed_id = ?4 OR by_feed_id = ?4) AND (?5 IS NULL OR kind = ?5)
                 ORDER BY id LIMIT ?3"
            ))?;
            let v = st
                .query_map(rusqlite::params![b, after, limit + 1, feed, kind], |r| {
                    Ok(SafetyFinding {
                        id: r.get(0)?,
                        kind: r.get(1)?,
                        by_bundle: r.get(2)?,
                        by_feed: r.get(3)?,
                        value: r.get(4)?,
                        feed: r.get(5)?,
                        raw: r.get(6)?,
                        bundle: r.get(7)?,
                        first_seen: r.get(8)?,
                        last_seen: r.get(9)?,
                        status: r.get(10)?,
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok::<_, anyhow::Error>((v, counts))
        })
        .await?;
    let more = rows.len() > limit;
    let items: Vec<SafetyFinding> = rows.into_iter().take(limit).collect();
    let next_cursor = more
        .then(|| items.last().map(|w| encode_cursor(&w.id.to_string())))
        .flatten();
    Ok(Json(BundleSafetyFindings {
        alerts,
        findings: Page { items, next_cursor },
        counts,
    }))
}

/// The rule behind a `bundle_psl_hits` row (its stored identity), as its feed lists it now;
/// `None` for an identity that doesn't parse. A read that fails is an error, not a rule the feed
/// no longer lists.
fn psl_rule(src: &impl EntrySource, identity_json: &str) -> crate::entries::Result<Option<PublicSuffixRule>> {
    let Ok(i) = serde_json::from_str::<super::guard::Identity>(identity_json) else {
        return Ok(None);
    };
    let (rule, line) = match src.identity_at((&i.feed, HEAD), &i.ident())? {
        Some((raw, line)) => (Some(raw), line),
        None => (None, None),
    };
    Ok(Some(PublicSuffixRule { rule, line }))
}

/// Up to `limit` of the rules of `bundle`'s (`feed`, `suffix`) after `after` (a rule hash,
/// empty for the first), in rule-hash order, and the cursor past them when more follow.
fn psl_rules(
    c: &rusqlite::Connection,
    entries: &Entries,
    bundle: &str,
    feed: &str,
    suffix: &str,
    after: &str,
    limit: usize,
) -> anyhow::Result<(Vec<PublicSuffixRule>, Option<String>)> {
    // `unlikely` keeps SQLite on `bundle_psl_hits_suffix` (one suffix's rows, in rule-hash
    // order) before `ANALYZE` has stats for the table: without it the planner picks the primary
    // key's (bundle, feed, rule_hash > ?) range and scans every rule of the feed.
    let mut st = c.prepare_cached(
        "SELECT rule_hash, identity_json FROM bundle_psl_hits
          WHERE bundle_id = ?1 AND feed_id = ?2 AND unlikely(suffix = ?3) AND rule_hash > ?4
          ORDER BY rule_hash LIMIT ?5",
    )?;
    let mut rows: Vec<(String, String)> = st
        .query_map(rusqlite::params![bundle, feed, suffix, after, limit + 1], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })?
        .collect::<rusqlite::Result<_>>()?;
    let more = rows.len() > limit;
    rows.truncate(limit);
    let cursor = more.then(|| rows.last().map(|(h, _)| encode_cursor(h))).flatten();
    let src = entries.open(c);
    let mut rules = Vec::with_capacity(rows.len());
    for (_, ij) in &rows {
        if let Some(rule) = psl_rule(&src, ij)? {
            rules.push(rule);
        }
    }
    Ok((rules, cursor))
}

async fn public_suffixes(
    State(s): State<SharedState>,
    ApiPath(id): ApiPath<String>,
    ApiQuery(q): ApiQuery<PublicSuffixQuery>,
) -> ApiResult<Json<PublicSuffixes>> {
    let model = s.config.model().await?;
    if !model.bundles.contains_key(&id) {
        return Err(ApiError::not_found("no such bundle"));
    }
    let limit = crate::web::api::limit_param(
        q.limit,
        crate::web::api::DEFAULT_LIMIT,
        crate::web::api::MAX_LIMIT,
    )?;
    let (after_feed, after_suffix) = match &q.cursor {
        Some(c) if !c.is_empty() => decode_cursor(c)
            .and_then(|s| s.split_once('\n').map(|(f, x)| (f.to_string(), x.to_string())))
            .ok_or_else(|| ApiError::bad_request("bad cursor"))?,
        _ => (String::new(), String::new()),
    };
    let feed = q.feed.clone();
    let entries = s.entries.clone();
    let (total, more, items) =
        s.db.read(move |c| {
            let total: i64 = c.query_row(
                "SELECT count(*) FROM (SELECT DISTINCT feed_id, suffix FROM bundle_psl_hits
                   WHERE bundle_id = ?1 AND (?2 IS NULL OR feed_id = ?2))",
                rusqlite::params![id, feed],
                |r| r.get(0),
            )?;
            let mut st = c.prepare(
                "SELECT feed_id, suffix, count(*) FROM bundle_psl_hits
                  WHERE bundle_id = ?1 AND (?2 IS NULL OR feed_id = ?2) AND (feed_id, suffix) > (?3, ?4)
                  GROUP BY feed_id, suffix ORDER BY feed_id, suffix LIMIT ?5",
            )?;
            let mut groups: Vec<(String, String, i64)> = st
                .query_map(
                    rusqlite::params![id, feed, after_feed, after_suffix, limit + 1],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )?
                .collect::<rusqlite::Result<_>>()?;
            // The group past the page only says another page follows: its rules aren't read.
            let more = groups.len() > limit;
            groups.truncate(limit);
            let mut items = Vec::with_capacity(groups.len());
            for (f, suffix, count) in groups {
                let (rules, rules_cursor) =
                    psl_rules(c, &entries, &id, &f, &suffix, "", PUBLIC_SUFFIX_RULES)?;
                items.push(PublicSuffixView {
                    feed: f,
                    suffix,
                    rules,
                    rule_count: u64::try_from(count).unwrap_or(0),
                    rules_cursor,
                });
            }
            Ok::<_, anyhow::Error>((total, more, items))
        })
        .await?;
    let next_cursor = more
        .then(|| {
            items
                .last()
                .map(|v: &PublicSuffixView| encode_cursor(&format!("{}\n{}", v.feed, v.suffix)))
        })
        .flatten();
    Ok(Json(PublicSuffixes {
        total: u64::try_from(total).unwrap_or(0),
        items,
        next_cursor,
    }))
}

/// The rules of one public suffix a bundle blocks from one feed, a page at a time (the rest of a
/// [`PublicSuffixView`]'s `rules`, from its `rules_cursor`).
async fn public_suffix_rules(
    State(s): State<SharedState>,
    ApiPath(id): ApiPath<String>,
    ApiQuery(q): ApiQuery<PublicSuffixRulesQuery>,
) -> ApiResult<Json<Page<PublicSuffixRule>>> {
    let model = s.config.model().await?;
    if !model.bundles.contains_key(&id) {
        return Err(ApiError::not_found("no such bundle"));
    }
    let limit = crate::web::api::limit_param(
        q.limit,
        crate::web::api::DEFAULT_LIMIT,
        crate::web::api::MAX_LIMIT,
    )?;
    let after = match &q.cursor {
        Some(c) if !c.is_empty() => decode_cursor(c).ok_or_else(|| ApiError::bad_request("bad cursor"))?,
        _ => String::new(),
    };
    let entries = s.entries.clone();
    let (items, next_cursor) =
        s.db.read(move |c| psl_rules(c, &entries, &id, &q.feed, &q.suffix, &after, limit))
            .await?;
    Ok(Json(Page { items, next_cursor }))
}

async fn build_now(
    State(s): State<SharedState>,
    ApiPath(id): ApiPath<String>,
) -> ApiResult<impl IntoResponse> {
    // Run durable acceptance and compiler wake-up in a detached task that retains `dir_lock`
    // through the SQLite write so cancelling or dropping the HTTP handler after queueing the write
    // can neither release the directory lock early nor strand an accepted request unqueued.
    // Omit `force: true` on the wake-up: `BuildJob::setup` already forces a build whenever the
    // live incarnation has an unserved durable request, avoiding forced rebuilds of replacements.
    let (tx, rx) = tokio::sync::oneshot::channel();
    let s_bg = s.clone();
    let id_bg = id.clone();
    tokio::spawn(async move {
        let b = id_bg.clone();
        let lock = std::sync::Arc::clone(&s_bg.dir_lock);
        let queued = s_bg
            .db
            .enqueue_write(move |c| {
                let _held = &lock;
                let tx = c.transaction()?;
                let req = super::store::accept_build_request(&tx, &b)?;
                tx.commit()?;
                Ok::<_, anyhow::Error>(req)
            })
            .await;
        #[cfg(feature = "testkit")]
        if queued.is_ok() {
            s_bg.compiler.signal_build_accept_queued();
        }
        let accepted = match queued {
            Ok(fut) => fut.await,
            Err(e) => Err(e),
        };
        if let Ok(Some(_)) = accepted {
            s_bg.compiler.request(
                &super::BuildCx::of(&s_bg),
                &id_bg,
                super::Request {
                    reasons: ["build now (UI)".into()].into(),
                    ..super::Request::default()
                },
                Priority::P0,
            );
        }
        #[expect(
            clippy::let_underscore_must_use,
            reason = "HTTP caller may have disconnected before response send"
        )]
        let _ = tx.send(accepted);
    });
    let accepted = rx.await.map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "build acceptance task ended unexpectedly",
        )
    })??;
    let Some((incarnation, seq)) = accepted else {
        return Err(ApiError::not_found("no such bundle"));
    };
    let request_id = super::store::format_request_id(incarnation, seq);
    Ok((
        StatusCode::ACCEPTED,
        Json(BuildQueued {
            bundle: id,
            queued: true,
            request_id: Some(request_id),
        }),
    ))
}

/// Calls [`build_now`] directly in-process so integration tests can synchronize on queued
/// acceptance and explicitly drop the handler future before releasing SQLite.
#[cfg(feature = "testkit")]
#[doc(hidden)]
pub async fn test_build_now(s: SharedState, id: String) {
    build_now(State(s), ApiPath(id)).await.ok();
}

async fn explain(
    State(s): State<SharedState>,
    ApiPath(id): ApiPath<String>,
    ApiQuery(q): ApiQuery<ExplainQuery>,
) -> ApiResult<Json<Explanation>> {
    let model = s.config.model().await?;
    let def = model
        .bundles
        .get(&id)
        .ok_or_else(|| ApiError::not_found("no such bundle"))?;
    let current = Spec::of(def, &model);
    let name = q.name.trim().trim_end_matches('.').to_ascii_lowercase();
    if name.is_empty() || name.len() > 253 {
        return Err(ApiError::bad_request("name: a DNS name or an address"));
    }
    let qtype = match &q.qtype {
        Some(t) => picket_rules::rrtype::parse_rr_type(t)
            .ok_or_else(|| ApiError::bad_request("qtype: a record type"))?,
        None => 1,
    };
    let client_ip: Option<IpAddr> = match &q.source_addr {
        Some(ip) => Some(
            ip.parse()
                .map_err(|_| ApiError::bad_request("source_addr: an address"))?,
        ),
        None => None,
    };
    let ip: Option<IpAddr> = name.parse().ok();
    let entries = s.entries.clone();
    let head = q.head.clone().filter(|h| !h.is_empty());
    // A record's 16 characters at least: a shorter prefix could name any of several versions.
    if let Some(h) = &head
        && !(16..=64).contains(&h.len())
    {
        return Err(ApiError::bad_request(
            "head: a version id, 16 hex characters or the whole id",
        ));
    }
    let bundle = id.clone();
    let out =
        s.db.read(move |c| {
            // The version `head=` names, or the feeds as they stand now (pinned while read).
            let (spec, runs, represents, _pin) = match &head {
                Some(h) => match crate::logs::replay::load_version(c, &bundle, h, &model)? {
                    Err(u) => return Ok::<_, anyhow::Error>(Err(u)),
                    Ok(v) => {
                        let built_at: Option<String> = c
                            .query_row(
                                "SELECT published_at FROM bundle_versions WHERE bundle_id = ?1 AND head_id = ?2",
                                rusqlite::params![bundle, v.head_id],
                                |r| r.get::<_, Option<String>>(0),
                            )
                            .optional()?
                            .flatten();
                        let represents = Represents {
                            kind: "head".into(),
                            head: Some(v.head_id.clone()),
                            built_at,
                        };
                        (v.spec, v.runs, represents, None)
                    }
                },
                None => {
                    let crate::entries::Snapshot { runs, pin } = spec::snapshot(&entries, &current);
                    let represents = Represents {
                        kind: "current_feeds".into(),
                        head: None,
                        built_at: None,
                    };
                    (current, runs, represents, Some(pin))
                }
            };
            let view = View::new(&entries, &spec, &runs);
            let mut bad = 0u64;
            let mut rows: Vec<super::source::Row> = Vec::new();
            if ip.is_none() {
                let rn = picket_rules::OwnedName::from_dotted(&name);
                let labels: Vec<String> = rn
                    .as_labels()
                    .iter()
                    .map(|l| String::from_utf8_lossy(l).into_owned())
                    .collect();
                // Keys at each suffix of the name, whole wire labels (rules.md §3).
                for i in 0..labels.len() {
                    let suffix: Vec<&str> = labels[i..].iter().rev().map(String::as_str).collect();
                    if suffix.iter().any(|l| l.contains('.')) {
                        continue;
                    }
                    rows.extend(view.key_rules(c, &suffix.join("."), &mut bad)?);
                }
            } else if let Ok(ips) = view.ip_rules(c, EXPLAIN_MAX_RULES, &mut bad)? {
                rows.extend(ips);
            }
            if let Ok(p) = view.patterns(c, EXPLAIN_MAX_RULES, &mut bad)? {
                rows.extend(p);
            }
            rows.sort_by(|a, b| a.order.cmp(&b.order));
            rows.dedup_by(|a, b| a.order == b.order);
            let matcher = picket_rules::BundleMatcher::new(
                spec.rules_action(),
                rows.iter().map(|r| r.rule.clone()).collect(),
            )
            .with_public_suffix_list(crate::psl::rules_list());
            let tags: Vec<String> = q
                .tags
                .as_deref()
                .map(|t| {
                    t.split(',')
                        .map(|x| x.trim().to_string())
                        .filter(|x| !x.is_empty())
                        .collect()
                })
                .unwrap_or_default();
            let tag_refs: Vec<&str> = tags.iter().map(String::as_str).collect();
            let client: Vec<&str> = q.client.as_deref().into_iter().collect();
            let ctx = picket_rules::QueryCtx {
                qtype,
                client_ip,
                client_names: &client,
                client_tags: &tag_refs,
            };
            let r = match ip {
                Some(ip) => matcher.match_ip(ip, &ctx),
                None => matcher.match_dotted(&name, &ctx),
            };
            let mut matches = Vec::new();
            for m in &r.matches {
                let Some(row) = rows.get(m.rule) else { continue };
                let (raw, line) = view.raw_of(c, row)?.unwrap_or_default();
                matches.push(ExplainMatch {
                    feed: row.feed.clone(),
                    rule: raw,
                    line,
                    role: serde_json::to_value(m.role).unwrap_or_default(),
                    level: m.level.map(|l| format!("{l:?}")),
                });
            }
            Ok::<_, anyhow::Error>(Ok(Explanation {
                bundle: spec.id.clone(),
                name: name.clone(),
                outcome: serde_json::to_value(&r.outcome).unwrap_or_default(),
                step: r.step.map(|s| format!("{s:?}").to_ascii_lowercase()),
                matches,
                feed_runs: runs.clone(),
                represents,
            }))
        })
        .await?;
    match out {
        Ok(e) => Ok(Json(e)),
        Err(u) => Err(ApiError::new(
            StatusCode::GONE,
            "version_not_retained",
            format!("version {} of bundle {}: {}", u.head, u.bundle, u.reason),
        )
        .with_details(serde_json::json!({"head": u.head, "reason": u.reason}))),
    }
}

/// The bundle routes beside the generic CRUD, with their operations (`web::openapi`).
pub fn routes() -> Routes {
    Routes::new()
        .route(
            Op::get("/bundle-status", "listBundleStatus", "Every bundle's build status", "bundles")
                .ok_with(openapi::list::<super::BundleStatus>),
            all_status,
        )
        .route(
            Op::get(
                "/bundles/{id}/status",
                "getBundleStatus",
                "A bundle's build status, head, feed runs, stats, shards and the heads edges are named",
                "bundles",
            )
            .ok::<BundleDetail>(),
            bundle_status,
        )
        .route(
            Op::get(
                "/bundles/{id}/versions",
                "listBundleVersions",
                "The bundle's versions, newest first",
                "bundles",
            )
            .query::<PageQuery>()
            .ok_with(openapi::page::<VersionView>),
            versions,
        )
        .route(
            Op::get(
                "/bundles/{id}/safety-findings",
                "listBundleSafetyFindings",
                "The bundle's open guardrail alerts and compile-time warnings (a block bundle's on its entries; a warn or allow bundle's that it raised), by feed and kind, with counts by kind",
                "bundles",
            )
            .query::<SafetyFindingsQuery>()
            .ok::<BundleSafetyFindings>(),
            warnings,
        )
        .route(
            Op::get(
                "/bundles/{id}/public-suffixes",
                "listBundlePublicSuffixes",
                "The public suffixes the bundle blocks, by feed, with the rules that name each (the full list behind its grouped public_suffix alerts)",
                "bundles",
            )
            .query::<PublicSuffixQuery>()
            .ok::<PublicSuffixes>(),
            public_suffixes,
        )
        .route(
            Op::get(
                "/bundles/{id}/public-suffixes/rules",
                "listBundlePublicSuffixRules",
                "The rules that name one public suffix the bundle blocks from one feed, a page at a time (the rest of a public-suffix item's rules, from its rules_cursor)",
                "bundles",
            )
            .query::<PublicSuffixRulesQuery>()
            .ok_with(openapi::page::<PublicSuffixRule>),
            public_suffix_rules,
        )
        .route(
            Op::post("/bundles/{id}/build", "buildBundleNow", "Build the bundle now (heavy lane, P0)", "bundles")
                .ok::<BuildQueued>()
                .status("202"),
            build_now,
        )
        .route(
            Op::get(
                "/bundles/{id}/explain",
                "explainBundle",
                "How the bundle's current rules decide a name or an address (picket-rules' reference matcher), or one version's with head= (410 version_not_retained when core no longer keeps it)",
                "bundles",
            )
            .query::<ExplainQuery>()
            .ok::<Explanation>()
            .err("410", "The version head= names is no longer kept (version_not_retained)"),
            explain,
        )
}
