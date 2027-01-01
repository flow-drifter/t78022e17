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
//! | `GET bundles/{id}/cancellations?feed=…&warning=…` | every exception or `$badfilter` rule that cancels rules of other feeds of the bundle, and every exception a block bundle can't carry, per feed, with its line, count and sample (the full list behind each grouped warning, `warning=…` for one kind; cursor pagination) |
//! | `POST bundles/{id}/build` | build now (heavy lane, P0) |
//! | `GET bundles/{id}/explain?name=…&value_type=…&qtype=…&source_addr=…&client=…&tags=…` | how the bundle's current rules decide a name or address, with picket-rules' reference matcher |
//!
//! Text from feeds (rule text) is returned as data; the UI renders it as text only (core.md §12).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use rusqlite::OptionalExtension;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::rewrite_order::RewriteOrders;
use super::source::{LocalByFeed, OrderKey, Row, View};
use super::spec::{self, Spec};
use picket_rules::Rule;
use picket_rules::classify::{Item, Line};
use picket_rules::formats::{Format, ReadOptions, parse_line_with};
use picket_rules::matcher::{OverriddenBy, Role};
use picket_rules::order::MatchOrder;

use crate::entries::{Entries, EntrySource, HEAD};
use crate::logs::replay::{Value, VersionInfo};
use crate::scheduler::Priority;
use crate::state::SharedState;
use crate::web::api::{Page, PageQuery, decode_cursor, encode_cursor};
use crate::web::error::{ApiError, ApiPath, ApiQuery, ApiResult};
use crate::web::openapi::{self, Op, Routes};

/// One bundle's detail.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct BundleDetail {
    #[serde(flatten)]
    pub status: super::BundleStatus,
    /// The current pattern budget alert, when recorded.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pattern_alert_id: Option<i64>,
    /// Per shard: part, shard number, keys, base, chain length, overlay entries, in-memory bytes.
    pub shards: Vec<ShardView>,
    pub ip_shards: Vec<IpShardView>,
    /// Per edge whose config names the bundle: the head core names (`published`), what the
    /// edge reports running (`applied`), the state and why not yet (UI need A-3; the same item
    /// as `GET /rollout`).
    pub edges: BTreeMap<String, crate::edges::rollout::RolloutItem>,
    /// A block bundle's last tiering dry run: how many blocks of the log window would have
    /// come from cold under its proposed split.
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

/// One compile-time warning.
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
    #[schemars(length(min = 1))]
    pub cursor: Option<String>,
    /// Items per page (default 100, 1 to 500; else 400).
    #[schemars(range(min = 1, max = crate::web::api::MAX_LIMIT))]
    pub limit: Option<usize>,
}

/// PSL section for a public-suffix finding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum PslSection {
    Icann,
    Private,
}

/// `?feed=…&section=…&cursor=…&limit=…`
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
pub struct PublicSuffixQuery {
    /// Only this feed's suffixes.
    pub feed: Option<String>,
    /// Optional PSL section filter: `icann` or `private`.
    pub section: Option<PslSection>,
    /// The `next_cursor` of the previous page.
    #[schemars(length(min = 1))]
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
    #[schemars(length(min = 1))]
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
    /// PSL section: `icann` or `private`.
    pub section: PslSection,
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
    /// False when no build of the bundle as defined now has completed (none yet, or only
    /// failed ones since it was created): the list is empty because nothing scanned it, not
    /// because a scan found nothing.
    pub scanned: bool,
}

/// `?feed=…&cursor=…&limit=…`
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
pub struct CancellationsQuery {
    /// Only this feed's cancelling rules.
    pub feed: Option<String>,
    /// Only the rules behind this warning.
    pub warning: Option<CancellationWarning>,
    /// The `next_cursor` of the previous page.
    #[schemars(length(min = 1))]
    pub cursor: Option<String>,
    /// Items per page (default 100, 1 to 500; else 400).
    #[schemars(range(min = 1, max = crate::web::api::MAX_LIMIT))]
    pub limit: Option<usize>,
}

/// The grouped warnings whose rules are listed, as their alerts' details name them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CancellationWarning {
    /// Rules that cancel rules of other feeds.
    CrossFeedCancellation,
    /// Exceptions of a block bundle that leave blocks of their own feed in place.
    UnsupportedException,
}

/// One exception or `$badfilter` rule of a feed that cancels rules of other feeds of the bundle,
/// or may (the scan couldn't prove it within its limits); with a `cause`, an exception that leaves
/// blocks of its own feed in place.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct CancellerView {
    /// Names the rule among the bundle's cancelling rules (opaque).
    pub id: String,
    pub feed: String,
    /// Its text and source line, as the feed lists it now; null when the feed no longer does.
    pub rule: Option<String>,
    pub line: Option<i64>,
    /// The rules of other feeds it was found to cancel: all of them when `exhaustive`, else at
    /// least these; 0 when not `proven`.
    pub cancelled: u64,
    /// False when the scan couldn't prove within its limits whether it cancels any: it may.
    pub proven: bool,
    /// `cancelled` counts every rule it cancels, not a lower bound.
    pub exhaustive: bool,
    /// The first rules found cancelled, each `raw (feed)`, at most 5.
    pub sample: Vec<String>,
    /// It meets one of them at a name one of the two rules names, and not only at other names that
    /// both reach, such as `ads.ok.example` for `@@||ok.example^` and `/^ads\./`.
    pub own_name: bool,
    /// Set for an exception of a block bundle that acts on its own feed only and that no block of the
    /// bundle can carry: `cancelled` and `sample` are the blocks of its feed that stay, and this is
    /// why. A block bundle's `@@…$dnsrewrite` rules act across its feeds and have none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cause: Option<picket_rules::exclusion::Unsupported>,
}

/// The rules behind a bundle's grouped warnings on cancellations across feeds and on unsupported
/// exceptions, ordered by feed, then those that meet a rule at an own name, then most cancelled first.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct Cancellations {
    /// Rules in all, over every page.
    pub total: u64,
    pub items: Vec<CancellerView>,
    /// Pass as `cursor` for the next page; null on the last page.
    pub next_cursor: Option<String>,
    /// False when no build of the bundle as defined now has completed (none yet, or only
    /// failed ones since it was created): the list is empty because nothing scanned it, not
    /// because a scan found nothing.
    pub scanned: bool,
}

/// What `name` is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ExplainValueType {
    Name,
    Address,
}

/// The longest `name`, without the dot it may end in.
const MAX_EXPLAIN_NAME: usize = 253;
/// The shortest and longest `head`.
const MIN_HEAD: usize = 16;
const MAX_HEAD: usize = 64;

/// `?name=…&value_type=…&qtype=…&source_addr=…&client=…&tags=…`
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
pub struct ExplainQuery {
    /// A DNS name, or an address (matched as an answer address).
    #[schemars(length(max = MAX_EXPLAIN_NAME + 1))]
    pub name: String,
    /// What `name` is: a CNAME or service target can be spelled like an address (`1.2.3.4`), and IP
    /// rules don't apply to it. Without it, text that reads as an address is one.
    pub value_type: Option<ExplainValueType>,
    /// The name in the line that `block_cancelled_in` and `allow_cancelled_by` judge: `name` (the default)
    /// or a parent.
    pub block: Option<String>,
    /// The profile whose blocked query `answer` is from, for `allow_leaves_answer`.
    pub profile: Option<String>,
    /// The name or address in the answer that the query was blocked for.
    #[schemars(length(max = MAX_EXPLAIN_NAME + 1))]
    pub answer: Option<String>,
    /// The query type (default A).
    pub qtype: Option<String>,
    /// The client's address ($client).
    pub source_addr: Option<String>,
    /// The client's MAC ($client).
    pub client: Option<String>,
    /// The client's tags, comma-separated ($ctag).
    pub tags: Option<String>,
    /// A version of the bundle (a query record's head, 16 to 64 hex characters: a shorter
    /// prefix is `400`): explain with that version's members and feed runs, "as decided then",
    /// instead of the feeds as they stand now. `410 version_not_retained` when core no longer
    /// keeps it (A-17).
    #[schemars(length(max = MAX_HEAD))]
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

/// Whether the rules Explain evaluated match the bundle's currently built version.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum BuiltMatch {
    Same,
    Differs,
    NotBuilt,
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
    /// True when the bundle has more than 200,000 wildcard and regular expression rules, an allow
    /// bundle or a lookup scope more than 65,536: none of them was checked, so the outcome and the
    /// matches can be wrong.
    pub partial: bool,
    /// Block bundles: the feeds in which a new line `||block^` (the query's `block`, by default the
    /// name) would not block the name, since an exception or a `$badfilter` rule of the same feed
    /// that is in force cancels it. Empty for an address.
    pub block_cancelled_in: Vec<String>,
    /// Allow bundles: the `$badfilter` rules, of any feed, that cancel a new line `@@||block^` for the name
    /// (as in `block_cancelled_in`, but an address too).
    pub allow_cancelled_by: Vec<CancellingRule>,
    /// Allow bundles, with `profile` and `answer`: true when a new line `@@||block^` leaves `answer` to the
    /// rest of the policy. The profile then checks every answer (`response_checks: all`), and the line doesn't
    /// allow that value itself; another rule may.
    pub allow_leaves_answer: bool,
    /// The feed runs read (the feeds as they stand now, or the version's with `head=`).
    pub feed_runs: BTreeMap<String, i64>,
    /// True when two or more matching rewrites could answer and it isn't known which does, so the
    /// outcome and the roles can be wrong: the order is stored with a built version, and core has none
    /// of the evaluated content, or can no longer read it.
    pub rewrite_order_unknown: bool,
    /// Whether the bundle's currently built version already holds the evaluated content.
    pub built: BuiltMatch,
    pub represents: Represents,
}

#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct CancellingRule {
    pub feed: String,
    pub rule: String,
    pub line: Option<i64>,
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
    /// The bundle's `attempt` (`BundleStatus.attempt`) just before the build was asked for: the
    /// build asked for has ended once a status read after this answer shows a greater `attempt`
    /// and no build running or waiting, and that status is its outcome.
    pub attempt: i64,
}

async fn all_status(State(s): State<SharedState>) -> ApiResult<Json<Vec<super::BundleStatus>>> {
    Ok(Json(super::statuses(&super::BuildCx::of(&s)).await?))
}

async fn bundle_status(
    State(s): State<SharedState>,
    ApiPath(id): ApiPath<String>,
) -> ApiResult<Json<BundleDetail>> {
    let all = super::statuses(&super::BuildCx::of(&s)).await?;
    let building: std::collections::BTreeSet<String> = all
        .iter()
        .filter(|b| b.building)
        .map(|b| b.bundle.clone())
        .collect();
    let status = all
        .into_iter()
        .find(|b| b.bundle == id)
        .ok_or_else(|| ApiError::not_found("no such bundle"))?;
    let model = s.config.model().await?;
    let b = id.clone();
    let (shards, ip_shards, dry_run, safety_checks, pattern_alert_id) = s
        .db
        .read(move |c| {
            let mut st = c.prepare(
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
            let mut st = c.prepare(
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
            let dry = super::tier::last_dry_run(c, &b)?;
            let checks = super::warn::safety_checks(c, &model, &b, &building)?;
            let alert_id = c.query_row(
                "SELECT id FROM alerts WHERE dedupe_key = ?1 AND (state = 'open' OR resolved_by_hand = 1)",
                [super::guard::aggregate_key(&b, "patterns_over_budget")],
                |r| r.get::<_, i64>(0),
            ).optional()?;
            Ok::<_, anyhow::Error>((shards, ips, dry, checks, alert_id))
        })
        .await?;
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
        pattern_alert_id,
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
        Some(c) => Some(decode_cursor(c).ok_or_else(|| ApiError::bad_request("bad cursor"))?),
        None => None,
    };
    let b = id.clone();
    let (rows, current) =
        s.db.read(move |c| {
            let current = super::store::published_head(c, &b)?;
            let mut st = c.prepare(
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
    let mut alerts = s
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
        Some(c) => decode_cursor(c)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| ApiError::bad_request("bad cursor"))?,
        None => 0,
    };
    // A block bundle lists the warnings on its entries; a warn or allow bundle the ones it raised.
    let by = !matches!(def.purpose, crate::config::model::BundlePurpose::Block);
    let b = id.clone();
    let kind = q.kind.map(|k| match k {
        SafetyFindingKind::Warn => "warn",
        SafetyFindingKind::Allow => "allow",
    });
    let feed = q.feed.clone();
    let (rows, counts, linked_alerts) = s
        .db
        .read(move |c| {
            let col = if by { "by_bundle_id" } else { "bundle_id" };
            let mut key_st = c.prepare(&format!(
                "SELECT DISTINCT kind, by_bundle_id, feed_id, bundle_id
                 FROM warnings WHERE {col} = ?1 AND status = 'open'"
            ))?;
            let mut dedupe_keys: Vec<String> = Vec::new();
            for r in key_st.query_map([&b], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Option<String>>(1)?,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, Option<String>>(3)?,
                ))
            })? {
                let (k, by_bundle, feed_id, bundle_id) = r?;
                let pair = match k.as_str() {
                    "warn" => feed_id.as_deref(),
                    "allow" => bundle_id.as_deref(),
                    _ => None,
                };
                if let (Some(by_bundle), Some(pair)) = (by_bundle.as_deref(), pair)
                    && let Some(key) = super::warn::alert_dedupe_key(&k, by_bundle, pair)
                {
                    dedupe_keys.push(key);
                }
            }
            let linked_alerts = crate::alerts::open_by_dedupe_keys(c, &dedupe_keys)?;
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
                        bundle: r
                            .get::<_, Option<String>>(7)?
                            .filter(|b| b != super::warn::UNASSIGNED_TARGET),
                        first_seen: r.get(8)?,
                        last_seen: r.get(9)?,
                        status: r.get(10)?,
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok::<_, anyhow::Error>((v, counts, linked_alerts))
        })
        .await?;
    let mut seen_ids: std::collections::HashSet<i64> = alerts.iter().map(|a| a.id).collect();
    for alert in linked_alerts {
        if seen_ids.insert(alert.id) {
            alerts.push(alert);
        }
    }
    alerts.sort_by(|a, b| b.last_seen.cmp(&a.last_seen).then_with(|| b.id.cmp(&a.id)));
    alerts.truncate(500);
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

/// The rule a stored identity names (`bundle_psl_hits`, `bundle_cancellers`), as its feed lists
/// it now: its text and line, both `None` when the feed no longer lists it; `None` for an
/// identity that doesn't parse. A read that fails is an error, not a rule the feed no longer
/// lists.
fn listed_now(
    src: &impl EntrySource,
    identity_json: &str,
) -> crate::entries::Result<Option<(Option<String>, Option<i64>)>> {
    let Ok(i) = serde_json::from_str::<super::guard::Identity>(identity_json) else {
        return Ok(None);
    };
    Ok(Some(match src.identity_at((&i.feed, HEAD), &i.ident())? {
        Some((raw, line)) => (Some(raw), line),
        None => (None, None),
    }))
}

/// The rule behind a `bundle_psl_hits` row (its stored identity), as its feed lists it now
/// ([`listed_now`]).
fn psl_rule(src: &impl EntrySource, identity_json: &str) -> crate::entries::Result<Option<PublicSuffixRule>> {
    Ok(listed_now(src, identity_json)?.map(|(rule, line)| PublicSuffixRule { rule, line }))
}

/// One suffix's rules, in rule-hash order. SQLite takes the index only when told to, unless `ANALYZE`
/// has statistics that favour it: else it reads every rule of the feed by the primary key. The index has
/// `icann` before the suffix, so both values are named.
const PSL_RULES: &str =
    "SELECT rule_hash, identity_json FROM bundle_psl_hits INDEXED BY bundle_psl_hits_suffix
    WHERE bundle_id = ?1 AND feed_id = ?2 AND icann IN (0, 1) AND suffix = ?3 AND rule_hash > ?4
    ORDER BY rule_hash LIMIT ?5";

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
    let mut st = c.prepare_cached(PSL_RULES)?;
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

/// Whether a build of the bundle defined as `bundle` now has completed: its guardrail scan ran
/// (a successful build writes its findings with its build row).
fn scanned(c: &rusqlite::Connection, bundle: &str) -> rusqlite::Result<bool> {
    Ok(super::store::live_build_row(c, bundle)?.is_some_and(|r| r.built_at.is_some()))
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
        Some(c) => decode_cursor(c)
            .and_then(|s| s.split_once('\n').map(|(f, x)| (f.to_string(), x.to_string())))
            .ok_or_else(|| ApiError::bad_request("bad cursor"))?,
        None => (String::new(), String::new()),
    };
    let icann_filter: Option<i64> = q.section.map(|sec| match sec {
        PslSection::Icann => 1,
        PslSection::Private => 0,
    });
    let feed = q.feed.clone();
    let entries = s.entries.clone();
    let (total, more, items, scanned) =
        s.db.read(move |c| {
            // One snapshot: a bundle created again, or its build committing, between the reads
            // can't pair one build's scan state with another's rows.
            let c = &c.unchecked_transaction()?;
            let scanned = scanned(c, &id)?;
            let total: i64 = c.query_row(
                "SELECT count(*) FROM (SELECT DISTINCT feed_id, suffix FROM bundle_psl_hits
                   WHERE bundle_id = ?1 AND (?2 IS NULL OR feed_id = ?2)
                     AND (?3 IS NULL OR icann = ?3))",
                rusqlite::params![id, feed, icann_filter],
                |r| r.get(0),
            )?;
            let mut st = c.prepare(
                "SELECT feed_id, suffix, max(icann), count(*) FROM bundle_psl_hits
                  WHERE bundle_id = ?1 AND (?2 IS NULL OR feed_id = ?2)
                    AND (?3 IS NULL OR icann = ?3) AND (feed_id, suffix) > (?4, ?5)
                  GROUP BY feed_id, suffix ORDER BY feed_id, suffix LIMIT ?6",
            )?;
            let mut groups: Vec<(String, String, i64, i64)> = st
                .query_map(
                    rusqlite::params![id, feed, icann_filter, after_feed, after_suffix, limit + 1],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )?
                .collect::<rusqlite::Result<_>>()?;
            // The group past the page only says another page follows: its rules aren't read.
            let more = groups.len() > limit;
            groups.truncate(limit);
            let mut items = Vec::with_capacity(groups.len());
            for (f, suffix, icann, count) in groups {
                let (rules, rules_cursor) =
                    psl_rules(c, &entries, &id, &f, &suffix, "", PUBLIC_SUFFIX_RULES)?;
                items.push(PublicSuffixView {
                    feed: f,
                    suffix,
                    section: if icann != 0 {
                        PslSection::Icann
                    } else {
                        PslSection::Private
                    },
                    rules,
                    rule_count: u64::try_from(count).unwrap_or(0),
                    rules_cursor,
                });
            }
            Ok::<_, anyhow::Error>((total, more, items, scanned))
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
        scanned,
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
        Some(c) => decode_cursor(c).ok_or_else(|| ApiError::bad_request("bad cursor"))?,
        None => String::new(),
    };
    let entries = s.entries.clone();
    let (items, next_cursor) =
        s.db.read(move |c| psl_rules(c, &entries, &id, &q.feed, &q.suffix, &after, limit))
            .await?;
    Ok(Json(Page { items, next_cursor }))
}

/// The rules behind a bundle's grouped warnings on cancellations across feeds and on unsupported
/// exceptions, a page at a time, ordered by feed, then most cancelled first.
async fn cancellations(
    State(s): State<SharedState>,
    ApiPath(id): ApiPath<String>,
    ApiQuery(q): ApiQuery<CancellationsQuery>,
) -> ApiResult<Json<Cancellations>> {
    let model = s.config.model().await?;
    if !model.bundles.contains_key(&id) {
        return Err(ApiError::not_found("no such bundle"));
    }
    let limit = crate::web::api::limit_param(
        q.limit,
        crate::web::api::DEFAULT_LIMIT,
        crate::web::api::MAX_LIMIT,
    )?;
    // The last row of the previous page: feed, own name, count, rule hash.
    let after: Option<(String, i64, i64, String)> = match &q.cursor {
        Some(c) => Some(
            decode_cursor(c)
                .and_then(|s| {
                    let mut p = s.splitn(4, '\n');
                    let (f, o) = (p.next()?, p.next()?.parse().ok()?);
                    let (n, h) = (p.next()?.parse().ok()?, p.next()?);
                    Some((f.to_string(), o, n, h.to_string()))
                })
                .ok_or_else(|| ApiError::bad_request("bad cursor"))?,
        ),
        None => None,
    };
    let feed = q.feed.clone();
    let only = q.warning.map(|w| w == CancellationWarning::UnsupportedException);
    let entries = s.entries.clone();
    let (total, items, next_cursor, scanned) = s
        .db
        .read(move |c| {
            // One snapshot: a bundle created again, or its build committing, between the reads
            // can't pair one build's scan state with another's rows.
            let c = &c.unchecked_transaction()?;
            let scanned = scanned(c, &id)?;
            let total: i64 = c.query_row(
                "SELECT count(*) FROM bundle_cancellers WHERE bundle_id = ?1 AND (?2 IS NULL OR feed_id = ?2)
                    AND (?3 IS NULL OR unsupported = ?3)",
                rusqlite::params![id, feed, only],
                |r| r.get(0),
            )?;
            let (af, ao, an, ah) = match &after {
                Some((f, o, n, h)) => (Some(f.as_str()), *o, *n, h.as_str()),
                None => (None, 0, 0, ""),
            };
            let mut st = c.prepare(
                "SELECT feed_id, rule_hash, identity_json, cancelled, proven, exhaustive, sample_json, own_name,
                        unsupported
                   FROM bundle_cancellers
                  WHERE bundle_id = ?1 AND (?2 IS NULL OR feed_id = ?2) AND (?8 IS NULL OR unsupported = ?8)
                    AND (?3 IS NULL OR feed_id > ?3 OR (feed_id = ?3
                         AND (own_name < ?7 OR (own_name = ?7
                              AND (cancelled < ?4 OR (cancelled = ?4 AND rule_hash > ?5))))))
                  ORDER BY feed_id, own_name DESC, cancelled DESC, rule_hash LIMIT ?6",
            )?;
            type CancellerRow = (String, String, String, i64, bool, bool, String, bool, bool);
            let mut rows: Vec<CancellerRow> = st
                .query_map(rusqlite::params![id, feed, af, an, ah, limit + 1, ao, only], |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                        r.get(7)?,
                        r.get(8)?,
                    ))
                })?
                .collect::<rusqlite::Result<_>>()?;
            let more = rows.len() > limit;
            rows.truncate(limit);
            let next_cursor = more
                .then(|| rows.last().map(|r| encode_cursor(&format!("{}\n{}\n{}\n{}", r.0, i64::from(r.7), r.3, r.1))))
                .flatten();
            let src = entries.open(c);
            let mut items = Vec::with_capacity(rows.len());
            for (feed, id, ij, cancelled, proven, exhaustive, sample, own_name, unsupported) in rows {
                let (rule, line) = listed_now(&src, &ij)?.unwrap_or_default();
                items.push(CancellerView {
                    id,
                    feed,
                    rule,
                    line,
                    cancelled: u64::try_from(cancelled).unwrap_or(0),
                    proven,
                    exhaustive,
                    sample: serde_json::from_str(&sample).unwrap_or_default(),
                    own_name,
                    cause: unsupported.then(|| super::guard::cause_of(&ij)).flatten(),
                });
            }
            Ok::<_, anyhow::Error>((total, items, next_cursor, scanned))
        })
        .await?;
    Ok(Json(Cancellations {
        total: u64::try_from(total).unwrap_or(0),
        items,
        next_cursor,
        scanned,
    }))
}

async fn build_now(
    State(s): State<SharedState>,
    ApiPath(id): ApiPath<String>,
) -> ApiResult<impl IntoResponse> {
    let model = s.config.model().await?;
    if !model.bundles.contains_key(&id) {
        return Err(ApiError::not_found("no such bundle"));
    }
    // Read before the request is in, so the build that takes it can't have ended yet: it ends with
    // a later attempt, and the bundle reads as building from the request until it does.
    let b = id.clone();
    let attempt = s
        .db
        .read(move |c| Ok::<_, anyhow::Error>(super::store::live_build_row(c, &b)?.map_or(0, |r| r.attempt)))
        .await?;
    s.compiler.request(
        &super::BuildCx::of(&s),
        &id,
        super::Request {
            reasons: ["build now (UI)".into()].into(),
            force: true,
            ..super::Request::default()
        },
        Priority::P0,
    );
    Ok((
        StatusCode::ACCEPTED,
        Json(BuildQueued {
            bundle: id,
            queued: true,
            attempt,
        }),
    ))
}

pub(crate) struct ExplainTarget {
    spec: Spec,
    runs: spec::Runs,
    pub built: BuiltMatch,
    represents: Represents,
    /// The built version that holds the content, if one does.
    version: Option<String>,
    _pin: Option<crate::entries::Pin>,
}

fn load_explain_target(
    c: &rusqlite::Connection,
    bundle: &str,
    head: Option<&str>,
    current: Spec,
    entries: &crate::entries::Entries,
    now: jiff::Timestamp,
) -> anyhow::Result<Result<ExplainTarget, crate::logs::replay::Unavailable>> {
    let (build_row, has_built) = build_of(c, &current)?;
    match head {
        Some(h) => match crate::logs::replay::load_version(c, entries, bundle, h)? {
            Err(u) => Ok(Err(u)),
            Ok(v) => {
                let built_at: Option<String> = c
                    .query_row(
                        "SELECT published_at FROM bundle_versions WHERE bundle_id = ?1 AND head_id = ?2",
                        rusqlite::params![bundle, v.head_id],
                        |r| r.get::<_, Option<String>>(0),
                    )
                    .optional()?
                    .flatten();
                let built = if !has_built {
                    BuiltMatch::NotBuilt
                } else if build_row.as_ref().and_then(|r| r.head_id.as_deref()) == Some(v.head_id.as_str()) {
                    BuiltMatch::Same
                } else {
                    BuiltMatch::Differs
                };
                Ok(Ok(ExplainTarget {
                    version: Some(v.head_id.clone()),
                    spec: v.spec,
                    runs: v.runs,
                    built,
                    represents: Represents {
                        kind: "head".into(),
                        head: Some(v.head_id),
                        built_at,
                    },
                    _pin: None,
                }))
            }
        },
        None => {
            let snapshot = spec::snapshot(entries, &current);
            Ok(Ok(ExplainTarget::current(c, current, &snapshot, now)?))
        }
    }
}

/// The bundle's build row, and whether it has a build.
fn build_of(c: &rusqlite::Connection, spec: &Spec) -> anyhow::Result<(Option<super::store::BuildRow>, bool)> {
    let live = super::store::incarnation(c, &spec.id)?;
    let row = super::store::build_row(c, &spec.id)?.filter(|r| live == Some(r.incarnation));
    let has_built = row.as_ref().is_some_and(|r| {
        if spec.has_edge_bundle() {
            r.head_id.is_some()
        } else {
            r.built_at.is_some()
        }
    });
    Ok((row, has_built))
}

impl ExplainTarget {
    /// The bundle's feeds as `snapshot`, which holds its members at least, has them.
    pub(crate) fn current(
        c: &rusqlite::Connection,
        spec: Spec,
        snapshot: &crate::entries::Snapshot,
        now: jiff::Timestamp,
    ) -> anyhow::Result<ExplainTarget> {
        let of_members = |runs: &spec::Runs| -> spec::Runs {
            let member = |feed: &str| spec.feeds().any(|f| f == feed);
            let runs = runs.iter().filter(|(feed, _)| member(feed));
            runs.map(|(feed, run)| (feed.clone(), *run)).collect()
        };
        let (build_row, has_built) = build_of(c, &spec)?;
        let built = if !has_built {
            BuiltMatch::NotBuilt
        } else {
            let (eff, _) = super::tier::effective_in(c, &spec, now)?;
            let fresh = build_row.as_ref().is_some_and(|r| {
                r.definition_hash == eff.def_hash
                    && r.state.ignores == eff.ignores
                    && spec::feeds_up_to_date(&r.feed_runs, &of_members(&snapshot.changed_runs))
                    // A build that ended after the snapshot can hold newer content than it.
                    && r.feed_runs.iter().all(|(feed, run)| snapshot.runs.get(feed) >= Some(run))
            });
            if fresh {
                BuiltMatch::Same
            } else {
                BuiltMatch::Differs
            }
        };
        Ok(ExplainTarget {
            version: build_row
                .and_then(|r| r.head_id)
                .filter(|_| built == BuiltMatch::Same),
            runs: of_members(&snapshot.runs),
            spec,
            built,
            represents: Represents {
                kind: "current_feeds".into(),
                head: None,
                built_at: None,
            },
            _pin: Some(snapshot.pin.clone()),
        })
    }
}

/// The rules of a bundle that can meet some values, and the reference matcher over them.
pub(crate) struct ExplainRules<'a> {
    c: &'a rusqlite::Connection,
    entries: &'a Entries,
    target: &'a ExplainTarget,
    view: View<'a>,
    rows: Vec<Row>,
    local: Option<LocalByFeed>,
    matcher: picket_rules::BundleMatcher,
    /// The bundle has more pattern rules than [`View::pattern_cap`], and none was read.
    pub partial: bool,
    /// Whether the version's rewrite orders could be read, once they were needed.
    ordered: Option<bool>,
}

impl<'a> ExplainRules<'a> {
    pub(crate) fn read(
        c: &'a rusqlite::Connection,
        entries: &'a Entries,
        target: &'a ExplainTarget,
        values: &[Value],
    ) -> anyhow::Result<ExplainRules<'a>> {
        ExplainRules::without(c, entries, target, values, None)
    }

    /// [`Self::read`], if the bundle ignored `ignored` too.
    pub(crate) fn without(
        c: &'a rusqlite::Connection,
        entries: &'a Entries,
        target: &'a ExplainTarget,
        values: &[Value],
        ignored: Option<super::ignore::Target>,
    ) -> anyhow::Result<ExplainRules<'a>> {
        let ExplainTarget { spec, runs, .. } = target;
        let view = View::new(entries, spec, runs)?.without(ignored);
        let mut bad = 0u64;
        let mut rows: Vec<Row> = Vec::new();
        // Keys at each suffix of a name, whole wire labels, or of an address's text labels, beside
        // its IP rules, as the edge and replay match it.
        let keys: BTreeSet<String> = values.iter().flat_map(crate::logs::replay::value_keys).collect();
        for key in &keys {
            rows.extend(view.key_rules(c, key, &mut bad)?);
        }
        // Kept once each as they are read: a range can hold many of the values.
        let once = |rows: &mut Vec<Row>| {
            rows.sort_by(|a, b| a.order.cmp(&b.order));
            rows.dedup_by(|a, b| a.order == b.order);
        };
        for value in values {
            if let Value::Ip(ip) = value {
                rows.extend(crate::logs::replay::ip_rules_covering(c, &view, *ip, &mut bad)?);
                once(&mut rows);
            }
        }
        let patterns = view.patterns_and_exceptions(c, view.pattern_cap(), &mut bad)?;
        let partial = patterns.is_err();
        rows.extend(patterns.unwrap_or_default());
        once(&mut rows);
        let local = view.local_exceptions(c, &mut bad)?.map(|(l, _)| l);
        let cuts = local
            .as_ref()
            .map(|l| super::source::cuts(l, &rows))
            .unwrap_or_default();
        let left_out =
            super::compile::LeftOutRules::of(&view, c, local.as_ref())?.left_out(spec.purpose, &rows);
        let matcher = super::source::reference_matcher(spec.purpose, &rows)
            .with_cuts(cuts)
            .with_rules_left_out(left_out)
            .with_regex_budget(spec.pattern_budget)
            .with_public_suffix_list(crate::psl::rules_list());
        Ok(ExplainRules {
            c,
            entries,
            target,
            view,
            rows,
            local,
            matcher,
            partial,
            ordered: None,
        })
    }

    /// What `ask` finds in the matcher, and true when it turns on an order of rewrites that isn't
    /// known.
    pub(crate) fn decide(
        &mut self,
        ask: impl Fn(&picket_rules::BundleMatcher) -> picket_rules::MatchResult,
    ) -> anyhow::Result<(picket_rules::MatchResult, bool)> {
        let r = ask(&self.matcher);
        if self.ordered == Some(true) || !super::source::rewrite_order_decides(&self.matcher, &r) {
            return Ok((r, false));
        }
        if self.ordered.is_none() {
            let (c, entries, spec) = (self.c, self.entries, &self.target.spec);
            let load = |h| crate::logs::replay::load_version(c, entries, &spec.id, h);
            let version = self.target.version.as_deref().map(load).transpose()?;
            let version = version.and_then(Result::ok);
            let cut = self.local.as_ref().and_then(|l| l.rich_cut.as_ref());
            let orders = stored_orders(c, entries, &self.view, version.as_ref(), cut, &self.rows)?;
            self.ordered = Some(orders.is_some());
            if let Some(orders) = orders {
                let none = super::source::reference_matcher(spec.purpose, &[]);
                self.matcher = std::mem::replace(&mut self.matcher, none).with_rewrite_orders(&orders);
                return Ok((ask(&self.matcher), false));
            }
        }
        Ok((r, true))
    }

    /// A match of [`Self::decide`] with its line; `None` when its rule isn't one of these.
    pub(crate) fn shown(&self, m: &picket_rules::matcher::RuleMatch) -> anyhow::Result<Option<ExplainMatch>> {
        let Some(row) = self.rows.get(m.rule) else {
            return Ok(None);
        };
        let (rule, line) = self.view.raw_of(self.c, row)?.unwrap_or_default();
        Ok(Some(ExplainMatch {
            feed: row.feed.clone(),
            rule,
            line,
            role: serde_json::to_value(m.role).unwrap_or_default(),
            level: m.level.map(|l| format!("{l:?}")),
        }))
    }
}

/// The rule that a feed reads `line`, written for one name, as.
fn rule_of_line(line: &str) -> Option<Rule> {
    // A feed takes some names only with this option, and reads the line the same way then.
    let read = ReadOptions {
        literal_punycode: true,
        ..ReadOptions::default()
    };
    match parse_line_with(Format::Adblock, read, line, false) {
        Line::Items(items) => items.into_iter().find_map(|i| match i {
            Item::Rule(r) => Some(r),
            _ => None,
        }),
        _ => None,
    }
}

/// The `$badfilter` rules among `rows`, the rules of an allow bundle that can meet a value, that each cancel
/// `@@||name^` for it if a feed of the bundle had that line: its feeds act as one list. `decide` asks a
/// matcher about the value. None for other bundles.
fn cancel_allow(
    view: &View<'_>,
    c: &rusqlite::Connection,
    name: &str,
    rows: &[Row],
    decide: impl Fn(&picket_rules::BundleMatcher) -> picket_rules::MatchResult,
) -> anyhow::Result<Vec<CancellingRule>> {
    if view.spec.purpose != crate::config::model::BundlePurpose::Allow {
        return Ok(vec![]);
    }
    let Some(allow) = rule_of_line(&format!("@@||{name}^")) else {
        return Ok(vec![]);
    };
    let allow = Row::alone(String::new(), allow, 0);
    let cancels = |r: &&Row| {
        let with = [(*r).clone(), allow.clone()];
        let matcher = super::source::reference_matcher(crate::config::model::BundlePurpose::Allow, &with)
            .with_public_suffix_list(crate::psl::rules_list());
        let matches = decide(&matcher).matches;
        matches
            .iter()
            .any(|m| m.rule == 1 && m.role == Role::Overridden(OverriddenBy::Badfilter))
    };
    // Those of its text: a matcher for each of the others would find nothing.
    let of_text = rows
        .iter()
        .filter(|r| picket_rules::badfilter::cancels(&r.rule, &allow.rule));
    let named = of_text.filter(cancels).map(|row| {
        let (rule, line) = view.raw_of(c, row)?.unwrap_or_default();
        Ok(CancellingRule {
            feed: row.feed.clone(),
            rule,
            line,
        })
    });
    named.collect()
}

/// The query's `answer`, if its `profile` checks an answer even after an allow.
fn checked_answer(model: &crate::config::model::Model, q: &ExplainQuery) -> ApiResult<Option<String>> {
    let answer = q
        .answer
        .as_deref()
        .map(|a| a.trim_end_matches('.').to_ascii_lowercase());
    if answer.as_ref().is_some_and(|a| a.len() > MAX_EXPLAIN_NAME) {
        return Err(ApiError::bad_request("answer: a DNS name or an address"));
    }
    let profile = q.profile.as_ref().and_then(|p| model.profiles.get(p));
    Ok(answer.filter(|_| profile.is_some_and(|p| p.edge.response_checks.apply(true))))
}

/// True when a line `@@||name^` in a bundle of `purpose`, an allow bundle, doesn't allow `answer`, a name or an
/// address.
fn leaves_answer(
    purpose: crate::config::model::BundlePurpose,
    name: &str,
    answer: Option<&str>,
    ctx: &picket_rules::QueryCtx<'_>,
) -> bool {
    let allows = purpose == crate::config::model::BundlePurpose::Allow;
    let Some(answer) = answer.filter(|_| allows) else {
        return false;
    };
    let rule = rule_of_line(&format!("@@||{name}^"));
    let rows: Vec<Row> = rule
        .map(|r| Row::alone(String::new(), r, 0))
        .into_iter()
        .collect();
    let matcher = super::source::reference_matcher(purpose, &rows);
    let found = match answer.parse::<IpAddr>() {
        Ok(ip) => matcher.match_ip(ip, ctx),
        Err(_) => matcher.match_dotted(answer, ctx),
    };
    found.outcome != picket_rules::Outcome::Allow
}

/// The feeds of a block bundle whose own rules would cancel `||block^` for `name` if it were added
/// to them: the reference matcher's answer with the line in each feed that has an exception or a
/// `$badfilter` rule among `rows`, the bundle's rules that can meet the name.
fn cancelled_blocks(
    name: &str,
    block: &str,
    rows: &[Row],
    local: &LocalByFeed,
    ctx: &picket_rules::QueryCtx<'_>,
) -> Vec<String> {
    let Some(block) = rule_of_line(&format!("||{block}^")) else {
        return vec![];
    };
    let mut with: Vec<Row> = rows
        .iter()
        .filter(|r| r.rule.is_exception() || r.rule.is_badfilter())
        .cloned()
        .collect();
    let feeds: BTreeSet<String> = with.iter().map(|r| r.feed.clone()).collect();
    let first = with.len();
    with.extend(feeds.into_iter().map(|f| Row::alone(f, block.clone(), 0)));
    super::source::reference_matcher(crate::config::model::BundlePurpose::Block, &with)
        .with_cuts(super::source::cuts(local, &with))
        .with_public_suffix_list(crate::psl::rules_list())
        .match_dotted(name, ctx)
        .matches
        .iter()
        .filter(|m| m.rule >= first && matches!(m.role, Role::Overridden(_)))
        .filter_map(|m| with.get(m.rule).map(|r| r.feed.clone()))
        .collect()
}

/// The orders `version` stores for the rewrites among `rows`, by index; `None` when they aren't known.
fn stored_orders(
    c: &rusqlite::Connection,
    entries: &Entries,
    view: &View<'_>,
    version: Option<&VersionInfo>,
    cut: Option<&OrderKey>,
    rows: &[Row],
) -> anyhow::Result<Option<HashMap<usize, MatchOrder>>> {
    let Some(version) = version else { return Ok(None) };
    let stored = RewriteOrders::of(c, entries, view, version, cut)?;
    Ok(stored.map(|stored| {
        let rows = rows.iter().enumerate();
        rows.filter_map(|(i, row)| Some((i, stored.get(row)?))).collect()
    }))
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
    if name.is_empty() || name.len() > MAX_EXPLAIN_NAME {
        return Err(ApiError::bad_request("name: a DNS name or an address"));
    }
    let block = q.block.as_deref().unwrap_or(&name).trim_end_matches('.');
    let block = block.to_ascii_lowercase();
    if name != block && !name.ends_with(&format!(".{block}")) {
        return Err(ApiError::bad_request("block: the name or a parent of it"));
    }
    let qtype = match &q.qtype {
        Some(t) => picket_wire::types::rtype_from_text(t)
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
    let ip: Option<IpAddr> = match q.value_type {
        Some(ExplainValueType::Name) => None,
        Some(ExplainValueType::Address) => Some(
            name.parse()
                .map_err(|_| ApiError::bad_request("name: an address, as value_type says"))?,
        ),
        None => name.parse().ok(),
    };
    let checked_answer = checked_answer(&model, &q)?;
    let entries = s.entries.clone();
    let head = q.head.clone().filter(|h| !h.is_empty());
    // A record's 16 characters at least: a shorter prefix could name any of several versions.
    if let Some(h) = &head
        && !(MIN_HEAD..=MAX_HEAD).contains(&h.len())
    {
        return Err(ApiError::bad_request(
            "head: a version id, 16 hex characters or the whole id",
        ));
    }
    let bundle = id.clone();
    let now = s.clock.now();
    let out =
        s.db.read(move |c| {
            // The version `head=` names, or the feeds as they stand now (pinned while read).
            let target = match load_explain_target(c, &bundle, head.as_deref(), current, &entries, now)? {
                Ok(t) => t,
                Err(u) => return Ok::<_, anyhow::Error>(Err(u)),
            };
            let value = match ip {
                Some(ip) => Value::Ip(ip),
                None => Value::Name(
                    picket_rules::OwnedName::from_dotted(&name)
                        .as_labels()
                        .iter()
                        .map(|l| l.to_vec())
                        .collect(),
                ),
            };
            let mut rules = ExplainRules::read(c, &entries, &target, &[value])?;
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
            let decide = |matcher: &picket_rules::BundleMatcher| match ip {
                Some(ip) => matcher.match_ip(ip, &ctx),
                None => matcher.match_dotted(&name, &ctx),
            };
            let (r, rewrite_order_unknown) = rules.decide(decide)?;
            let ExplainRules {
                view, rows, local, ..
            } = &rules;
            let block_cancelled_in = match (local, ip) {
                (Some(local), None) => cancelled_blocks(&name, &block, rows, local, &ctx),
                _ => vec![],
            };
            let purpose = target.spec.purpose;
            let allow_cancelled_by = cancel_allow(view, c, &block, rows, decide)?;
            let allow_leaves_answer = leaves_answer(purpose, &block, checked_answer.as_deref(), &ctx);
            let shown = r.matches.iter().filter_map(|m| rules.shown(m).transpose());
            let matches = shown.collect::<anyhow::Result<_>>()?;
            let partial = rules.partial;
            Ok::<_, anyhow::Error>(Ok(Explanation {
                bundle: target.spec.id.clone(),
                name: name.clone(),
                outcome: serde_json::to_value(&r.outcome).unwrap_or_default(),
                step: r.step.map(|s| format!("{s:?}").to_ascii_lowercase()),
                matches,
                partial,
                rewrite_order_unknown,
                block_cancelled_in,
                allow_cancelled_by,
                allow_leaves_answer,
                feed_runs: target.runs.clone(),
                built: target.built,
                represents: target.represents.clone(),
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
    super::ignore_api::route(Routes::new())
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
            Op::get(
                "/bundles/{id}/cancellations",
                "listBundleCancellations",
                "The exception and $badfilter rules that cancel rules of other feeds of the bundle (in a block bundle, only its $dnsrewrite exceptions do) and, with a cause, a block bundle's exceptions that leave blocks of their own feed in place, by feed and most cancelled first, each with its line, count and a sample of those rules (the full lists behind its grouped cross_feed_cancellation and unsupported_exception alerts)",
                "bundles",
            )
            .query::<CancellationsQuery>()
            .ok::<Cancellations>(),
            cancellations,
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

#[cfg(test)]
mod tests {
    use super::PSL_RULES;

    /// The rules of one suffix are read by its index, whether or not `ANALYZE` has run and whatever the
    /// table held then.
    #[test]
    fn the_rules_of_a_public_suffix_are_read_by_its_index() {
        let c = rusqlite::Connection::open_in_memory().unwrap();
        c.execute_batch(crate::db::schema::CORE.sql).unwrap();
        let by_index = || {
            let sql = format!("EXPLAIN QUERY PLAN {PSL_RULES}");
            let args = rusqlite::params!["b", "f", "n1.ck", "", 11];
            let plan: String = c.query_row(&sql, args, |r| r.get(3)).unwrap();
            let index = "INDEX bundle_psl_hits_suffix (bundle_id=? AND feed_id=? AND icann=? AND suffix=?";
            assert!(plan.contains(index), "{plan}");
        };
        by_index();
        // Statistics of three rules, then of many.
        for n in [3, 2_000] {
            c.execute(
                "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?1)
                 INSERT OR IGNORE INTO bundle_psl_hits(bundle_id, feed_id, rule_hash, suffix, identity_json)
                 SELECT 'b', 'f', printf('%08x', i), 'n' || i || '.ck', '{}' FROM n",
                [n],
            )
            .unwrap();
            c.execute_batch("ANALYZE").unwrap();
            by_index();
        }
    }
}
