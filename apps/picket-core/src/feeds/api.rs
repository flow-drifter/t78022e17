//! The feeds' UI API (api.md §7, core.md §12 Feed providers, Feeds and Safety checks pages),
//! under `/api/ui/v1`, beside the generic feed provider and feed CRUD:
//!
//! | Route | What |
//! |---|---|
//! | `GET feed-provider-status`, `GET feed-providers/{id}/status` | providers' trigger, checks, `k`, listing, SQS state |
//! | `POST feed-providers/{id}/check` | "Check now" (checks are per provider, never per feed): bypasses the trigger, not `min_interval` |
//! | `GET feed-providers/{id}/listing` | the stored listing (or declared paths), S3 ListObjectsV2-style (`?prefix=&delimiter=/`: folders and files) or a search of the paths (`?q=`), paged, each file with its feed or none |
//! | `POST feed-providers/{id}/files` | **Add as feed**: appends the file to the provider's `files` |
//! | `GET feed-providers/{id}/checks`, `GET feed-providers/{id}/backtest` | provider check history; a replay with simulated checks |
//! | `GET feed-providers-review` | new feeds awaiting review (an open `feed_added`) |
//! | `POST feed-providers-add-url` | add a feed by URL: picks or creates the provider, adds the file to its `files` |
//! | `GET download-modules` | each download module with its `Config` schema and whether it lists files |
//! | `GET feed-providers/{id}/resolved`, `POST download-modules/{module}/resolve` | a provider's intent, what it inherits and runs with, each field's source (#70, [`live`]) |
//! | `GET feeds/{id}/resolved`, `POST feed-drafts/resolve` | the same for a feed |
//! | `GET feed-status`, `GET feeds/{id}/status` | every feed's status; one feed's status, metrics and learned schedule |
//! | `GET feeds/{id}/uses` | whom the feed blocks and allows for, and the lookup providers its names are sent to or kept from |
//! | `GET feeds/{id}/runs`, `GET feeds/{id}/runs/{run}` | run history, a run's result (counts, parse errors, policy drops) |
//! | `POST feeds/{id}/parser-replay` | approve or retry reading the accepted file with a new parser |
//! | `GET feeds/{id}/checks` | check history |
//! | `GET feeds/{id}/entries` | the feed's current entries |
//! | `GET feeds/{id}/policy-drops` | rules `rule_policy` dropped |
//! | `GET feeds/{id}/schedule` | the learned pattern |
//! | `GET/PUT feeds/{id}/file`, `POST feeds/{id}/file/lines` | manual feed files |
//! | `GET feeds/{id}/export` (`?as=file`), `GET feeds/{id}/export-size` | export (feeds.md §4) |
//! | `POST feeds/import`, `POST feeds/{id}/import` | import into a new manual feed, an existing manual feed, or a provider feed |
//! | `GET feed-presets`, `POST feed-presets/{id}` | bundled presets |
//! | `GET safety-findings` | reference bundles, their member feeds, the feeds whose `safety_check_against` names each |

mod github_url;
mod live;

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use rusqlite::{OptionalExtension, params};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::store::{self, RunRow};
use super::types::TypeCounts;
use super::{Cause, Triggered, manual, presets};
use crate::config::Actor;
use crate::config::model::{BundlePurpose, FeedDef, FeedProviderDef, Mode};
use crate::modules::download::archive::ArchiveRefusal;
use crate::state::SharedState;
use crate::web::api::{Page, PageQuery, RangedPage, decode_cursor, encode_cursor};
use crate::web::error::{ApiError, ApiJson, ApiPath, ApiQuery, ApiResult};
use crate::web::media::{self, Media};
use crate::web::openapi::{self, Components, Op, Routes};
use crate::web::protect::PeerAddr;
use crate::web::range::RangeQuery;

fn actor(peer: Option<axum::Extension<PeerAddr>>) -> Actor {
    Actor::ui(peer.map(|p| crate::net::canonical_ip(p.0.0.ip()).to_string()))
}

/// The page size (`web::api::limit_param`: `400` out of range).
fn limit(q: &PageQuery) -> ApiResult<usize> {
    q.limit()
}

fn cursor_i64(q: &PageQuery) -> ApiResult<i64> {
    match &q.cursor {
        None => Ok(i64::MAX),
        Some(c) => decode_cursor(c)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| ApiError::bad_request("bad cursor")),
    }
}

async fn def_of(s: &SharedState, id: &str) -> ApiResult<FeedDef> {
    s.feeds
        .def_or_reload(s, id)
        .await
        .ok_or_else(|| ApiError::not_found(format!("no feed {id:?}")))
}

/// Hits from attribution in the last 24 h (the series `feed_hits{feed, role}`).
#[derive(Clone, Debug, Default, Serialize, JsonSchema)]
pub struct Hits {
    pub decisive: f64,
    pub also_matched: f64,
}

/// A feed's status.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct FeedStatus {
    pub feed: String,
    pub name: String,
    /// Its feed provider (null for a manual feed).
    pub provider: Option<String>,
    /// The provider's file it reads (null for a manual feed).
    pub file: Option<String>,
    pub enabled: bool,
    pub manual: bool,
    /// A check or run is in progress.
    pub busy: bool,
    /// The provider's next check (feeds are checked with their provider).
    pub next_check: Option<String>,
    /// The feed's own ask.
    pub next_ask: Option<String>,
    pub last_check: Option<String>,
    pub last_ok: Option<String>,
    /// Consecutive failed checks.
    pub failures: u32,
    pub failing_since: Option<String>,
    /// Why the last check failed; null when it succeeded or its record is no longer kept.
    pub last_error: Option<String>,
    /// The rate-limit pause of the provider's scope (a server cooldown: `github`'s rate limit,
    /// or an `http` origin's `Retry-After`): no check, "Check now" included, starts before it.
    pub paused_until: Option<String>,
    /// The last download (a run's source).
    pub last_download: Option<String>,
    /// The source's update time of the latest applied run.
    pub last_change: Option<String>,
    /// Seconds since that update.
    pub since_last_change_s: Option<i64>,
    pub checks_24h: u64,
    pub failures_24h: u64,
    pub changes_7d: u64,
    /// Entries per rule type in the feed's active version (derived from `feed_store`, independent
    /// of `feed_runs` retention).
    pub totals: TypeCounts,
    /// Active entries broken down by match kind (exact domain, subdomains, pattern, regex,
    /// rewrite, exception, IP literal/range, browser network/cosmetic/other).
    pub active_by_kind: crate::store::feed::MatchKindCounts,
    /// Active original Suricata signatures stored for this feed (separate from extracted records).
    pub original_signatures: u64,
    /// The held or rejected update and what can be done about it (#126); null when nothing
    /// waits.
    pub pending_update: Option<super::pending::PendingUpdate>,
    /// What core's current parser has not read of the feed's entries, and what reading them again
    /// waits for; null when it accounts for all of them.
    pub parser: Option<super::replay::ParserStatus>,
    pub latest_run: Option<RunRow>,
    /// A block bundle takes the DNS and IP rules of this downloaded list, but none of its lines gives one,
    /// and it doesn't look like a list for browsers.
    pub nothing_for_dns: bool,
    /// The files its list includes (`!#include`), which are not fetched: the feed lacks their rules.
    pub includes: super::types::Includes,
    /// The learned pattern in words.
    pub pattern: Option<String>,
    pub k: Option<f64>,
    /// How long after the source changed core saw it, over the last 7 days (UI need A-29).
    pub delay: DelayStats,
    /// Null while core can't read its metrics.
    pub hits_24h: Option<Hits>,
    /// A manual feed's file version, as `GET feeds/{id}/file` gives it without the content
    /// (null for a provider feed, or before the first save).
    pub version: Option<String>,
    /// When that file was saved: the `updated_at` of the run that reads it.
    pub saved_at: Option<String>,
    /// A manual feed's run that couldn't start (a full heavy lane) or failed: when core tries it
    /// again. With `busy`, it tells "a run is coming" from "no run is coming".
    pub manual_retry_at: Option<String>,
    /// Which of its settings do something given its format and modes (A-10), by path
    /// (`rule_policy.browser_changes`, `modes.ip`, `format_options.domains_as`, …), each with why
    /// not; `GET feed-formats` says what each format holds, for a draft.
    pub applicable: std::collections::BTreeMap<String, crate::config::applies::Applies>,
}

/// The delay between a change at the source and core's check that saw it (UI need A-29).
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct DelayStats {
    /// Over the changes whose time the source states exactly; null without one.
    pub median_s: Option<f64>,
    pub p90_s: Option<f64>,
    /// The population: `exact` changes the figures cover, and `interval_only` changes known only
    /// to have happened between two checks, which they leave out.
    pub sample: DelaySample,
    pub window_s: u64,
}

#[derive(Clone, Copy, Debug, Serialize, JsonSchema)]
pub struct DelaySample {
    pub exact: u64,
    pub interval_only: u64,
}

async fn status_of(s: &SharedState, def: &FeedDef) -> ApiResult<FeedStatus> {
    let id = def.id.clone();
    let now = s.clock.now();
    let day = crate::util::ts(&(now - jiff::SignedDuration::from_hours(24)));
    let week = crate::util::ts(&(now - jiff::SignedDuration::from_hours(24 * 7)));
    let f = id.clone();
    let manual = def.is_manual();
    let drops = |mode: Mode| mode == Mode::Drop;
    let wants_dns = !manual && !(drops(def.modes.dns.mode) && drops(def.modes.ip.mode));
    let (st, last_error, latest, change, counts, delays, file, inexact, active_store, orig_sigs, parsed) = s
        .db
        .read(move |c| {
            let file = if manual { store::manual_file(c, &f)? } else { None };
            let st = store::load_state(c, &f)?;
            let last_error = if st.failures > 0 {
                store::last_check_error(c, &f)?
            } else {
                None
            };
            let latest = c
                .query_row(
                    &format!("SELECT {} FROM feed_runs WHERE feed_id = ?1 ORDER BY id DESC LIMIT 1", store::RUN_COLUMNS),
                    [&f],
                    store::row_to_run,
                )
                .optional()?;
            let change = store::latest_change(c, &f)?;
            let mut parsed = store::file_parse(c, &f)?.unwrap_or_default();
            parsed.nothing_for_dns &= wants_dns && store::blocks_in_dns(c, &f)?;
            let active_store = if store::purge_pending(c, &f)? {
                None
            } else {
                crate::store::control::live_store(c, &f)?
            };
            let orig_sigs = super::suricata_sigs::active_count(c, &f)?;
            let inexact: i64 = c.query_row(
                "SELECT count(*) FROM feed_changes WHERE feed_id = ?1 AND exact = 0 AND origin = 'check' AND t_seen >= ?2",
                params![f, week],
                |r| r.get(0),
            )?;
            let counts: (i64, i64, i64) = c.query_row(
                "SELECT (SELECT count(*) FROM feed_checks WHERE feed_id = ?1 AND t >= ?2 AND method <> 'bootstrap'),
                        (SELECT count(*) FROM feed_checks WHERE feed_id = ?1 AND t >= ?2 AND ok = 0),
                        (SELECT count(*) FROM feed_changes WHERE feed_id = ?1 AND t_seen >= ?3 AND origin = 'check')",
                params![f, day, week],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )?;
            let mut st2 = c.prepare(
                "SELECT t_change, t_seen FROM feed_changes WHERE feed_id = ?1 AND exact = 1 AND origin = 'check' AND t_seen >= ?2",
            )?;
            let delays: Vec<f64> = st2
                .query_map(params![f, week], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
                .collect::<rusqlite::Result<Vec<_>>>()?
                .into_iter()
                .filter_map(|(a, b)| {
                    let (a, b) = (crate::util::parse_ts(&a)?, crate::util::parse_ts(&b)?);
                    Some((b - a).as_millis() as f64 / 1000.0)
                })
                .collect();
            Ok::<_, anyhow::Error>((st, last_error, latest, change, counts, delays, file, inexact, active_store, orig_sigs, parsed))
        })
        .await?;
    let mut delays = delays;
    delays.sort_by(f64::total_cmp);
    let pct = |q: f64| -> Option<f64> {
        (!delays.is_empty())
            .then(|| delays[crate::util::f64_to_usize(((delays.len() as f64 - 1.0) * q).round())])
    };
    let learner = s.feeds.learner(&id);
    let hits = hits_24h(s, &id).await;
    let last_change = change.as_ref().and_then(|r| {
        r.updated_at
            .clone()
            .or_else(|| r.confirmed_at.clone())
            .or_else(|| r.downloaded_at.clone())
    });
    let (active_totals, active_by_kind) = match active_store {
        Some(sr) => (
            TypeCounts {
                dns: sr.open[crate::store::feed::type_index(picket_rules::RuleType::Dns)],
                ip: sr.open[crate::store::feed::type_index(picket_rules::RuleType::Ip)],
                browser: sr.open[crate::store::feed::type_index(picket_rules::RuleType::Browser)],
            },
            sr.by_kind,
        ),
        None => (
            TypeCounts::default(),
            crate::store::feed::MatchKindCounts::default(),
        ),
    };
    let pdef = def.provider.as_deref().and_then(|p| s.feeds.provider_def(p));
    Ok(FeedStatus {
        feed: id.clone(),
        name: def.name.clone(),
        provider: def.provider.clone(),
        file: def.file.clone(),
        enabled: def.enabled,
        manual: def.is_manual(),
        busy: s.feeds.is_busy(&id),
        next_check: match (&def.provider, def.enabled) {
            (Some(p), true) => s.feeds.next_due(p).map(|t| crate::util::ts(&t)),
            _ => None,
        },
        next_ask: s.feeds.ask(&id).map(|t| crate::util::ts(&t)),
        last_check: st.last_check_at.map(|t| crate::util::ts(&t)),
        last_ok: st.last_ok_at.map(|t| crate::util::ts(&t)),
        failures: st.failures,
        failing_since: st.failing_since.map(|t| crate::util::ts(&t)),
        last_error,
        paused_until: pdef
            .as_ref()
            .and_then(|p| s.feeds.provider_paused_until(p))
            .map(|t| crate::util::ts(&t)),
        last_download: st.last_download_at.map(|t| crate::util::ts(&t)),
        since_last_change_s: last_change
            .as_deref()
            .and_then(crate::util::parse_ts)
            .map(|t| (now - t).as_secs().max(0)),
        last_change,
        checks_24h: crate::util::nonneg(counts.0),
        failures_24h: crate::util::nonneg(counts.1),
        changes_7d: crate::util::nonneg(counts.2),
        totals: active_totals,
        active_by_kind,
        original_signatures: orig_sigs,
        pending_update: super::pending::current(s, &id).await?,
        parser: super::replay::status(s, def).await?,
        latest_run: latest,
        nothing_for_dns: parsed.nothing_for_dns,
        includes: parsed.includes,
        pattern: learner
            .as_ref()
            .map(|l| l.describe(super::schedule::to_secs(now))),
        k: learner.as_ref().map(|l| l.k),
        delay: DelayStats {
            median_s: pct(0.5),
            p90_s: pct(0.9),
            sample: DelaySample {
                exact: delays.len() as u64,
                interval_only: crate::util::nonneg(inexact),
            },
            window_s: 7 * 86400,
        },
        hits_24h: hits,
        version: file.as_ref().map(|(_, v, _)| v.clone()),
        saved_at: file.as_ref().map(|(_, _, at)| crate::util::ts(at)),
        manual_retry_at: s.feeds.manual_retry(&id).map(|t| crate::util::ts(&t)),
        applicable: crate::config::applies::feed(def),
    })
}

/// `GET feed-formats` (A-10).
async fn feed_formats() -> Json<Vec<crate::config::applies::FormatInfo>> {
    Json(crate::config::applies::formats())
}

async fn hits_24h(s: &SharedState, feed: &str) -> Option<Hits> {
    let since = (s.clock.now() - jiff::SignedDuration::from_hours(24)).as_millisecond();
    let f = feed.to_string();
    s.metrics_db
        .read(move |c| Ok::<_, anyhow::Error>(hits_in(c, &f, since)?))
        .await
        .inspect_err(|e| tracing::warn!(feed, error = %format!("{e:#}"), "can't read a feed's decisions"))
        .ok()
}

/// A feed's `feed_hits` since `since` (Unix ms; core.md §6, §10): its two series found by their
/// exact labels (`series` is unique on name and labels, stored as `metrics::labels` serialise),
/// then their points through `points_series_ts`, so each status reads only its own feed's
/// series, however many feeds there are (core.md §3).
fn hits_in(c: &rusqlite::Connection, feed: &str, since: i64) -> rusqlite::Result<Hits> {
    let mut st = c.prepare_cached(
        "SELECT coalesce(sum(p.value), 0) FROM series s JOIN points p ON p.series_id = s.id
         WHERE s.name = 'feed_hits' AND s.labels_json = ?1 AND p.ts >= ?2",
    )?;
    let mut sum = |role: &str| -> rusqlite::Result<f64> {
        let labels = crate::metrics::labels("", &[("feed", feed), ("role", role)]);
        let labels = serde_json::to_string(&labels).unwrap_or_default();
        st.query_row(rusqlite::params![labels, since], |r| r.get(0))
    };
    Ok(Hits {
        decisive: sum("decisive")?,
        also_matched: sum("also_matched")?,
    })
}

async fn feed_status(
    State(s): State<SharedState>,
    ApiPath(id): ApiPath<String>,
) -> ApiResult<Json<FeedStatus>> {
    let def = def_of(&s, &id).await?;
    Ok(Json(status_of(&s, &def).await?))
}

async fn feed_uses(
    State(s): State<SharedState>,
    ApiPath(id): ApiPath<String>,
) -> ApiResult<Json<super::uses::FeedUses>> {
    let model = s.config.model().await?;
    let def = model.feeds.get(&id);
    let def = def.ok_or_else(|| ApiError::not_found(format!("no feed {id:?}")))?;
    let open = s.db.read(move |c| store::open_totals(c, &id)).await?;
    Ok(Json(super::uses::of(&model, def, &open)))
}

async fn all_status(
    State(s): State<SharedState>,
    ApiQuery(q): ApiQuery<PageQuery>,
) -> ApiResult<Json<Page<FeedStatus>>> {
    let page = KeyPage::of(&q)?;
    let model = s.config.model_of(crate::config::EntityKind::Feed).await?;
    Ok(Json(
        key_page(&model.feeds, &page, |def| status_of(&s, def)).await?,
    ))
}

/// The marker before the key inside [`key_page`]'s cursors, so a page ending at the empty key
/// (a declared path `""`) still gives a cursor that differs from none.
const KEY_CURSOR: char = '\0';

/// The key after which a [`key_page`] cursor continues: what follows [`KEY_CURSOR`]; a cursor
/// without it (given before the marker) is the key as a whole. `400` when it isn't one.
fn cursor_key(c: &str) -> ApiResult<String> {
    let k = decode_cursor(c).ok_or_else(|| ApiError::bad_request("bad cursor"))?;
    Ok(match k.strip_prefix(KEY_CURSOR) {
        Some(key) => key.to_string(),
        None => k,
    })
}

/// A [`key_page`] query, checked (api.md §7): the key its cursor continues after and the page
/// size, each `400` when it isn't one. A handler checks it before any work its page doesn't need
/// (a provider's listing: before reading and parsing the stored listing), so a bad cursor or
/// limit is refused for free.
struct KeyPage {
    after: Option<String>,
    limit: usize,
}

impl KeyPage {
    fn of(q: &PageQuery) -> ApiResult<Self> {
        Ok(Self {
            after: q.cursor.as_deref().map(cursor_key).transpose()?,
            limit: limit(q)?,
        })
    }
}

/// One page of a list in key order (api.md §7 cursor pagination): the entries after the query's
/// cursor, each read by `read`; the next cursor names the last key returned (after
/// [`KEY_CURSOR`]), when more follow.
/// `entries` comes in ascending key order, each key once. Each key is its item's own id or path,
/// so an item that exists throughout a walk shows on exactly one page, whatever else is added or
/// removed between pages. The status lists page so by id (`GET feed-status`,
/// `GET feed-provider-status`), a provider's listing by path or common prefix
/// (`GET feed-providers/{id}/listing`).
async fn key_page<'a, K, D, T, Fut>(
    entries: impl IntoIterator<Item = (K, &'a D)>,
    page: &KeyPage,
    mut read: impl FnMut(&'a D) -> Fut,
) -> ApiResult<Page<T>>
where
    K: AsRef<str>,
    D: ?Sized + 'a,
    Fut: std::future::Future<Output = ApiResult<T>>,
{
    let (after, lim) = (&page.after, page.limit);
    let mut items = Vec::new();
    let mut last: Option<K> = None;
    for (key, item) in entries
        .into_iter()
        .filter(|(key, _)| after.as_deref().is_none_or(|a| key.as_ref() > a))
    {
        if items.len() == lim {
            return Ok(Page {
                items,
                next_cursor: last.map(|k| encode_cursor(&format!("{KEY_CURSOR}{}", k.as_ref()))),
            });
        }
        items.push(read(item).await?);
        last = Some(key);
    }
    Ok(Page {
        items,
        next_cursor: None,
    })
}

/// `?cursor&limit&from&to` of a feed's runs or a provider's checks (A-1).
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
pub struct RangedPageQuery {
    /// The `next_cursor` of the previous page.
    #[schemars(length(min = 1))]
    pub cursor: Option<String>,
    /// Items per page (default 100, 1 to 500; else 400).
    #[schemars(range(min = 1, max = crate::web::api::MAX_LIMIT))]
    pub limit: Option<usize>,
    #[serde(flatten)]
    pub range: RangeQuery,
}

impl RangedPageQuery {
    fn page(&self) -> PageQuery {
        PageQuery {
            cursor: self.cursor.clone(),
            limit: self.limit,
        }
    }
}

/// A range's ends in the storage form; none without a range.
fn bounds(range: Option<crate::web::range::Range>) -> (Option<String>, Option<String>) {
    (
        range.map(|r| crate::util::ts(&r.from)),
        range.map(|r| crate::util::ts(&r.to)),
    )
}

/// A run's time for a range: when its content was downloaded, else when it was confirmed or
/// applied (a confirmation, a re-gate, a re-ingest); a parser replay's is its own.
const RUN_TIME: &str = "coalesce(replayed_at, downloaded_at, confirmed_at, updated_at)";

async fn runs(
    State(s): State<SharedState>,
    ApiPath(id): ApiPath<String>,
    ApiQuery(q): ApiQuery<RangedPageQuery>,
) -> ApiResult<Json<RangedPage<RunRow>>> {
    def_of(&s, &id).await?;
    let page = q.page();
    let before = cursor_i64(&page)?;
    let lim = limit(&page)?;
    let range = q.range.parse(false, s.clock.now())?;
    let (from, to) = bounds(range);
    let (mut items, oldest) =
        s.db.read(move |c| {
            let mut st = c.prepare(&format!(
                "SELECT {} FROM feed_runs WHERE feed_id = ?1 AND id < ?2
                   AND (?4 IS NULL OR {RUN_TIME} >= ?4) AND (?5 IS NULL OR {RUN_TIME} < ?5)
                 ORDER BY id DESC LIMIT ?3",
                store::RUN_COLUMNS
            ))?;
            let v = st
                .query_map(params![id, before, lim + 1, from, to], store::row_to_run)?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let oldest: Option<String> = c.query_row(
                &format!("SELECT min({RUN_TIME}) FROM feed_runs WHERE feed_id = ?1"),
                [&id],
                |r| r.get(0),
            )?;
            Ok::<_, anyhow::Error>((v, oldest))
        })
        .await?;
    let next = page_end(&mut items, lim, |r| r.id);
    Ok(Json(RangedPage {
        items,
        next_cursor: next,
        range: range.map(|r| ranged(r, oldest.as_deref())),
    }))
}

/// Cuts `items`, read with one row more than `lim`, to the page; the cursor of its last row when
/// there are more.
fn page_end<T>(items: &mut Vec<T>, lim: usize, id: impl Fn(&T) -> i64) -> Option<String> {
    if items.len() > lim {
        items.truncate(lim);
        items.last().map(|r| encode_cursor(&id(r).to_string()))
    } else {
        None
    }
}

/// The range a list was read in, with the oldest row its source still holds.
fn ranged(r: crate::web::range::Range, oldest: Option<&str>) -> crate::web::range::RangeUsed {
    let kept = oldest.and_then(crate::util::parse_ts);
    crate::web::range::RangeUsed::new(r, kept, kept.is_some_and(|k| k > r.from))
}

/// A rule `rule_policy` dropped.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct PolicyDrop {
    pub id: i64,
    /// `redirects`, `client_rules`, `browser_changes` (comma-separated when several cover it).
    pub option: String,
    /// The rule as written (shown as text only).
    pub raw: String,
    pub first_run: i64,
    pub last_seen_run: i64,
    /// `open` while the feed has the rule, `resolved` after.
    pub status: String,
}

/// A run with its dropped rules.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct RunDetail {
    pub run: RunRow,
    /// Rules this run's `rule_policy` dropped (the first 100).
    pub policy_drops: Vec<PolicyDrop>,
}

fn row_to_drop(r: &rusqlite::Row<'_>) -> rusqlite::Result<PolicyDrop> {
    Ok(PolicyDrop {
        id: r.get(0)?,
        option: r.get(1)?,
        raw: r.get(2)?,
        first_run: r.get(3)?,
        last_seen_run: r.get(4)?,
        status: r.get(5)?,
    })
}

async fn run_detail(
    State(s): State<SharedState>,
    ApiPath((id, run)): ApiPath<(String, i64)>,
) -> ApiResult<Json<RunDetail>> {
    def_of(&s, &id).await?;
    let r =
        s.db.read(move |c| {
            // A held or rejected run that was applied later moved to a newer id (its old one is
            // in `source_run`): the old id still finds it (alerts and events name it).
            let found = match store::run_by_id(c, run)?.filter(|r| r.feed_id == id) {
                Some(r) => Some(r),
                None => c
                    .query_row(
                        &format!(
                            "SELECT {} FROM feed_runs WHERE feed_id = ?1 AND source_run = ?2",
                            store::RUN_COLUMNS
                        ),
                        params![id, run],
                        store::row_to_run,
                    )
                    .optional()?,
            };
            let Some(run) = found else {
                return Ok::<_, anyhow::Error>(None);
            };
            let mut st = c.prepare(
                "SELECT id, option, raw, first_run, last_seen_run, status FROM policy_drops
                 WHERE feed_id = ?1 AND first_run <= ?2 AND last_seen_run >= ?2 ORDER BY id LIMIT 100",
            )?;
            let drops = st
                .query_map(params![id, run.id], row_to_drop)?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(Some(RunDetail {
                run,
                policy_drops: drops,
            }))
        })
        .await?;
    r.map(Json).ok_or_else(|| ApiError::not_found("no such run"))
}

async fn accept_run(
    State(s): State<SharedState>,
    ApiPath((id, run)): ApiPath<(String, i64)>,
    ApiJson(body): ApiJson<super::pending::AcceptBody>,
) -> ApiResult<Json<super::pending::AcceptOutcome>> {
    def_of(&s, &id).await?;
    super::pending::accept(&s, &id, run, body.blob).await.map(Json)
}

async fn parser_replay(
    State(s): State<SharedState>,
    ApiPath(id): ApiPath<String>,
    ApiJson(body): ApiJson<super::replay::ReplayBody>,
) -> ApiResult<Json<super::replay::ParserStatus>> {
    let def = def_of(&s, &id).await?;
    super::replay::act(&s, &def, body).await.map(Json)
}

async fn discard_run(
    State(s): State<SharedState>,
    ApiPath((id, run)): ApiPath<(String, i64)>,
) -> ApiResult<Json<RunRow>> {
    def_of(&s, &id).await?;
    super::pending::discard(&s, &id, run).await.map(Json)
}

/// One check.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct CheckView {
    pub id: i64,
    pub t: String,
    pub duration_ms: Option<i64>,
    pub method: Option<String>,
    pub ok: bool,
    pub changed: Option<bool>,
    pub bytes: Option<i64>,
    /// The provider's version at the check.
    pub version: Option<String>,
    pub predicted_rate: Option<f64>,
    pub error: Option<String>,
    /// Why an archive was refused, when `error` reports an archive refusal.
    pub archive_refusal: Option<ArchiveRefusal>,
}

async fn checks(
    State(s): State<SharedState>,
    ApiPath(id): ApiPath<String>,
    ApiQuery(q): ApiQuery<PageQuery>,
) -> ApiResult<Json<Page<CheckView>>> {
    def_of(&s, &id).await?;
    let before = cursor_i64(&q)?;
    let lim = limit(&q)?;
    let mut items = s
        .db
        .read(move |c| {
            let mut st = c.prepare(
                "SELECT id, t, duration_ms, method, ok, changed, bytes, ref, predicted_rate, error FROM feed_checks
                 WHERE feed_id = ?1 AND id < ?2 ORDER BY id DESC LIMIT ?3",
            )?;
            let v = st
                .query_map(params![id, before, lim + 1], |r| {
                    let error: Option<String> = r.get(9)?;
                    Ok(CheckView {
                        id: r.get(0)?,
                        t: r.get(1)?,
                        duration_ms: r.get(2)?,
                        method: r.get(3)?,
                        ok: r.get::<_, i64>(4)? != 0,
                        changed: r.get::<_, Option<i64>>(5)?.map(|v| v != 0),
                        bytes: r.get(6)?,
                        version: r.get(7)?,
                        predicted_rate: r.get(8)?,
                        archive_refusal: error.as_deref().and_then(ArchiveRefusal::of_error),
                        error,
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok::<_, anyhow::Error>(v)
        })
        .await?;
    let next = page_end(&mut items, lim, |r| r.id);
    Ok(Json(Page {
        items,
        next_cursor: next,
    }))
}

/// `?rule_type=&q=&cursor=&limit=` on the entry list.
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
pub struct EntryQuery {
    /// dns, ip, browser, or suricata (original signatures).
    #[schemars(extend("enum" = ["dns", "ip", "browser", "suricata"]))]
    pub rule_type: Option<String>,
    /// A substring of the rule as written (supports both literal and defanged indicators).
    pub q: Option<String>,
    /// The `next_cursor` of the previous page.
    #[schemars(length(min = 1))]
    pub cursor: Option<String>,
    /// Items per page (default 100, 1 to 500; else 400).
    #[schemars(range(min = 1, max = crate::web::api::MAX_LIMIT))]
    pub limit: Option<usize>,
}

/// One entry of the feed's accepted version (`feed_entries`, or original Suricata signatures
/// when `rule_type=suricata`): as its latest applied run left it, never an unfinished run's.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct EntryView {
    pub id: i64,
    pub rule_type: String,
    pub key: String,
    pub kind: String,
    pub flags: i64,
    /// The rule as written, as first seen (shown as text only).
    pub raw: String,
    /// The start of `raw` up to the note at its end, which the parser doesn't read. Absent without a note.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    /// The entry is an exception of a range of addresses (`@@192.0.2.0/24`). It is a rule for browsers and
    /// exempts no address.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub range_exception: bool,
    pub line_no: Option<i64>,
    pub first_run: i64,
    pub first_seen_at: String,
    pub last_seen_at: String,
    /// `aggregate` types: when the first applied run without it ran.
    pub dropped_at: Option<String>,
    /// `aggregate` types with `expire_after`: when a dropped entry expires.
    pub expires_at: Option<String>,
    /// Effective rule action: `block`, `allow`, `rewrite`, `badfilter`, or Suricata signature action.
    pub effect: String,
    /// In a feed that an ignore bundle holds: whether the entry takes rules out of the block bundles. Null in
    /// any other feed.
    pub ignores: Option<bool>,
    /// A Suricata signature its publisher ships commented out. It blocks nothing; a sensor gets it
    /// as a comment, which `suricata-update` enables when another rule needs its flowbits.
    pub disabled: bool,
    /// Entry source: `manual` or `provider`.
    pub source: String,
    /// Whether this record is eligible for a permanent allow rule action.
    pub permanent_allow_eligible: bool,
    /// Canonical forward domain or IPv4 target to allow permanently when `permanent_allow_eligible`
    /// is true (unreversed from storage key order).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub permanent_allow_name: Option<String>,
}

fn entry_expire_after(def: &FeedDef, rule_type: &str) -> Option<std::time::Duration> {
    let spec = match rule_type {
        "dns" => &def.modes.dns,
        "ip" => &def.modes.ip,
        "browser" => &def.modes.browser,
        "suricata" => &def.modes.suricata,
        _ => return None,
    };
    (spec.mode == Mode::Aggregate)
        .then_some(spec.expire_after.map(|d| d.as_duration()))
        .flatten()
}

fn compute_expires_at(dropped_at: Option<&str>, expire_after: Option<std::time::Duration>) -> Option<String> {
    let dropped = dropped_at.and_then(crate::util::parse_ts)?;
    let dur = expire_after?;
    let secs = crate::util::sat_i64(dur.as_secs());
    Some(crate::util::ts(&picket_api::time::saturating_add(
        dropped,
        jiff::SignedDuration::from_secs(secs),
    )))
}

async fn entries(
    State(s): State<SharedState>,
    ApiPath(id): ApiPath<String>,
    ApiQuery(q): ApiQuery<EntryQuery>,
) -> ApiResult<Json<Page<EntryView>>> {
    let def = def_of(&s, &id).await?;
    let source = if def.is_manual() { "manual" } else { "provider" };
    let pq = PageQuery {
        cursor: q.cursor.clone(),
        limit: q.limit,
    };
    let lim = limit(&pq)?;
    let search_q: Option<String> =
        q.q.as_ref()
            .filter(|x| !x.is_empty())
            .map(|x| x.chars().take(256).collect());
    if q.rule_type.as_deref() == Some("suricata") {
        let after = match pq.cursor.as_deref() {
            None => None,
            Some(c) => {
                let raw = decode_cursor(c).ok_or_else(|| ApiError::bad_request("bad cursor"))?;
                let (g, s) = raw
                    .split_once(':')
                    .ok_or_else(|| ApiError::bad_request("bad cursor"))?;
                Some((
                    g.parse::<u32>()
                        .map_err(|_| ApiError::bad_request("bad cursor"))?,
                    s.parse::<u32>()
                        .map_err(|_| ApiError::bad_request("bad cursor"))?,
                ))
            }
        };
        let expire_dur = entry_expire_after(&def, "suricata");
        let src = source.to_string();
        let page =
            s.db.read(move |c| {
                let in_ignore_bundle = in_ignore_bundle(c, &id)?;
                let (sigs, next) =
                    super::suricata_sigs::browse_signatures(c, &id, search_q.as_deref(), after, lim)?;
                let items = sigs
                    .into_iter()
                    .map(|sig| {
                        let expires_at = compute_expires_at(sig.dropped_at.as_deref(), expire_dur);
                        EntryView {
                            id: (i64::from(sig.gid) << 32) | i64::from(sig.sid),
                            rule_type: "suricata".into(),
                            key: format!("{}:{}", sig.gid, sig.sid),
                            kind: "suricata".into(),
                            flags: i64::from(sig.rev),
                            raw: sig.raw,
                            rule: None,
                            range_exception: false,
                            line_no: None,
                            first_run: sig.first_run,
                            first_seen_at: sig.first_seen_at,
                            last_seen_at: sig.last_seen_at,
                            dropped_at: sig.dropped_at,
                            expires_at,
                            effect: sig.action,
                            ignores: in_ignore_bundle.then_some(false),
                            disabled: sig.disabled,
                            source: src.clone(),
                            permanent_allow_eligible: false,
                            permanent_allow_name: None,
                        }
                    })
                    .collect();
                Ok::<_, anyhow::Error>(Page {
                    items,
                    next_cursor: next.map(|(g, s)| encode_cursor(&format!("{g}:{s}"))),
                })
            })
            .await?;
        return Ok(Json(page));
    }
    let filter = super::browse::Filter {
        rule_type: q
            .rule_type
            .as_deref()
            .map(|t| {
                picket_rules::RuleType::parse(t)
                    .ok_or_else(|| ApiError::bad_request("rule_type: dns, ip, browser or suricata"))
            })
            .transpose()?,
        text: search_q,
    };
    // The whole list goes by id, as its cursor says. A list narrowed to a rule type or a text
    // goes in the store's order, and its cursor is the place of the page's last entry
    // (docs/decisions/0003-feed-storage.md, Views and readers).
    let filtered = filter.rule_type.is_some() || filter.text.is_some();
    let from = if filtered {
        match pq.cursor.as_deref() {
            Some(c) => Some(place_cursor(c).ok_or_else(|| ApiError::bad_request("bad cursor"))?),
            None => None,
        }
    } else {
        None
    };
    let after = if filtered {
        0
    } else {
        match cursor_i64(&pq)? {
            i64::MAX => 0,
            v => crate::util::nonneg(v),
        }
    };
    let reg = s.entries.registry().clone();
    let page =
        s.db.read(move |c| {
            // The accepted version (#185): never an unfinished run's changes.
            let Some(v) = super::browse::accepted(&reg, c, &id)? else {
                return Ok::<_, anyhow::Error>(Page {
                    items: Vec::new(),
                    next_cursor: None,
                });
            };
            let in_ignore_bundle = in_ignore_bundle(c, &id)?;
            // As the entries were read, while an edit of the format waits.
            let read = super::store::latest_applied(c, &id)?.and_then(|run| run.params);
            let format = read.map_or_else(|| super::types::to_rules_format(def.format), |p| p.rules_format());
            let (recs, next) = if filtered {
                let (recs, next) = super::browse::filtered(&v, &filter, from.as_ref(), lim)
                    .map_err(|e| super::browse::failed(&reg, &v, e))?;
                (recs, next.map(|p| encode_cursor(&hex::encode(p.encode()))))
            } else {
                let mut recs = super::browse::by_id(&v, after, lim + 1)
                    .map_err(|e| super::browse::failed(&reg, &v, e))?;
                let more = recs.len() > lim;
                recs.truncate(lim);
                let next = recs
                    .last()
                    .filter(|_| more)
                    .map(|r| encode_cursor(&r.id.to_string()));
                (recs, next)
            };
            Ok(Page {
                items: recs
                    .into_iter()
                    .map(|r| {
                        // As in a build, which takes a provider's rules for no entries (`compiler::spec`).
                        let ignores = in_ignore_bundle.then(|| def.is_manual() && ignores(&r));
                        EntryView {
                            ignores,
                            ..entry_view(&v, &def, format, source, r)
                        }
                    })
                    .collect(),
                next_cursor: next,
            })
        })
        .await?;
    Ok(Json(page))
}

/// The place a filtered entry list's cursor names.
fn place_cursor(cursor: &str) -> Option<super::browse::Place> {
    let text = crate::web::api::decode_cursor(cursor)?;
    super::browse::Place::decode(&hex::decode(text).ok()?)
}

fn entry_effect(r: &crate::store::record::Rec) -> &'static str {
    use picket_rules::{Flags, Kind, RuleType};
    if r.kind == Kind::Badfilter {
        return "badfilter";
    }
    if r.rule_type == RuleType::Browser {
        if r.raw.starts_with("@@")
            || r.raw.contains("#@#")
            || r.raw.contains("#@?#")
            || r.raw.contains("#@$#")
        {
            return "allow";
        }
        return "block";
    }
    if Flags(r.flags).intersects(Flags::ALL_ALLOW) {
        return "allow";
    }
    if crate::store::record::is_rewrite(r.kind, &r.value_json) {
        return "rewrite";
    }
    "block"
}

fn in_ignore_bundle(c: &rusqlite::Connection, feed: &str) -> rusqlite::Result<bool> {
    c.query_row(
        "SELECT EXISTS (SELECT 1 FROM bundle_feeds f JOIN bundles b ON b.id = f.bundle_id
                        WHERE f.feed_id = ?1 AND b.purpose = 'ignore')",
        [feed],
        |r| r.get(0),
    )
}

/// Whether the entry takes rules out, in a feed of an ignore bundle.
fn ignores(r: &crate::store::record::Rec) -> bool {
    let (kind, rule_type) = (r.kind.as_str(), r.rule_type.as_str());
    let rule = picket_rules::Rule::from_stored(rule_type, kind, &r.key, r.flags, &r.value_json);
    rule.is_ok_and(|rule| crate::compiler::ignore::Target::of_entry(&rule).is_some())
}

fn permanent_allow_target(r: &crate::store::record::Rec, effect: &str) -> Option<String> {
    use picket_rules::{Kind, RuleType};
    if effect != "block" {
        return None;
    }
    match (r.rule_type, r.kind) {
        (RuleType::Dns, Kind::Name | Kind::HostMapping) => picket_rules::RuleName::from_reversed(&r.key)
            .ok()
            .map(|n| n.as_str().to_string()),
        (RuleType::Ip, Kind::IpLiteral) => r.key.parse::<std::net::Ipv4Addr>().ok().map(|ip| ip.to_string()),
        _ => None,
    }
}

/// A stored entry of view `v` as the entry list shows it.
fn entry_view(
    v: &crate::store::feed::FeedView,
    def: &FeedDef,
    format: picket_rules::formats::Format,
    source: &str,
    r: crate::store::record::Rec,
) -> EntryView {
    use crate::entries::seg::ts_us;
    let effect = entry_effect(&r);
    let permanent_allow_name = permanent_allow_target(&r, effect);
    let permanent_allow_eligible = permanent_allow_name.is_some();
    let dropped_at = r.dropped.map(|d| ts_us(d.at));
    let expires_at = compute_expires_at(
        dropped_at.as_deref(),
        entry_expire_after(def, r.rule_type.as_str()),
    );
    let rule = picket_rules::formats::without_note(format, &r.raw);
    EntryView {
        rule: (rule.len() < r.raw.len()).then(|| rule.to_string()),
        range_exception: r.rule_type == picket_rules::RuleType::Browser
            && picket_rules::classify::is_range_exception(&r.raw),
        id: crate::util::sat_i64(r.id),
        rule_type: r.rule_type.as_str().into(),
        kind: r.kind.as_str().into(),
        flags: i64::from(r.flags),
        line_no: r.line_no.map(crate::util::sat_i64),
        first_run: crate::util::sat_i64(r.first_run.id),
        first_seen_at: ts_us(r.first_seen_us()),
        last_seen_at: ts_us(v.last_seen(&r).at),
        dropped_at,
        expires_at,
        effect: effect.into(),
        ignores: None,
        disabled: false,
        source: source.into(),
        permanent_allow_eligible,
        permanent_allow_name,
        key: r.key,
        raw: r.raw,
    }
}

async fn policy_drops(
    State(s): State<SharedState>,
    ApiPath(id): ApiPath<String>,
    ApiQuery(q): ApiQuery<PageQuery>,
) -> ApiResult<Json<Page<PolicyDrop>>> {
    def_of(&s, &id).await?;
    let before = cursor_i64(&q)?;
    let lim = limit(&q)?;
    let mut items =
        s.db.read(move |c| {
            let mut st = c.prepare(
                "SELECT id, option, raw, first_run, last_seen_run, status FROM policy_drops
                 WHERE feed_id = ?1 AND id < ?2 ORDER BY id DESC LIMIT ?3",
            )?;
            let v = st
                .query_map(params![id, before, lim + 1], row_to_drop)?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok::<_, anyhow::Error>(v)
        })
        .await?;
    let next = page_end(&mut items, lim, |r| r.id);
    Ok(Json(Page {
        items,
        next_cursor: next,
    }))
}

/// The learned schedule.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct ScheduleView {
    pub kind: String,
    pub pattern: Option<String>,
    /// The best candidate's period in seconds (null: no period).
    pub period_s: Option<u64>,
    pub k: Option<f64>,
    pub k_chosen_at: Option<String>,
    pub next_check: Option<String>,
    /// Changes the learner placed in the last 7 days.
    pub changes_7d: usize,
    /// Checks the learner saw in the last 24 h.
    pub checks_24h: usize,
}

async fn schedule_view(
    State(s): State<SharedState>,
    ApiPath(id): ApiPath<String>,
) -> ApiResult<Json<ScheduleView>> {
    let def = def_of(&s, &id).await?;
    let now = super::schedule::to_secs(s.clock.now());
    let l = s.feeds.learner(&id);
    let provider = def.provider.as_deref().and_then(|p| s.feeds.provider_def(p));
    Ok(Json(ScheduleView {
        kind: provider
            .as_ref()
            .map_or_else(|| "manual".to_string(), |p| p.trigger.kind().to_string()),
        pattern: l.as_ref().map(|l| l.describe(now)),
        period_s: l
            .as_ref()
            .and_then(|l| l.candidates().get(l.best).and_then(|c| c.period())),
        k: l.as_ref().map(|l| l.k),
        k_chosen_at: l
            .as_ref()
            .and_then(|l| l.k_chosen_at)
            .map(|t| crate::util::ts(&super::schedule::from_unix(t))),
        next_check: def
            .provider
            .as_deref()
            .and_then(|p| s.feeds.next_due(p))
            .map(|t| crate::util::ts(&t)),
        changes_7d: l.as_ref().map_or(0, |l| {
            l.changes.iter().filter(|c| now - **c <= 7.0 * 86_400.0).count()
        }),
        checks_24h: l
            .as_ref()
            .map_or(0, |l| l.checks.iter().filter(|c| now - **c <= 86_400.0).count()),
    }))
}

/// `GET feeds/{id}/file`: `{version, saved_at, size, content, comment_lines, disabled_lines}`, streamed from the blob.
async fn get_file(State(s): State<SharedState>, ApiPath(id): ApiPath<String>) -> ApiResult<Response> {
    let def = def_of(&s, &id).await?;
    if !def.is_manual() {
        return Err(ApiError::unprocessable(format!(
            "{id:?} is a provider feed: its file comes from its provider"
        )));
    }
    let info = manual::file_info(&s, &id)
        .await?
        .ok_or_else(|| ApiError::not_found("the feed has no file yet"))?;
    let Some(slot) = s.feeds.file_view_slot() else {
        let busy = ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "busy",
            "too many feed files are being read; try again in a moment",
        );
        return Ok(([(axum::http::header::RETRY_AFTER, "5")], busy).into_response());
    };
    let (mut writer, body) = crate::web::download::body(4);
    let idle = s.recovery.stream_idle();
    let prefix = format!(
        "{{\"version\":{},\"saved_at\":{},\"size\":{},\"content\":\"",
        serde_json::to_string(&info.version).unwrap_or_default(),
        serde_json::to_string(&crate::util::ts(&info.saved_at)).unwrap_or_default(),
        info.size
    );
    let (data_dir, blob) = (s.data_dir.clone(), info.blake3.clone());
    let format = super::types::IngestParams::of(&def).rules_format();
    tokio::task::spawn_blocking(move || {
        use std::io::Read;
        let _slot = slot;
        let mut send = |part: String| writer.send_blocking(part, idle);
        let sent = (|| -> std::io::Result<()> {
            send(prefix)?;
            let mut f = crate::blobs::open_text(&data_dir, &blob)?;
            let mut buf = vec![0u8; 64 * 1024];
            let mut carry: Vec<u8> = Vec::new();
            loop {
                let n = f.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                carry.extend_from_slice(&buf[..n]);
                let (text, rest) = utf8_lossy_prefix(&carry);
                carry = rest;
                send(escape_json(&text))?;
            }
            let mut tail = escape_json(&String::from_utf8_lossy(&carry));
            tail.push_str("\",\"comment_lines\":[");
            send(tail)?;
            let text = crate::blobs::open_text(&data_dir, &blob)?;
            line_numbers(text, format, picket_rules::formats::is_comment, &mut send)?;
            send("],\"disabled_lines\":[".into())?;
            let text = crate::blobs::open_text(&data_dir, &blob)?;
            line_numbers(text, format, is_disabled_rule, &mut send)?;
            send("]}".into())
        })();
        // Without this the response fails, rather than ending as if it were whole.
        if sent.is_ok() {
            writer.finish();
        }
    });
    Ok(([(axum::http::header::CONTENT_TYPE, "application/json")], body).into_response())
}

/// Whether a comment's text looks like a rule at all, maybe with a note after it: the parser also takes many a
/// remark for one, such as `Homepage: https://example.com/list`, `Issue: #12` or a single word.
fn reads_as_rule(format: picket_rules::formats::Format, text: &str) -> bool {
    use picket_rules::formats::{Format, without_note};
    use picket_rules::ip::IpRange;
    let rule = without_note(format, text);
    if format == Format::Adblock && text.contains(char::is_whitespace) {
        let first = rule.split_whitespace().next().unwrap_or_default();
        return rule.starts_with(['|', '@', '/', '*'])
            || ["##", "#@#", "#?#", "#$#", "#%#"]
                .iter()
                .any(|m| rule.contains(m))
            || first.parse::<std::net::IpAddr>().is_ok()
            || (first == rule
                && (IpRange::parse(rule.trim_matches(['[', ']'])).is_some()
                    || rule.contains('.') && !rule.contains("://")));
    }
    rule.contains(['.', ':', '/', '|', '^', '#', '$', '*'])
}

/// True for a comment that holds a rule, such as one an admin took out of use.
fn is_disabled_rule(format: picket_rules::formats::Format, line: &str) -> bool {
    use picket_rules::classify::{Item, Line};
    use picket_rules::formats::{DomainsAs, comment_body, is_comment, parse_line};
    let line = line.trim_start_matches('\u{feff}').trim();
    comment_body(format, line).map(str::trim).is_some_and(|rule| {
        reads_as_rule(format, rule)
            && !is_comment(format, rule)
            && matches!(parse_line(format, DomainsAs::Exact, rule, false),
                Line::Items(items) if items.iter().any(|i| matches!(i, Item::Rule(_) | Item::BrowserOnly(_))))
    })
}

/// The numbers, from 1, of the lines of `text` for which `is` holds in a feed of `format`, separated by
/// commas and given to `send` a bounded part at a time until it fails.
fn line_numbers(
    text: impl std::io::Read,
    format: picket_rules::formats::Format,
    is: impl Fn(picket_rules::formats::Format, &str) -> bool,
    mut send: impl FnMut(String) -> std::io::Result<()>,
) -> std::io::Result<()> {
    use picket_rules::formats::{DEFAULT_MAX_LINE_LEN, Format, ReadLine, read_bounded_line};
    use std::fmt::Write as _;
    // One JSON document, without comments.
    if format == Format::MispWarninglist {
        return Ok(());
    }
    let mut text = std::io::BufReader::new(text);
    let (mut line, mut number) = (Vec::new(), 0u64);
    let (mut part, mut comma) = (String::new(), "");
    loop {
        let read = read_bounded_line(&mut text, &mut line, DEFAULT_MAX_LINE_LEN)?;
        number = number.saturating_add(1);
        match read {
            ReadLine::Eof => {
                if !part.is_empty() {
                    send(part)?;
                }
                return Ok(());
            }
            // An error to the parser, whatever it starts with.
            ReadLine::TooLong => continue,
            ReadLine::Line => {}
        }
        if is(format, &String::from_utf8_lossy(&line)) {
            write!(part, "{comma}{number}").map_err(std::io::Error::other)?;
            comma = ",";
            if part.len() >= 64 * 1024 {
                send(std::mem::take(&mut part))?;
            }
        }
    }
}

/// The valid UTF-8 prefix of `b` (invalid sequences as U+FFFD) and an incomplete trailing
/// sequence, kept for the next chunk.
fn utf8_lossy_prefix(b: &[u8]) -> (String, Vec<u8>) {
    let mut out = String::new();
    let mut rest = b;
    loop {
        match std::str::from_utf8(rest) {
            Ok(s) => {
                out.push_str(s);
                return (out, Vec::new());
            }
            Err(e) => {
                let (good, bad) = rest.split_at(e.valid_up_to());
                out.push_str(std::str::from_utf8(good).unwrap_or_default());
                match e.error_len() {
                    None => return (out, bad.to_vec()),
                    Some(n) => {
                        out.push('\u{fffd}');
                        rest = &bad[n..];
                    }
                }
            }
        }
    }
}

fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 16);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

pub(crate) fn save_error(e: manual::SaveError) -> ApiError {
    use manual::SaveError as E;
    match e {
        E::NotFound(m) => ApiError::not_found(format!("no feed {m:?}")),
        E::Invalid(m) => ApiError::unprocessable(m),
        E::Issues(issues) => ApiError::from(crate::error::CoreError::Validation(issues)),
        E::Syntax(m) => ApiError::bad_request(m),
        e @ (E::Conflict { .. } | E::Replaced | E::Edited(_)) => {
            ApiError::new(StatusCode::CONFLICT, "conflict", e.to_string())
        }
        e @ E::EditWaits => ApiError::new(StatusCode::CONFLICT, "edit_waits", e.to_string()),
        E::Broad(found) => ApiError::broad_blocks(&found),
        e @ (E::TooLarge(_) | E::LineTooLong(_)) => {
            ApiError::new(StatusCode::PAYLOAD_TOO_LARGE, "too_large", e.to_string())
        }
        e @ E::Encoding(_) => ApiError::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "unsupported_encoding",
            e.to_string(),
        ),
        e @ E::Timeout(_) => ApiError::new(StatusCode::REQUEST_TIMEOUT, "timeout", e.to_string()),
        e @ E::Busy(_) => ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "busy", e.to_string()),
        E::Other(err) => {
            // Writing the spool or the staged file: what went wrong is the host's to put right.
            let write = err.chain().find_map(|e| {
                let spool = e.downcast_ref::<crate::modules::download::client::HttpError>();
                spool
                    .map(ToString::to_string)
                    .or_else(|| Some(e.downcast_ref::<std::io::Error>()?.to_string()))
            });
            let (code, message) = match write {
                Some(why) => ("write_failed", format!("the file can't be stored on core: {why}")),
                None => ("internal", "internal error".into()),
            };
            let e = ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, code, message);
            if let Some(f) = crate::write_fault::WriteFault::of(&err) {
                return e.or_cannot_write(f, &err);
            }
            tracing::error!(error = %format!("{err:#}"), "manual feed write failed");
            e
        }
    }
}

fn encoding(h: &HeaderMap) -> Option<String> {
    h.get(axum::http::header::CONTENT_ENCODING)
        .map(|v| v.to_str().unwrap_or("unknown").to_string())
}

/// `PUT feeds/{id}/file?base_version=…`: the body is the file itself.
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FileSaveQuery {
    /// The version the file was edited from (`GET feeds/{id}/file`'s `version`). Left out only
    /// while the feed has no file (the first save); any other than the current one: 409.
    pub base_version: Option<String>,
    /// Refuse the save with `409 broad_blocks_review` when the file would make blocks of a whole
    /// top-level domain, a public suffix or most names effective in a block bundle that lists the
    /// feed or ignores what it lists, `details` naming them. Send it again without this once they are reviewed.
    #[serde(default)]
    pub review_broad: bool,
}

async fn put_file(
    State(s): State<SharedState>,
    peer: Option<axum::Extension<PeerAddr>>,
    ApiPath(id): ApiPath<String>,
    ApiQuery(q): ApiQuery<FileSaveQuery>,
    headers: HeaderMap,
    body: axum::body::Body,
) -> ApiResult<Json<manual::SaveResult>> {
    media::require_file(&headers)?;
    manual::save(
        &s,
        &id,
        q.base_version,
        q.review_broad,
        body,
        encoding(&headers).as_deref(),
        actor(peer),
    )
    .await
    .map(Json)
    .map_err(save_error)
}

async fn picket_rules(
    State(s): State<SharedState>,
    ApiPath(id): ApiPath<String>,
) -> ApiResult<Json<Vec<crate::config::picket::RuleView>>> {
    let rules = s.db.read(move |c| crate::config::picket::rules(c, &id)).await?;
    Ok(Json(rules))
}

#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PicketRuleSwitch {
    pub on: bool,
}

async fn switch_picket_rule(
    State(s): State<SharedState>,
    peer: Option<axum::Extension<PeerAddr>>,
    ApiPath((id, rule)): ApiPath<(String, String)>,
    ApiJson(body): ApiJson<PicketRuleSwitch>,
) -> ApiResult<Json<Vec<crate::config::picket::RuleView>>> {
    let by = actor(peer);
    // The list's run follows the switch also when its client has gone away: a task of its own does both.
    let switched = tokio::spawn(async move {
        let (alerts, dir, now, feed) = (s.alerts.clone(), s.data_dir.clone(), s.clock.now(), id.clone());
        let write = move |c: &mut rusqlite::Connection| {
            let tx = c.transaction().map_err(anyhow::Error::from)?;
            let mut ch = crate::alerts::Changes::default();
            let to = (feed.as_str(), rule.as_str(), body.on);
            let rules = crate::config::picket::switch(&tx, &alerts, now, &dir, to, &by, &mut ch)?;
            tx.commit().map_err(anyhow::Error::from)?;
            alerts.committed(&ch);
            Ok::<_, crate::error::CoreError>((rules, ch))
        };
        let (rules, changes) = s.db.write(write).await?;
        s.alerts.announce(changes);
        let _ = s.feeds.trigger_manual(&s, &id);
        Ok::<_, crate::error::CoreError>(rules)
    });
    let rules = switched.await.map_err(anyhow::Error::from)??;
    Ok(Json(rules))
}

/// Optional server-side revalidation query parameters for permanent-rule appends.
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AppendLinesQuery {
    /// Expected rule action (`allow` or `block`); validates each appended line as an Adblock rule.
    #[schemars(extend("enum" = ["allow", "block"]))]
    pub expect_action: Option<String>,
    /// Expected rule type (`dns` or `ip`); verifies feed mode and bundle `rule_types`.
    #[schemars(extend("enum" = ["dns", "ip"]))]
    pub expect_rule_type: Option<String>,
    /// Comma-separated bundle IDs reviewed by the operator (409 conflict if reach changed).
    pub expect_bundles: Option<String>,
    /// Comma-separated profile IDs reviewed by the operator (409 conflict if affected profiles changed).
    pub expect_profiles: Option<String>,
}

fn parse_csv_set(raw: Option<&str>) -> Option<Vec<String>> {
    raw.map(|s| {
        let mut items: Vec<String> = s
            .split(',')
            .map(str::trim)
            .filter(|x| !x.is_empty())
            .map(ToOwned::to_owned)
            .collect();
        items.sort();
        items.dedup();
        items
    })
}

async fn append_lines(
    State(s): State<SharedState>,
    peer: Option<axum::Extension<PeerAddr>>,
    ApiPath(id): ApiPath<String>,
    ApiQuery(q): ApiQuery<AppendLinesQuery>,
    headers: HeaderMap,
    body: axum::body::Body,
) -> ApiResult<Json<manual::SaveResult>> {
    media::require_json(&headers)?;
    let action = match q.expect_action.as_deref() {
        None => None,
        Some(a @ ("allow" | "block")) => Some(a.to_string()),
        Some(_) => return Err(ApiError::bad_request("expect_action: allow or block")),
    };
    let rule_type = match q.expect_rule_type.as_deref() {
        None => None,
        Some("dns") => Some(picket_rules::RuleType::Dns),
        Some("ip") => Some(picket_rules::RuleType::Ip),
        Some(_) => return Err(ApiError::bad_request("expect_rule_type: dns or ip")),
    };
    let pre = manual::AppendPrecondition {
        action,
        rule_type,
        bundles: parse_csv_set(q.expect_bundles.as_deref()),
        profiles: parse_csv_set(q.expect_profiles.as_deref()),
    };
    manual::append(
        &s,
        &id,
        body,
        encoding(&headers).as_deref(),
        (!pre.is_empty()).then_some(pre),
        actor(peer),
    )
    .await
    .map(Json)
    .map_err(save_error)
}

async fn list_presets(State(s): State<SharedState>) -> ApiResult<Json<Vec<presets::PresetView>>> {
    let model = s.config.model_of(crate::config::EntityKind::Feed).await?;
    let mut waiting = s.db.read(presets::all_pending).await?;
    Ok(Json(
        presets::all()
            .iter()
            .filter(|preset| {
                preset
                    .provider
                    .as_ref()
                    .and_then(|p| p.get("module"))
                    .and_then(Value::as_str)
                    .is_none_or(|id| model.modules.downloads.get(id).is_some())
            })
            .map(|p| presets::PresetView {
                installed: presets::installed(p, &model),
                pending: waiting.remove(&p.id),
                preset: p.clone(),
            })
            .collect(),
    ))
}

/// `POST feed-presets/{id}`: installs a preset. It reads no body: one sent (the UI sends `{}`)
/// is ignored, whatever it holds, so an empty or malformed one never gets a reply outside the
/// API's JSON (README §2).
async fn install_preset(
    State(s): State<SharedState>,
    peer: Option<axum::Extension<PeerAddr>>,
    ApiPath(id): ApiPath<String>,
) -> ApiResult<Json<presets::Installed>> {
    Ok(Json(presets::install(&s, &id, actor(peer)).await?))
}

/// A download module and its config form (`GET download-modules`).
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct ModuleInfo {
    pub id: String,
    /// Its name for people. Null: the module says none.
    pub name: Option<String>,
    /// True for a plugin: a module that isn't part of core but a program of its own.
    pub plugin: bool,
    /// Picket has a module of this name itself. With `plugin`, a plugin is in its place.
    pub built_in: bool,
    /// The settings that only this plugin has, and not the built-in module in whose place it is. As long as a
    /// provider sets one, there is no way back.
    pub extra_settings: Vec<String>,
    /// Why the plugin can't run now. No provider can be added with it, and those that use it wait.
    pub waiting: Option<String>,
    /// Somebody switched the plugin off. The built-in module of its name runs, or `waiting` says so.
    pub off: bool,
    /// `files` may hold globs: `check()` lists the provider's files.
    pub lists_files: bool,
    /// Each provider's one file, for a module whose providers have exactly one (`http`'s
    /// `response`): a new provider's `files` entry names it with its feed's settings.
    pub fixed_file: Option<String>,
    /// The settings a file's feed takes by default (a new provider's one file, Add as feed, a new
    /// `files` entry): `alphamountain_threat_1000` and `misp` use `plain`, `emerging_threats` uses
    /// `suricata`, else `adblock`.
    pub default_feed: Value,
    /// The formats its feeds may read their files as (validation refuses others):
    /// `alphamountain_threat_1000` and `misp` write `plain` only; `emerging_threats` reads
    /// `suricata` and `plain`.
    pub formats: Vec<crate::config::model::FeedFormat>,
    /// The `Config` JSON Schema (the UI renders the provider form from it).
    pub config_schema: Value,
}

fn extra_settings(r: &picket_download::Registry, m: &dyn picket_download::DownloadModule) -> Vec<String> {
    let keys = |m: &dyn picket_download::DownloadModule| -> std::collections::BTreeSet<String> {
        let schema = m.config_schema().to_value();
        let settings = schema.get("properties").and_then(Value::as_object);
        settings.into_iter().flatten().map(|(k, _)| k.clone()).collect()
    };
    let own = r.built_in(m.id()).filter(|_| r.plugin(m.id()).is_some());
    own.map_or_else(Vec::new, |own| keys(m).difference(&keys(own)).cloned().collect())
}

async fn download_modules(State(s): State<SharedState>) -> ApiResult<Json<Vec<ModuleInfo>>> {
    let off = crate::modules::plugins::switched_off_now(&s, crate::modules::plugins::Kind::Download).await?;
    let r = s.feeds.registry();
    Ok(Json(
        r.ids()
            .into_iter()
            .filter_map(|id| r.get(&id))
            .map(|m| ModuleInfo {
                id: m.id().to_string(),
                name: m.display_name().map(str::to_owned),
                plugin: r.plugin(m.id()).is_some(),
                built_in: r.has_built_in(m.id()),
                extra_settings: extra_settings(r, m.as_ref()),
                waiting: r.waiting(m.id()),
                off: off.contains(m.id()),
                lists_files: m.lists_files(),
                fixed_file: m.fixed_file().map(str::to_string),
                default_feed: m.default_feed(),
                formats: m.formats().to_vec(),
                config_schema: serde_json::to_value(m.config_schema()).unwrap_or(Value::Null),
            })
            .collect(),
    ))
}

/// A reference bundle (the Safety checks page).
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct ReferenceSafetyFindings {
    pub bundle: String,
    pub name: String,
    /// The reference bundle's member feeds.
    pub feeds: Vec<String>,
    /// The feeds eligible for safety checking against this reference bundle via global category
    /// settings (unassigned feeds and feeds in block bundles; excludes self-comparisons and feeds
    /// assigned only to non-block bundles).
    pub checked_feeds: Vec<String>,
    /// Subset of `checked_feeds` that are not assigned to any bundle.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unassigned_feeds: Vec<String>,
    /// True when the newest safety check against this reference bundle was skipped because the
    /// reference bundle exceeded the matcher limit.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub incomplete: bool,
    /// Open warnings it found (from the compiler).
    pub open_findings: i64,
}

async fn safety_findings_by_reference(
    State(s): State<SharedState>,
) -> ApiResult<Json<Vec<ReferenceSafetyFindings>>> {
    let m = s.config.model().await?;
    let m_read = m.clone();
    let (counts, incomplete): (
        std::collections::BTreeMap<String, i64>,
        std::collections::BTreeSet<String>,
    ) = s
        .db
        .read(move |c| {
            let mut st = c.prepare(
                "SELECT by_bundle_id, count(*) FROM warnings WHERE kind = 'warn' AND status = 'open' AND by_bundle_id IS NOT NULL GROUP BY by_bundle_id",
            )?;
            let counts = st
                .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?
                .collect::<rusqlite::Result<std::collections::BTreeMap<_, _>>>()?;
            let incomplete = crate::compiler::warn::incomplete_references(c, &m_read)?;
            Ok::<_, anyhow::Error>((counts, incomplete))
        })
        .await?;
    Ok(Json(
        m.bundles
            .values()
            .filter(|b| b.purpose == BundlePurpose::Reference)
            .map(|b| ReferenceSafetyFindings {
                bundle: b.id.clone(),
                name: b.name.clone(),
                feeds: b.feeds.iter().map(|f| f.feed.clone()).collect(),
                checked_feeds: crate::compiler::warn::eligible_warn_feeds(&m, &b.id)
                    .into_iter()
                    .collect(),
                unassigned_feeds: crate::compiler::warn::eligible_unassigned_warn_feeds(&m, &b.id)
                    .into_iter()
                    .collect(),
                incomplete: incomplete.contains(&b.id),
                open_findings: counts.get(&b.id).copied().unwrap_or(0),
            })
            .collect(),
    ))
}

/// The feed, feed provider, preset and warninglist routes beside the generic CRUD, with their
/// operations (`web::openapi`).
pub fn routes() -> Routes {
    live::routes()
        .route(
            Op::get(
                "/feed-formats",
                "listFeedFormats",
                "What each feed format can hold: its rule types, the rule_policy options and format_options that act on it (A-10)",
                "feeds",
            )
            .ok_with(openapi::list::<crate::config::applies::FormatInfo>),
            feed_formats,
        )
        // Feed providers (providers.md §2–§3, feed-scheduling.md, api.md §7)
        .route(
            Op::get("/feed-provider-status", "listFeedProviderStatus", "Every feed provider's status", "feeds")
                .query::<PageQuery>()
                .ok_with(openapi::page::<ProviderStatus>),
            all_provider_status,
        )
        .route(
            Op::get("/sqs-queue-status", "listSqsQueueStatus", "Every SQS queue's polling status", "feeds")
                .query::<PageQuery>()
                .ok_with(openapi::page::<QueueStatus>),
            all_queue_status,
        )
        .route(
            Op::get(
                "/sqs-queues/{id}/status",
                "getSqsQueueStatus",
                "An SQS queue's subscribers, receives, message counts, errors and alert",
                "feeds",
            )
            .ok::<QueueStatus>(),
            queue_status,
        )
        .route(
            Op::get(
                "/feed-providers/{id}/status",
                "getFeedProviderStatus",
                "A feed provider's trigger, checks, k, listing and SQS state",
                "feeds",
            )
            .ok::<ProviderStatus>(),
            provider_status,
        )
        .route(
            Op::post(
                "/feed-providers/{id}/check",
                "checkFeedProviderNow",
                "Check now: one check covers every enabled feed of the provider; bypasses the trigger, not min_interval",
                "feeds",
            )
            .ok::<CheckNow>()
            .status("202"),
            check_now,
        )
        .route(
            Op::get(
                "/feed-providers/{id}/listing",
                "listFeedProviderListing",
                "The provider's stored listing (or declared paths), S3 ListObjectsV2-style: the files whose path starts with prefix and, with delimiter=/, the common prefixes (folders, with their file and feed counts) of the rest; both in key order, together at most limit; or with q the files under prefix whose path holds it. Each file with whether files selects it and its feed",
                "feeds",
            )
            .query::<ListingQuery>()
            .ok::<ListingPage>(),
            provider_listing,
        )
        .route(
            Op::post(
                "/feed-providers/{id}/files",
                "addFeedProviderFile",
                "Add as feed: adds the file to the provider's files (its feed follows)",
                "feeds",
            )
            .body::<AddFile>()
            .ok::<crate::config::Outcome>()
            .err(
                "409",
                "`source_changed`: source_version no longer matches the provider's current source; refresh its files and apply again. `subdomains_review`: see `accept_subdomains`. Nothing changed.",
            ),
            add_as_feed,
        )
        .route(
            Op::post(
                "/feed-providers/{id}/files/probe",
                "probeFeedProviderFiles",
                "Probe selected files on a feed provider to detect their formats from content",
                "feeds",
            )
            .body::<ProbeFilesRequest>()
            .ok_with(openapi::list::<super::check::FileFormatProbe>)
            .err(
                "409",
                "`source_changed`: source_version no longer matches the provider's current source; refresh its files and probe again.",
            ),
            probe_provider_files,
        )
        .route(
            Op::post(
                "/feed-providers/{id}/files/apply",
                "applyFeedProviderFiles",
                "Atomically validate and apply provider Files changes (add with format detection/confirmation, ignore/unignore, explicit feed removal, prospective inclusion pattern, and bundle attachment)",
                "feeds",
            )
            .body::<ApplyFilesRequest>()
            .ok::<ApplyFilesResult>()
            .err(
                "409",
                "`source_changed`: source_version no longer matches the provider's current source; refresh its files and apply again. `subdomains_review`: see `accept_subdomains`. Nothing changed.",
            ),
            apply_provider_files,
        )
        .route(
            Op::get(
                "/feed-summaries",
                "listFeedSummaries",
                "Long-retention daily feed update summaries across feeds",
                "feeds",
            )
            .query::<FeedSummariesQuery>()
            .ok_with(openapi::list::<store::FeedDailySummary>),
            list_feed_summaries,
        )
        .route(
            Op::get(
                "/feeds/{id}/summaries",
                "getFeedSummaries",
                "Long-retention daily feed update summaries for one feed",
                "feeds",
            )
            .query::<FeedSummariesQuery>()
            .ok_with(openapi::list::<store::FeedDailySummary>),
            get_feed_summaries,
        )
        .route(
            Op::get(
                "/feed-providers/{id}/checks",
                "listFeedProviderChecks",
                "The provider's checks, newest first; with from and to, those in the range",
                "feeds",
            )
            .query::<RangedPageQuery>()
            .ok::<RangedPage<ProviderCheckView>>(),
            provider_checks,
        )
        .route(
            Op::get(
                "/feed-providers/{id}/backtest",
                "backtestFeedProvider",
                "Replay the provider's recorded history with simulated checks",
                "feeds",
            )
            .query::<BacktestQuery>()
            .ok_with(openapi::list::<super::schedule::learner::SimResult>),
            backtest,
        )
        .route(
            Op::get(
                "/feed-providers-review",
                "listFeedReview",
                "New feeds awaiting review (open feed_added)",
                "feeds",
            )
            .ok_with(openapi::list::<ReviewItem>),
            review_queue,
        )
        .route(
            Op::post(
                "/feed-providers-add-url",
                "addFeedByUrl",
                "Add a feed by URL: a GitHub file goes to the provider of its repository and branch (created if none); any other https URL is an http provider of its own, the one whose url is that URL (scheme and host lowercase, no default port, otherwise exact) or a new one. A URL that has a feed already returns it",
                "feeds",
            )
            .body::<AddUrl>()
            .ok::<AddedUrl>(),
            add_by_url,
        )
        .route(
            Op::get(
                "/download-modules",
                "listDownloadModules",
                "Download modules with their config schemas and whether they list files",
                "feeds",
            )
            .ok_with(openapi::list::<ModuleInfo>),
            download_modules,
        )
        // Feeds (feeds.md, feed-scheduling.md, api.md §7)
        .route(
            Op::get("/feed-status", "listFeedStatus", "Every feed's status", "feeds")
                .query::<PageQuery>()
                .ok_with(openapi::page::<FeedStatus>),
            all_status,
        )
        .route(
            Op::get(
                "/feeds/{id}/status",
                "getFeedStatus",
                "A feed's status, metrics and learned schedule; a manual feed's file version and save time (without the content) and its pending retry",
                "feeds",
            )
            .ok::<FeedStatus>(),
            feed_status,
        )
        .route(
            Op::get(
                "/feeds/{id}/uses",
                "getFeedUses",
                "What uses the feed, by effect: the profiles it blocks or allows for, and the lookup providers its names are sent to or kept from",
                "feeds",
            )
            .ok::<super::uses::FeedUses>(),
            feed_uses,
        )
        .route(
            Op::get(
                "/feeds/{id}/picket-rules",
                "listPicketRules",
                "The rules of one of Picket's own lists: what each is for, and whether it is on",
                "feeds",
            )
            .ok_with(openapi::list::<crate::config::picket::RuleView>),
            picket_rules,
        )
        .route(
            Op::put(
                "/feeds/{id}/picket-rules/{rule}",
                "switchPicketRule",
                "Switch a rule of one of Picket's own lists on or off. Answers with the list's rules; its run follows",
                "feeds",
            )
            .body::<PicketRuleSwitch>()
            .ok_with(openapi::list::<crate::config::picket::RuleView>),
            switch_picket_rule,
        )
        .route(
            Op::get("/feeds/{id}/runs", "listFeedRuns", "The feed's runs, newest first; with from and to, those downloaded (else confirmed or applied) in the range", "feeds")
                .query::<RangedPageQuery>()
                .ok::<RangedPage<RunRow>>(),
            runs,
        )
        .route(
            Op::get(
                "/feeds/{id}/runs/{run}",
                "getFeedRun",
                "One run with the rules rule_policy dropped",
                "feeds",
            )
            .int_param("run")
            .ok::<RunDetail>(),
            run_detail,
        )
        .route(
            Op::post(
                "/feeds/{id}/runs/{run}/accept",
                "acceptFeedRun",
                "Accept a held update (#126): exactly the content reviewed (blob) is applied without the change-ratio gate, judged by every other gate, as a job; answers where it stands (queued, running, or for a retried request applied or rejected with the gate). 409 superseded when a newer download replaced it or the content differs, 409 not_waiting for a run that does not wait (a discarded one, or an outcome no gate judged), 422 not_overridable for an update a gate rejected",
                "feeds",
            )
            .int_param("run")
            .body::<super::pending::AcceptBody>()
            .ok::<super::pending::AcceptOutcome>()
            .err("409", "superseded or not_waiting")
            .err("422", "not_overridable"),
            accept_run,
        )
        .route(
            Op::post(
                "/feeds/{id}/runs/{run}/discard",
                "discardFeedRun",
                "Discard the held or rejected update. The feed keeps its current content and resolves feed_held. The update stays out when an edit changes only how the feed's file is read; new content at the source is judged as usual. Once the discard commits, a retry returns the saved run even while the feed is busy, for as long as that discard stands: a later re-judgement of the run (an update_gates edit) or the feed's deletion ends it. An overlapping request before commit, or one whose saved run can't be confirmed, can return 409 busy. A newer download can return superseded, and a run that is no longer waiting can return not_waiting.",
                "feeds",
            )
            .int_param("run")
            .ok::<RunRow>()
            .err(
                "409",
                "busy (before the discard commits, once it no longer stands, or when it can't be confirmed), superseded or not_waiting",
            ),
            discard_run,
        )
        .route(
            Op::post(
                "/feeds/{id}/parser-replay",
                "replayFeedParser",
                "Reading the feed's accepted file again after core's parser changed: approve a held replay, whose changes let more through (approve: its run, as reviewed), or try a rejected one again. Runs as a job; answers where it stands",
                "feeds",
            )
            .body::<super::replay::ReplayBody>()
            .ok::<super::replay::ParserStatus>()
            .err("409", "not_waiting or busy"),
            parser_replay,
        )
        .route(
            Op::get("/feeds/{id}/checks", "listFeedChecks", "The feed's checks, newest first", "feeds")
                .query::<PageQuery>()
                .ok_with(openapi::page::<CheckView>),
            checks,
        )
        .route(
            Op::get("/feeds/{id}/entries", "listFeedEntries", "The feed's entries as its latest applied run left them", "feeds")
                .query::<EntryQuery>()
                .ok_with(openapi::page::<EntryView>),
            entries,
        )
        .route(
            Op::get(
                "/feeds/{id}/policy-drops",
                "listFeedPolicyDrops",
                "Rules the feed's rule_policy dropped",
                "feeds",
            )
            .query::<PageQuery>()
            .ok_with(openapi::page::<PolicyDrop>),
            policy_drops,
        )
        .route(
            Op::get("/feeds/{id}/schedule", "getFeedSchedule", "The learned schedule", "feeds").ok::<ScheduleView>(),
            schedule_view,
        )
        .route(
            Op::get(
                "/feeds/{id}/export",
                "exportFeed",
                "Export the feed as its latest applied run left it: <id>.json (settings, then each entry as stored), or with as=file the entries as a file in the feed's format with picket-first-seen dates (a MISP list with a picket_first_seen map); streamed",
                "feeds",
            )
            .query::<ExportQuery>()
            .ok_with(export_response_schema)
            .ok_raw(&["text/plain"], file_export_schema),
            export,
        )
        .route(
            Op::get(
                "/feeds/{id}/export-size",
                "getFeedExportSize",
                "An export's size, the file it would make, and their limits",
                "feeds",
            )
            .ok::<super::transfer::ExportSize>(),
            export_size,
        )
        .route(
            Op::post(
                "/feeds/import",
                "importNewFeed",
                "Import a feed export (application/json) or a file as it is (text/plain or application/octet-stream: a file export, a MISP list or a plain list) into a new manual feed; its settings come from the export (a query setting that differs is 422 naming the field), the query's for a plain list file; 409 when the id is taken, 404 or 409 when the new feed is deleted or created again before its file is stored, 413 past the bounds, 415 for another media type, 422 on a bad body (a JSON body that isn't an export, a file that isn't UTF-8 or is an export)",
                "feeds",
            )
            .query::<ImportNewQuery>()
            .body_with(feed_export_schema)
            .body_raw(media::FILE, file_body_schema)
            .ok::<super::transfer::Imported>()
            .status("201")
            .err(
                "404",
                "`not_found`: the feed the import created was deleted before its file was stored. Nothing is stored.",
            )
            .err(
                "409",
                "`conflict`: the id is taken, or the feed the import created was deleted and created again with its id, given a file, or edited to read files otherwise (format, format_options) before the import's file was stored. The imported file is refused. If the import already created the feed, that creation remains committed.",
            ),
            import_new,
        )
        .route(
            Op::post(
                "/feeds/{id}/import",
                "importIntoFeed",
                "Import a feed export (application/json) or a file as it is (text/plain or application/octet-stream) into a manual feed (replace or merge, with base_version) or a provider feed (merge only, an import run); 404 or 409 when the feed is deleted or created again before the import is stored, 409 on a stale base_version, 415 for another media type; 422 for another format, format_options or MISP type (a MISP export included), a feed setting in the query, or replace on a provider feed",
                "feeds",
            )
            .query::<ImportQuery>()
            .body_with(feed_export_schema)
            .body_raw(media::FILE, file_body_schema)
            .ok::<super::transfer::Imported>()
            .err(
                "404",
                "`not_found`: no such feed, or a manual feed deleted before the import was stored. Nothing is stored.",
            )
            .err(
                "409",
                "`conflict`: the manual feed was deleted and created again with its id, or edited to read files otherwise (format, format_options or MISP type), then base_version isn't its current file version (checked again when the import is stored); or the provider feed was deleted, created again or edited (its source, format, format_options or MISP type) before the import was stored. `edit_waits`: the provider feed's accepted file has not been read with its current format and format_options yet, as while such an edit waits for approval or after its run was rejected; approve the edit or take it back first. Nothing is stored.",
            ),
            import_into,
        )
        .route(
            Op::get(
                "/feeds/{id}/file",
                "getFeedFile",
                "A manual feed's file: {version, saved_at, size, content, comment_lines, disabled_lines}",
                "feeds",
            )
            .ok_with(feed_file_schema),
            get_file,
        )
        .route(
            Op::put(
                "/feeds/{id}/file",
                "putFeedFile",
                "Save a manual feed's file (editor and upload), sent as it is (text/plain or application/octet-stream; gzip allowed) with base_version from GET file (left out only for the first save); 409 on a stale base_version, 404 or 409 when the feed is deleted or created again before the file is stored, 413 past the size cap, 415 for another media type, 422 for a file that isn't UTF-8 or is a feed export, 408 when the body stalls (30 s idle, 10 min in all)",
                "feeds",
            )
            .query::<FileSaveQuery>()
            .body_raw(media::FILE, file_body_schema)
            .ok::<manual::SaveResult>()
            .err(
                "404",
                "`not_found`: no such feed, or it was deleted before the file was stored (even with the same text or a stale base_version). Nothing is stored.",
            )
            .err(
                "409",
                "`conflict`: the feed was deleted and created again with its id before the file was stored (even with the same text), else base_version isn't the file's current version (checked again when the file is stored). `broad_blocks_review`: with `review_broad`, the broad blocks the file would make effective. Nothing is stored.",
            ),
            put_file,
        )
        .route(
            Op::post(
                "/feeds/{id}/file/lines",
                "appendFeedLines",
                "Append lines to a manual feed's file; 404 or 409 when the feed is deleted, created again, or its reviewed reach changed before the lines are stored, 422 for an invalid line, 413 past the size cap, 408 when the body stalls (30 s idle, 10 min in all)",
                "feeds",
            )
            .query::<AppendLinesQuery>()
            .body_with(lines_append_schema)
            .ok::<manual::SaveResult>()
            .err(
                "404",
                "`not_found`: no such feed, or it was deleted before the lines were stored. Nothing is stored.",
            )
            .err(
                "409",
                "`conflict`: the feed was deleted and created again with its id, or edited into a misp-warninglist feed, else its file changed, before the lines were stored. Nothing is stored.",
            ),
            append_lines,
        )
        .route(
            Op::get("/feed-presets", "listFeedPresets", "Bundled feed presets", "feeds")
                .ok_with(openapi::list::<presets::PresetView>),
            list_presets,
        )
        .route(
            Op::post(
                "/feed-presets/{id}",
                "installFeedPreset",
                "Install (or restore) a preset: its feed, a manual preset's file, its bundle membership",
                "feeds",
            )
            .ok::<presets::Installed>(),
            install_preset,
        )
        .route(
            Op::get(
                "/safety-findings",
                "listSafetyFindingsByReference",
                "Warn bundles and the feeds checked against each",
                "feeds",
            )
            .ok_with(openapi::list::<ReferenceSafetyFindings>),
            safety_findings_by_reference,
        )
}

/// `FeedExport`: what `GET feeds/{id}/export` streams ([`super::transfer::export`]).
fn feed_export_schema(c: &mut Components) -> Value {
    let settings = c.schema::<super::transfer::ExportSettings>();
    c.define("FeedExport", |_| {
        serde_json::json!({
            "type": "object",
            "description": "A feed's JSON export: its settings, then each open entry as stored, entries last.",
            "properties": {
                "picket_feed_export": {"type": "integer", "const": 1},
                "exported_at": {"type": "string"},
                "feed": settings,
                "entries": {"type": "array", "items": {"type": "object", "properties": {
                    "raw": {"type": "string"}, "rule_type": {"type": "string"}, "kind": {"type": "string"},
                    "first_seen_at": {"type": "string"}, "last_seen_at": {"type": "string"},
                    "conditional": {"type": "boolean", "description": "Present and true when the line by itself would also give a browser rule that the feed doesn't have: an import reads it as one between `!#if` and `!#endif`, where it keeps only its DNS or IP rule."},
                    "signature": {"type": "boolean", "description": "Present and true when the line of a Suricata feed's DNS or IP rule is also an original signature of the feed. Without it an import reads only rules from the line. A row with the rule_type suricata is a signature only: an import reads no DNS or IP rule from it."}
                }}}
            }
        })
    })
}

/// What `GET feeds/{id}/export` answers as `application/json`: a [`FeedExport`](feed_export_schema),
/// or with `as=file` for a MISP warninglist feed the list with `picket_feed` and
/// `picket_first_seen` ([`super::transfer::export`]). Each branch requires its own fields, so an
/// answer matches exactly one; the imports keep `FeedExport` as it is.
fn export_response_schema(c: &mut Components) -> Value {
    let export = feed_export_schema(c);
    let settings = c.schema::<super::transfer::ExportSettings>();
    let misp = c.define("MispFeedExport", |_| {
        serde_json::json!({
            "type": "object",
            "description": "A MISP warninglist feed's file export: the warninglist (name, type, list), the feed's settings as picket_feed, and each entry's first-seen date in picket_first_seen.",
            "properties": {
                "name": {"type": "string"},
                "type": {"type": "string", "description": "The feed's MISP type (hostname when it has none)."},
                "picket_feed": settings,
                "list": {"type": "array", "items": {"type": "string"}},
                "picket_first_seen": {
                    "type": "object",
                    "description": "Each entry of list to the time it was first seen.",
                    "additionalProperties": {"type": "string"}
                }
            },
            "required": ["name", "type", "picket_feed", "list", "picket_first_seen"]
        })
    });
    serde_json::json!({"oneOf": [{"allOf": [export, {"required": ["picket_feed_export"]}]}, misp]})
}

/// What `GET feeds/{id}/export?as=file` streams for a feed whose format is a text list
/// (`text/plain; charset=utf-8`; a MISP warninglist's is JSON).
fn file_export_schema(_: &mut Components) -> Value {
    serde_json::json!({
        "type": "string",
        "description": "The feed's entries as a file in its format, with picket-first-seen comment lines. A Suricata feed's file has picket-gives comment lines, which say whether the lines after them give rules, an original signature or both."
    })
}

/// `FeedFile`: what [`get_file`] streams.
fn feed_file_schema(c: &mut Components) -> Value {
    c.define("FeedFile", |_| {
        serde_json::json!({
            "type": "object",
            "description": "A manual feed's file.",
            "properties": {
                "version": {"type": "string", "description": "Pass as base_version when saving an edit of it."},
                "saved_at": {"type": "string"},
                "size": {"type": "integer"},
                "content": {"type": "string", "description": "The file; bytes that aren't UTF-8 read as U+FFFD."},
                "comment_lines": {
                    "type": "array",
                    "items": {"type": "integer"},
                    "description": "The lines (the first is 1) the feed's format reads as comments. Not every line that starts like one is: `//t100.ru^$third-party` is a rule."
                },
                "disabled_lines": {
                    "type": "array",
                    "items": {"type": "integer"},
                    "description": "The comment lines that hold a rule: without the comment marker they would be in use."
                }
            },
            "required": ["version", "saved_at", "size", "content", "comment_lines", "disabled_lines"]
        })
    })
}

/// `FileBody`: a file sent as it is ([`put_file`], and the imports of a file).
fn file_body_schema(c: &mut Components) -> Value {
    c.define("FileBody", |_| {
        serde_json::json!({
            "type": "string",
            "description": "The file as it is, no JSON around it: UTF-8 text (a leading BOM is dropped; else 422 naming the first line that isn't), at most the download size cap (feeds.max_download_mib) as sent and decompressed. It may be gzip-compressed (Content-Encoding: gzip). A feed export is imported as JSON, never as a file (422)."
        })
    })
}

/// `LinesAppend`: what [`append_lines`] reads (`manual::append`).
fn lines_append_schema(c: &mut Components) -> Value {
    c.define("LinesAppend", |_| {
        serde_json::json!({
            "type": "object",
            "description": "Lines to append to a manual feed's file, each without a line break (else 422).",
            "properties": {"lines": {"type": "array", "items": {"type": "string"}}},
            "required": ["lines"]
        })
    })
}

// ---------------------------------------------------------------------------------------------
// Feed providers (providers.md §2–§3, feed-scheduling.md, core.md §12 Feed providers)

async fn provider_of(s: &SharedState, id: &str) -> ApiResult<FeedProviderDef> {
    s.feeds
        .provider_or_reload(s, id)
        .await
        .ok_or_else(|| ApiError::not_found(format!("no feed provider {id:?}")))
}

/// A provider's latest listing, summarised.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct ListingSummary {
    pub files: usize,
    /// False when the module limited the listing to what `files` can select.
    pub whole: bool,
}

/// The backup that a provider's checks read while its preset's first source can't be read.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct BackupInUse {
    /// The module that reads it, and where.
    pub module: String,
    pub location: String,
    pub since: String,
    /// Why the first source isn't read, and when it was tried last.
    pub first_error: Option<String>,
    pub first_tried: Option<String>,
}

/// A feed provider's status.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct ProviderStatus {
    pub provider: String,
    pub name: String,
    pub module: String,
    pub enabled: bool,
    /// `dynamic`, `cron` or `sqs`.
    pub trigger: String,
    /// Why the provider waits for its module, a plugin that isn't there or doesn't work: it isn't
    /// checked, its feeds keep their last version, and its `config` can't be changed.
    pub waiting: Option<String>,
    /// A check is in progress.
    pub checking: bool,
    pub next_check: Option<String>,
    pub last_check: Option<String>,
    pub last_ok: Option<String>,
    /// The current streak of checks that failed as a whole or in every file.
    pub failing_since: Option<String>,
    /// The rate-limit pause of the provider's scope (a server cooldown: `github`'s rate limit,
    /// or an `http` origin's `Retry-After`): no check, "Check now" included, starts before it.
    pub paused_until: Option<String>,
    pub checks_24h: u64,
    pub failures_24h: u64,
    /// The aggressiveness chosen weekly (`dynamic`).
    pub k: Option<f64>,
    /// The last weekly choice of `k` with the per-provider planning budget's part in it: the
    /// preferred and selected `k`, whether the budget slowed the provider (`slowed`) or no `k`
    /// fit it (`none_fits`), the replay window, the predicted checks a day and, after such a
    /// compromise, each feed's estimated change in its share caught within 2 minutes. The budget
    /// is a planning figure, not a runtime quota.
    pub k_choice: Option<super::schedule::KChoiceRecord>,
    /// Its feeds.
    pub feeds: Vec<String>,
    /// Whether this provider currently supports multi-file listings and glob inclusion patterns.
    /// True for listing modules and explicit multi-file configs (such as HTTP `tar`), and for
    /// auto-detected HTTP archives once Core has discovered a member listing.
    pub lists_files: bool,
    /// The browsable file listing from the last successful discovery. A source
    /// returning to one fixed file clears its previous listing.
    pub listing: Option<ListingSummary>,
    /// An open `feed_provider_listing_incomplete`.
    pub listing_incomplete: bool,
    /// Left out while its checks read its own source.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup: Option<BackupInUse>,
    /// An `sqs` trigger: its queue, its last nudge, and the queue's state.
    pub sqs: Option<SqsSubscription>,
    pub nudged_at: Option<String>,
    /// Its selected files without a feed, by reason (A-41), from the provider's own state, not
    /// from alerts: `GET feed-providers/{id}/skipped` lists them.
    pub skipped: super::discovery::SkippedCounts,
    /// Its feeds currently awaiting discovery review (including reopened feeds without an open
    /// `feed_added` alert), matching `GET feed-providers/{id}/discoveries`.
    pub pending_review: u64,
    /// Opaque token identifying the provider's current source generation (module, config, route).
    pub source_version: String,
}

async fn provider_status_of(s: &SharedState, p: &FeedProviderDef) -> ApiResult<ProviderStatus> {
    let id = p.id.clone();
    let day = crate::util::ts(&(s.clock.now() - jiff::SignedDuration::from_hours(24)));
    // Only a `dynamic` provider chooses `k`; a choice kept from before a move to `cron` or `sqs`
    // no longer says anything.
    let dynamic = matches!(p.trigger, crate::config::model::Trigger::Dynamic { .. });
    let (st, counts, incomplete, k_choice, pending_review) = {
        let id = id.clone();
        s.db.read(move |c| {
            let st = store::load_provider_state(c, &id)?;
            let k_choice = if dynamic { store::load_k_choice(c, &id)? } else { None };
            let counts: (i64, i64) = c.query_row(
                "SELECT (SELECT count(*) FROM feed_provider_checks WHERE provider_id = ?1 AND t >= ?2),
                        (SELECT count(*) FROM feed_provider_checks WHERE provider_id = ?1 AND t >= ?2 AND ok = 0)",
                params![id, day],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            let incomplete: bool = c.query_row(
                "SELECT EXISTS (SELECT 1 FROM alerts WHERE dedupe_key = ?1 AND state = 'open')",
                [format!("feed_provider_listing_incomplete:{id}")],
                |r| r.get(0),
            )?;
            let pending_review = super::discovery::pending_count(c, &id)?;
            Ok::<_, anyhow::Error>((st, counts, incomplete, k_choice, pending_review))
        })
        .await?
    };
    let feeds: Vec<String> = s.feeds.provider_feeds(&id).into_iter().map(|f| f.id).collect();
    let lists_files = s
        .feeds
        .registry()
        .get(&p.module)
        .is_some_and(|m| super::select::lists_files(p, m.as_ref(), st.listing.is_some()));
    Ok(ProviderStatus {
        provider: id.clone(),
        name: p.name.clone(),
        module: p.module.clone(),
        enabled: p.enabled,
        trigger: p.trigger.kind().into(),
        waiting: s.feeds.registry().waiting(&p.module),
        checking: s.feeds.is_checking(&id),
        next_check: p
            .enabled
            .then(|| s.feeds.next_due(&id))
            .flatten()
            .map(|t| crate::util::ts(&t)),
        last_check: st.last_check_at.map(|t| crate::util::ts(&t)),
        last_ok: st.last_ok_at.map(|t| crate::util::ts(&t)),
        failing_since: st.failing_since.map(|t| crate::util::ts(&t)),
        paused_until: s.feeds.provider_paused_until(p).map(|t| crate::util::ts(&t)),
        checks_24h: crate::util::nonneg(counts.0),
        failures_24h: crate::util::nonneg(counts.1),
        k: st
            .k
            .or_else(|| feeds.first().and_then(|f| s.feeds.learner(f)).map(|l| l.k)),
        k_choice,
        feeds,
        lists_files,
        listing: st.listing.as_ref().map(|l| ListingSummary {
            files: l.files.len(),
            whole: l.whole,
        }),
        listing_incomplete: incomplete,
        backup: st.backup_since.filter(|_| p.enabled).and_then(|since| {
            let b = super::source::backup_of(s.feeds.registry(), p)?;
            Some(BackupInUse {
                module: b.module.clone(),
                location: s.feeds.registry().get(&b.module)?.location(&b.config),
                since: crate::util::ts(&since),
                first_error: st.first_error.clone(),
                first_tried: st.first_tried_at.map(|t| crate::util::ts(&t)),
            })
        }),
        sqs: match p.sqs_queue() {
            Some(q) => Some(SqsSubscription {
                queue: q.to_owned(),
                last_nudge_at: st.last_nudge_at.map(|t| crate::util::ts(&t)),
                last_nudge_message: st.last_nudge_message.clone(),
                queue_status: queue_status_of(s, q).await?,
            }),
            None => None,
        },
        nudged_at: st.nudged_at.map(|t| crate::util::ts(&t)),
        skipped: super::discovery::skipped_counts(s, &id).await?,
        pending_review,
        source_version: store::source_version_of(st.source_gen),
    })
}

/// An `sqs` trigger's subscription.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct SqsSubscription {
    /// The SQS queue it subscribes to.
    pub queue: String,
    /// Its last nudge, and the id of the message that made it.
    pub last_nudge_at: Option<String>,
    pub last_nudge_message: Option<String>,
    /// The queue's status, its `sqs_queue_down` alert included; null when the queue doesn't
    /// exist.
    pub queue_status: Option<QueueStatus>,
}

/// An SQS queue's status.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct QueueStatus {
    pub queue: String,
    pub name: String,
    /// The feed providers subscribed to it, enabled or not.
    pub subscribers: Vec<String>,
    /// Core polls it: at least one subscriber is enabled.
    pub polled: bool,
    #[serde(flatten)]
    pub state: super::sqs::QueueState,
    /// Its `sqs_queue_down` alert is open.
    pub alert: bool,
    /// Explicit reason while polling is skipped because no usable route exists.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skipped_reason: Option<String>,
}

async fn queue_status_of(s: &SharedState, id: &str) -> ApiResult<Option<QueueStatus>> {
    let queue = id.to_owned();
    let read = s
        .db
        .read(move |c| {
            let name: Option<String> = c
                .query_row("SELECT name FROM sqs_queues WHERE id = ?1", [&queue], |r| r.get(0))
                .optional()?;
            let Some(name) = name else {
                return Ok::<_, anyhow::Error>(None);
            };
            let mut st = c.prepare(
                "SELECT id, enabled FROM feed_providers
                 WHERE json_extract(trigger_json, '$.kind') = 'sqs' AND json_extract(trigger_json, '$.queue') = ?1
                 ORDER BY id",
            )?;
            let subscribers: Vec<(String, bool)> = st
                .query_map([&queue], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<rusqlite::Result<_>>()?;
            let state = super::sqs::load_state(c, &queue)?.unwrap_or_default();
            let alert: bool = c.query_row(
                "SELECT EXISTS (SELECT 1 FROM alerts WHERE dedupe_key = ?1 AND state = 'open')",
                [super::sqs::alert_key(&queue)],
                |r| r.get(0),
            )?;
            Ok(Some((name, subscribers, state, alert)))
        })
        .await?;
    let skipped_reason = s.feeds.sqs.skipped_reason(id).await;
    Ok(read.map(|(name, subscribers, state, alert)| QueueStatus {
        queue: id.to_owned(),
        name,
        polled: subscribers.iter().any(|(_, enabled)| *enabled),
        subscribers: subscribers.into_iter().map(|(p, _)| p).collect(),
        state,
        alert,
        skipped_reason,
    }))
}

async fn queue_status(
    State(s): State<SharedState>,
    ApiPath(id): ApiPath<String>,
) -> ApiResult<Json<QueueStatus>> {
    queue_status_of(&s, &id)
        .await?
        .map(Json)
        .ok_or_else(|| ApiError::not_found(format!("no SQS queue {id:?}")))
}

async fn all_queue_status(
    State(s): State<SharedState>,
    ApiQuery(q): ApiQuery<PageQuery>,
) -> ApiResult<Json<Page<QueueStatus>>> {
    let page = KeyPage::of(&q)?;
    let model = s.config.model_of(crate::config::EntityKind::SqsQueue).await?;
    let mut items = Vec::new();
    let mut last: Option<&str> = None;
    for (id, _) in model
        .sqs_queues
        .iter()
        .filter(|(k, _)| page.after.as_deref().is_none_or(|a| k.as_str() > a))
    {
        let Some(status) = queue_status_of(&s, id).await? else {
            continue;
        };
        if items.len() == page.limit {
            return Ok(Json(Page {
                items,
                next_cursor: last.map(|k| encode_cursor(&format!("{KEY_CURSOR}{k}"))),
            }));
        }
        items.push(status);
        last = Some(id.as_str());
    }
    Ok(Json(Page {
        items,
        next_cursor: None,
    }))
}

async fn provider_status(
    State(s): State<SharedState>,
    ApiPath(id): ApiPath<String>,
) -> ApiResult<Json<ProviderStatus>> {
    let model = s.config.model_of(crate::config::EntityKind::FeedProvider).await?;
    let p = model
        .feed_providers
        .get(&id)
        .ok_or_else(|| ApiError::not_found(format!("no feed provider {id:?}")))?;
    if s.feeds.provider_def(&id).is_none() {
        s.feeds.reload(&s).await;
    }
    Ok(Json(provider_status_of(&s, p).await?))
}

async fn all_provider_status(
    State(s): State<SharedState>,
    ApiQuery(q): ApiQuery<PageQuery>,
) -> ApiResult<Json<Page<ProviderStatus>>> {
    let page = KeyPage::of(&q)?;
    let model = s.config.model_of(crate::config::EntityKind::FeedProvider).await?;
    Ok(Json(
        key_page(&model.feed_providers, &page, |p| provider_status_of(&s, p)).await?,
    ))
}

/// What "Check now" did.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct CheckNow {
    /// `started`, `queued` (a check of the provider is in progress: another runs when it ends)
    /// or `scheduled` (`min_interval`, or a rate-limit pause of the provider's scope).
    pub result: String,
    /// When a scheduled check runs.
    pub at: Option<String>,
}

/// `POST feed-providers/{id}/check`: checks the whole provider; bypasses the trigger, not
/// `min_interval` (feed-scheduling.md). It reads no body, as [`install_preset`].
async fn check_now(State(s): State<SharedState>, ApiPath(id): ApiPath<String>) -> ApiResult<Response> {
    provider_of(&s, &id).await?;
    let (result, at) = match s.feeds.trigger_provider(&s, &id, Cause::CheckNow) {
        Triggered::Started => ("started", None),
        Triggered::Queued => ("queued", None),
        Triggered::Scheduled(t) => ("scheduled", Some(crate::util::ts(&t))),
        Triggered::Disabled => {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "conflict",
                "the feed provider is disabled",
            ));
        }
        Triggered::Waiting(why) => {
            return Err(ApiError::new(StatusCode::CONFLICT, "module_waiting", why));
        }
        Triggered::Unknown => return Err(ApiError::not_found(format!("no feed provider {id:?}"))),
    };
    Ok((
        StatusCode::ACCEPTED,
        Json(CheckNow {
            result: result.into(),
            at,
        }),
    )
        .into_response())
}

/// One file of a provider (its stored listing, a declared path, or a feed's file) with its feed.
#[derive(Clone, Debug, PartialEq, Serialize, JsonSchema)]
pub struct ProviderFile {
    /// The whole path: what **Add as feed** takes.
    pub file: String,
    /// `files` selects it (minus `exclude`).
    pub selected: bool,
    /// Whether an `exclude` entry on the provider matches this path.
    pub excluded: bool,
    /// Every `exclude` pattern on the provider that matches this path.
    pub excluded_by: Vec<String>,
    /// The feed that reads it; none: **Add as feed** adds it to `files`.
    pub feed: Option<String>,
    /// A selected file without a feed (A-41): `provider_cap` (past `feeds.max_per_provider`),
    /// `install_limit` (the installation's feed limit) or `pending` (not made yet); null
    /// otherwise.
    pub no_feed: Option<String>,
    /// Format detected from file content, when probed.
    pub detected_format: Option<String>,
    /// Probe outcome (`detected`, `empty`, `ambiguous`, `unrecognized`, `unsupported`, `error`), when
    /// probed.
    pub detect_outcome: Option<String>,
    /// Why the probe failed, or for an `unsupported` file, what it is.
    pub detect_error: Option<String>,
    /// Candidate formats when ambiguous (e.g. `["plain", "adblock"]`).
    pub detect_candidates: Vec<String>,
    /// Confirmed format persisted for this file, if any.
    pub confirmed_format: Option<String>,
    /// What each candidate format made of the file when it was probed, with the options a feed
    /// added now starts with.
    pub previews: Vec<super::check::FormatPreview>,
}

/// A common prefix of a provider's listing (a folder, with `delimiter=/`).
#[derive(Clone, Debug, PartialEq, Serialize, JsonSchema)]
pub struct FilePrefix {
    /// The prefix, ending in `/`: `prefix=` lists it.
    pub prefix: String,
    /// The files under it, at any depth.
    pub files: usize,
    /// How many of those a feed reads.
    pub feeds: usize,
}

/// A page of a provider's listing (S3 ListObjectsV2 semantics in the UI API's envelope): the
/// common prefixes and the files of the page, each list in key order; together at most `limit`.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct ListingPage {
    pub prefixes: Vec<FilePrefix>,
    pub items: Vec<ProviderFile>,
    /// Pass as `cursor` for the next page; null on the last page.
    pub next_cursor: Option<String>,
    /// The stored listing, summarised: none before the first, or for a module that lists none.
    pub listing: Option<ListingSummary>,
    /// Opaque token identifying the provider's source generation when this listing was read.
    /// Pass as `source_version` to `/files/apply`, `/files/probe`, `/files`, or `/discoveries/review`.
    pub source_version: String,
    /// Number of matching files and common prefixes before pagination.
    pub total: usize,
}

/// The longest `q` on a provider's listing: longer is refused (`400`, README §2 Untrusted input).
pub const MAX_LISTING_Q: usize = 256;
/// The longest `prefix` (bytes): longer is refused (`400`).
pub const MAX_LISTING_PREFIX: usize = 4096;

/// What the files of a listing can be narrowed to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FileStatus {
    /// A feed reads it.
    Feed,
    /// It could be added as a feed: it has none, and is neither excluded nor skipped.
    Available,
    /// An `exclude` entry matches it.
    Excluded,
    /// Its feed waits for a review (`discoveries`).
    PendingReview,
    /// Selected, but without a feed (`no_feed`).
    Skipped,
}

/// `?prefix=&delimiter=&q=&status=&cursor=&limit=` on a provider's listing.
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
pub struct ListingQuery {
    /// The files whose path starts with it (a folder: ending in /); at most 4096 bytes, else 400.
    #[schemars(length(max = MAX_LISTING_PREFIX))]
    pub prefix: Option<String>,
    /// / rolls the files past prefix up into common prefixes; left out or empty (as in S3), every
    /// file under prefix; any other value is 400.
    #[schemars(extend("enum" = ["/", ""]))]
    pub delimiter: Option<String>,
    /// Search instead: a substring of the path, case-insensitive (each character lowercased,
    /// Unicode), under prefix, no grouping; at most 256 characters, else 400.
    #[schemars(length(max = MAX_LISTING_Q))]
    pub q: Option<String>,
    /// Only the files of this status, under prefix and with q, no grouping.
    pub status: Option<FileStatus>,
    /// The `next_cursor` of the previous page.
    #[schemars(length(min = 1))]
    pub cursor: Option<String>,
    /// Entries per page, folders and files together (default 100, 1 to 500; else 400).
    #[schemars(range(min = 1, max = crate::web::api::MAX_LIMIT))]
    pub limit: Option<usize>,
}

// `ListingQuery`'s `prefix` and `q` descriptions state the bounds.
const _: () = assert!(MAX_LISTING_Q == 256 && MAX_LISTING_PREFIX == 4096);

/// A row of a listing page: a common prefix or a file.
enum FileRow {
    Prefix(FilePrefix),
    File(Box<ProviderFile>),
}

fn file_row(
    view: &super::select::FilesView<'_>,
    skips: &super::discovery::SkipState,
    formats: &std::collections::HashMap<String, store::ProviderFileFormat>,
    path: &str,
) -> FileRow {
    let (selected, feed) = view.row(path);
    let excluded_by = view.excluded_by(path);
    let excluded = !excluded_by.is_empty();
    let fmt = formats.get(path);
    FileRow::File(Box::new(ProviderFile {
        file: path.to_string(),
        selected,
        excluded,
        excluded_by,
        no_feed: skips.no_feed(selected, feed.as_deref(), path).map(str::to_string),
        feed,
        detected_format: fmt.and_then(|f| f.detected_format.clone()),
        detect_outcome: fmt.map(|f| f.outcome.clone()),
        detect_error: fmt.and_then(|f| f.error.clone()),
        detect_candidates: fmt.map(|f| f.candidates.clone()).unwrap_or_default(),
        confirmed_format: fmt.and_then(|f| f.confirmed_format.clone()),
        // Read for the page's files alone.
        previews: Vec::new(),
    }))
}

/// Whether the file is of `status`, as [`file_row`] shows it. `pending`: the feeds that wait for a review.
fn has_status(
    view: &super::select::FilesView<'_>,
    skips: &super::discovery::SkipState,
    pending: &std::collections::BTreeSet<String>,
    status: FileStatus,
    path: &str,
) -> bool {
    let (selected, feed) = view.row(path);
    let feed = feed.as_deref();
    let excluded = || !view.excluded_by(path).is_empty();
    let skipped = || skips.no_feed(selected, feed, path).is_some();
    match status {
        FileStatus::Feed => feed.is_some(),
        FileStatus::Available => feed.is_none() && !skipped() && !excluded(),
        FileStatus::Excluded => excluded(),
        FileStatus::PendingReview => feed.is_some_and(|f| pending.contains(f)),
        FileStatus::Skipped => skipped(),
    }
}

/// A provider's listing (core.md §12 Feed providers page: every file it lists, or declares, with
/// that file's feed) with S3 ListObjectsV2 semantics over its flat paths, a page at a time ([`key_page`], api.md §7), from its stored listing and the
/// configuration only (no module call, so no GitHub request):
/// - `prefix` (default none: every file) and `delimiter=/`: the files directly under the prefix
///   and the common prefixes (folders) of the rest, with their file and feed counts, merged in
///   key order and returned as two lists; without `delimiter`, every file under the prefix;
/// - `q` (our addition): the files under `prefix` whose path holds it, no grouping;
/// - `status` (ours too): only the files of that status, no grouping.
///
/// The cursor names the last key returned, so an entry present throughout a walk shows exactly
/// once however later checks change the listing; a prefix nothing is under lists empty (`200`).
async fn provider_listing(
    State(s): State<SharedState>,
    ApiPath(id): ApiPath<String>,
    ApiQuery(q): ApiQuery<ListingQuery>,
) -> ApiResult<Json<ListingPage>> {
    provider_of(&s, &id).await?;
    let prefix = q.prefix.unwrap_or_default();
    if prefix.len() > MAX_LISTING_PREFIX {
        return Err(ApiError::bad_request(format!(
            "prefix: at most {MAX_LISTING_PREFIX} bytes"
        )));
    }
    let delimiter = match q.delimiter.as_deref() {
        None | Some("") => false,
        Some("/") => true,
        Some(_) => return Err(ApiError::bad_request("delimiter: only /")),
    };
    let needle = match q.q.as_deref() {
        None | Some("") => None,
        Some(n) if n.chars().count() > MAX_LISTING_Q => {
            return Err(ApiError::bad_request(format!(
                "q: at most {MAX_LISTING_Q} characters"
            )));
        }
        Some(n) => Some(n),
    };
    // The page's cursor and size too, before the listing is read, parsed and viewed.
    let page = KeyPage::of(&PageQuery {
        cursor: q.cursor,
        limit: q.limit,
    })?;
    // The configuration, listing, skip state, formats and source generation come from one read
    // transaction: a source change commits all of them together, so a page never pairs the old
    // source's files with the new source's `source_version`.
    let i = id.clone();
    let modules = s.config.modules.clone();
    let status = q.status;
    let (model, listing, skips, file_formats, source_gen, pending) =
        s.db.read(move |c| {
            let tx = c.unchecked_transaction()?;
            let pending = match status {
                Some(FileStatus::PendingReview) => super::discovery::pending_feeds(&tx, &i)?,
                _ => Default::default(),
            };
            Ok::<_, anyhow::Error>((
                crate::config::store::load_selected(&tx, Some(crate::config::EntityKind::Feed), &modules)?,
                super::select::stored_listing(&tx, &i)?,
                super::discovery::skip_state(&tx, &i)?,
                store::load_provider_file_formats(&tx, &i)?,
                store::provider_source_gen(&tx, &i)?,
                pending,
            ))
        })
        .await?;
    let p = model
        .feed_providers
        .get(&id)
        .ok_or_else(|| ApiError::not_found(format!("no feed provider {id:?}")))?;
    let listing_summary = listing.as_ref().map(|l| ListingSummary {
        files: l.files.len(),
        whole: l.whole,
    });
    let view = super::select::FilesView::new(&model, p, listing);
    let mut entries: Vec<_> = match needle {
        Some(n) => view
            .search(&prefix, n)
            .into_iter()
            .map(super::select::Entry::File)
            .collect(),
        None => view.list(&prefix, delimiter && status.is_none()),
    };
    if let Some(status) = status {
        entries.retain(|e| has_status(&view, &skips, &pending, status, e.key()));
    }
    let total = entries.len();
    // Keys and entries go in as two zipped lists: a closure pairing them would make the
    // handler's future not `Send` for every lifetime, which axum needs.
    let keys: Vec<&str> = entries.iter().map(super::select::Entry::key).collect();
    let page = key_page(keys.iter().zip(&entries), &page, |e| {
        std::future::ready(Ok(match e {
            super::select::Entry::Prefix { prefix, files, feeds } => FileRow::Prefix(FilePrefix {
                prefix: prefix.to_string(),
                files: *files,
                feeds: *feeds,
            }),
            super::select::Entry::File(path) => file_row(&view, &skips, &file_formats, path),
        }))
    })
    .await?;
    let (mut prefixes, mut items) = (Vec::new(), Vec::new());
    for row in page.items {
        match row {
            FileRow::Prefix(x) => prefixes.push(x),
            FileRow::File(f) => items.push(*f),
        }
    }
    let (p, module) = (p.clone(), model.modules.downloads.get(&p.module));
    let items =
        s.db.read(move |c| {
            for f in items.iter_mut().filter(|f| f.detect_outcome.is_some()) {
                f.previews = store::provider_file_previews(c, &id, &f.file)?;
                // An edit of the `files` entry may have changed what a feed would start with.
                if let (Some(m), Some(probed)) = (&module, file_formats.get(&f.file)) {
                    f.previews.retain(|x| {
                        let only = probed.addresses_only;
                        x.format_options
                            == super::select::file_options(&p, m.as_ref(), &f.file, x.format, only)
                    });
                }
            }
            Ok::<_, anyhow::Error>(items)
        })
        .await?;
    Ok(Json(ListingPage {
        prefixes,
        items,
        next_cursor: page.next_cursor,
        listing: listing_summary,
        source_version: store::source_version_of(source_gen),
        total,
    }))
}

const SOURCE_CHANGED_MSG: &str =
    "this feed provider's source changed since its files were read: refresh its files and try again";

pub(super) fn check_source_version(
    expected: Option<&str>,
    current: Option<i64>,
) -> crate::error::CoreResult<()> {
    if let Some(exp) = expected
        && exp != store::source_version_of(current)
    {
        return Err(crate::error::CoreError::ConflictCode(
            "source_changed",
            SOURCE_CHANGED_MSG.into(),
        ));
    }
    Ok(())
}

/// **Add as feed**: a file to add to the provider's `files`, with the settings of its feed.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AddFile {
    pub file: String,
    /// Feed settings. A setting left out takes the module's default (`download-modules`
    /// `default_feed`: `plain` for `alphamountain_threat_1000` and `misp`, `suricata` for
    /// `emerging_threats`). A module with no default `format` has it detected from the file: the
    /// feed is added once that finds one.
    #[serde(default)]
    pub feed: Option<Value>,
    /// Optional `source_version` from the provider's listing or status; refused (`409 source_changed`)
    /// if the provider's source changed since that read.
    #[serde(default)]
    pub source_version: Option<String>,
}

/// The feed settings a file added with `given` takes: the module's defaults
/// ([`crate::modules::download::DownloadModule::default_feed`]) under what the request gives, so
/// an explicit choice stays (validation refuses one the module can't read) and a missing one is
/// the module's (#194). Settings that aren't an object stay as given, for validation to refuse.
fn with_module_defaults(
    module: Option<&dyn crate::modules::download::DownloadModule>,
    given: Option<Value>,
) -> Value {
    let mut out = module.map_or_else(|| serde_json::json!({}), |m| m.default_feed());
    match given {
        None => out,
        Some(Value::Object(g)) => {
            if let Some(o) = out.as_object_mut() {
                o.extend(g);
            }
            out
        }
        Some(other) => other,
    }
}

fn select_file(model: &crate::config::Model, p: &mut FeedProviderDef, file: &str, feed: Option<Value>) {
    let module = model.modules.downloads.get(&p.module);
    let template = with_module_defaults(module.as_deref(), feed);
    if p.files.is_empty()
        && let Some(m) = &module
    {
        p.files = super::select::defaults_in_use(model, p, m.as_ref());
    }
    // Escape a literal path when the module interprets entries as globs.
    let lists = module.is_some_and(|m| m.can_list(&p.config));
    let glob = crate::modules::download::glob::escape(file);
    let pattern = if lists { glob.clone() } else { file.to_string() };
    // The picked file takes its explicit template even if an earlier glob
    // would also select it. Keep the relative order of every other entry.
    let at = p
        .files
        .iter()
        .position(|f| {
            f.pattern == pattern || (lists && crate::modules::download::glob::matches(&f.pattern, file))
        })
        .unwrap_or(p.files.len());
    p.files.retain(|f| f.pattern != pattern);
    p.files
        .insert(at, crate::config::model::FileSelect::new(pattern, Some(template)));
    // A file excluded by its name comes back once added explicitly. Only its own entry goes: the
    // path as written can be a pattern.
    p.exclude.retain(|x| *x != glob);
}

async fn add_file_to(
    s: &SharedState,
    id: &str,
    file: &str,
    feed: Option<Value>,
    source_version: Option<String>,
    actor: Actor,
) -> ApiResult<crate::config::Outcome> {
    let id = id.to_owned();
    let check_id = id.clone();
    let file = file.to_owned();
    let (out, ()) =
        s.config
            .apply_reading(
                crate::config::model::EntityKind::FeedProvider,
                actor,
                Default::default(),
                move |m| {
                    let mut p = m.feed_providers.get(&id).cloned().ok_or_else(|| {
                        crate::error::CoreError::NotFound(format!("no feed provider {id:?}"))
                    })?;
                    select_file(m, &mut p, &file, feed);
                    // What it inherits stays inherited.
                    Ok(crate::config::Op::Update(
                        id,
                        crate::config::feed_live::provider_body(&p)?,
                    ))
                },
                move |tx, _| {
                    if source_version.is_some() {
                        let current_gen = store::provider_source_gen(tx, &check_id)
                            .map_err(|e| crate::error::CoreError::Other(e.into()))?;
                        check_source_version(source_version.as_deref(), current_gen)?;
                    }
                    Ok(())
                },
            )
            .await?;
    Ok(crate::edges::effects::fill(s, out).await)
}

async fn add_as_feed(
    State(s): State<SharedState>,
    peer: Option<axum::Extension<PeerAddr>>,
    ApiPath(id): ApiPath<String>,
    crate::web::error::ApiJson(body): crate::web::error::ApiJson<AddFile>,
) -> ApiResult<Json<crate::config::Outcome>> {
    Ok(Json(
        add_file_to(&s, &id, &body.file, body.feed, body.source_version, actor(peer)).await?,
    ))
}

/// Request body for `POST /feed-providers/{id}/files/probe`.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProbeFilesRequest {
    pub files: Vec<String>,
    /// Optional `source_version` from the provider's listing or status; refused (`409 source_changed`)
    /// if the provider's source changed since that read.
    #[serde(default)]
    pub source_version: Option<String>,
}

/// What a probe or an apply starts from, read in one transaction so it all belongs to one
/// source: a source change replaces the configuration, the source generation and the cached
/// formats together.
struct ProviderSource {
    /// The feeds and their providers.
    model: crate::config::Model,
    pdef: crate::config::model::FeedProviderDef,
    source_gen: Option<i64>,
    formats: std::collections::HashMap<String, store::ProviderFileFormat>,
}

async fn authoritative_provider_source(s: &SharedState, id: &str) -> ApiResult<ProviderSource> {
    let pid = id.to_owned();
    let modules = s.config.modules.clone();
    let (model, source_gen, formats) =
        s.db.read(move |c| {
            let tx = c.unchecked_transaction()?;
            Ok::<_, anyhow::Error>((
                crate::config::store::load_selected(
                    &tx,
                    Some(crate::config::model::EntityKind::Feed),
                    &modules,
                )?,
                store::provider_source_gen(&tx, &pid)?,
                store::load_provider_file_formats(&tx, &pid)?,
            ))
        })
        .await?;
    let pdef = model
        .feed_providers
        .get(id)
        .cloned()
        .ok_or_else(|| ApiError::not_found(format!("no feed provider {id:?}")))?;
    Ok(ProviderSource {
        model,
        pdef,
        source_gen,
        formats,
    })
}

async fn probe_provider_files(
    State(s): State<SharedState>,
    ApiPath(id): ApiPath<String>,
    ApiJson(body): ApiJson<ProbeFilesRequest>,
) -> ApiResult<Json<Vec<super::check::FileFormatProbe>>> {
    let ProviderSource { pdef, source_gen, .. } = authoritative_provider_source(&s, &id).await?;
    check_source_version(body.source_version.as_deref(), source_gen)?;
    if body.files.len() > 50 {
        return Err(ApiError::bad_request("at most 50 files per probe request"));
    }
    let probes = match super::check::probe_files(&s, &pdef, &body.files, source_gen).await {
        Ok(probes) => probes,
        Err(e) => {
            if body.source_version.is_some() {
                let pid = id.clone();
                let after_gen =
                    s.db.read(move |c| Ok::<_, anyhow::Error>(store::provider_source_gen(c, &pid)?))
                        .await?;
                check_source_version(body.source_version.as_deref(), after_gen)?;
            }
            return Err(ApiError::unprocessable(e.to_string()));
        }
    };
    if body.source_version.is_some() {
        let pid = id.clone();
        let after_gen =
            s.db.read(move |c| Ok::<_, anyhow::Error>(store::provider_source_gen(c, &pid)?))
                .await?;
        check_source_version(body.source_version.as_deref(), after_gen)?;
    }
    Ok(Json(probes))
}

/// One file to add in `POST /feed-providers/{id}/files/apply`.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ApplyFileAdd {
    pub file: String,
    /// Optional explicit format (required when content detection is ambiguous or empty).
    #[serde(default)]
    pub format: Option<crate::config::model::FeedFormat>,
    /// Optional additional feed settings (e.g. name, category, modes, update_gates).
    #[serde(default)]
    pub feed: Option<Value>,
    /// Optional bundle IDs to attach the created feed to atomically.
    #[serde(default)]
    pub bundles: Vec<String>,
}

/// Atomic batch Files mutation request (`POST /feed-providers/{id}/files/apply`).
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ApplyFilesRequest {
    #[serde(default)]
    pub add: Vec<ApplyFileAdd>,
    #[serde(default)]
    pub ignore: Vec<String>,
    /// Entries of the provider's `exclude` to remove, as they are written there.
    #[serde(default)]
    pub unignore: Vec<String>,
    /// Existing feed IDs owned by this provider to remove explicitly.
    #[serde(default)]
    pub remove: Vec<String>,
    /// Optional single prospective inclusion glob pattern (`""` clears globs; `None` keeps current).
    #[serde(default)]
    pub inclusion_pattern: Option<String>,
    /// Optional `source_version` from the provider's listing or status; refused (`409 source_changed`)
    /// if the provider's source changed since that read.
    #[serde(default)]
    pub source_version: Option<String>,
    /// The new feeds may let the subdomains of their names through in the allow bundles and lookup
    /// exclusions they join: `accept` of the `409 subdomains_review` that named those feeds and
    /// places. Refused with that without it, and again when the request opens others.
    #[serde(default)]
    pub accept_subdomains: Option<String>,
}

/// Result of `POST /feed-providers/{id}/files/apply`.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct ApplyFilesResult {
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub ignored: Vec<String>,
    pub unignored: Vec<String>,
    pub bundles_updated: Vec<String>,
    pub outcome: crate::config::Outcome,
}

fn parse_feed_format_str(s: &str) -> Option<crate::config::model::FeedFormat> {
    match s {
        "adblock" => Some(crate::config::model::FeedFormat::Adblock),
        "hosts" => Some(crate::config::model::FeedFormat::Hosts),
        "plain" => Some(crate::config::model::FeedFormat::Plain),
        "suricata" => Some(crate::config::model::FeedFormat::Suricata),
        "misp-warninglist" => Some(crate::config::model::FeedFormat::MispWarninglist),
        _ => None,
    }
}

fn provider_apply_issue(pid: &str, field: &str, code: &str, msg: String) -> crate::config::validate::Issue {
    crate::config::validate::Issue {
        severity: crate::config::validate::Severity::Error,
        entity: "feed_provider".into(),
        id: pid.to_owned(),
        field: Some(field.into()),
        code: code.into(),
        message: msg,
    }
}

struct ResolvedApplyAdd {
    idx: usize,
    file: String,
    format: crate::config::model::FeedFormat,
    existing_feed: Option<crate::config::model::FeedFormat>,
    explicit_format: Option<crate::config::model::FeedFormat>,
    explicit_feed: Option<serde_json::Map<String, Value>>,
    bundles: Vec<String>,
}

async fn probe_missing_apply_formats(
    s: &SharedState,
    id: &str,
    src: &ProviderSource,
    body: &ApplyFilesRequest,
) -> ApiResult<()> {
    let remove_set: std::collections::BTreeSet<&str> = body.remove.iter().map(String::as_str).collect();
    let existing_files: std::collections::BTreeSet<String> = src
        .model
        .feeds
        .values()
        .filter(|f| f.provider.as_deref() == Some(id) && !remove_set.contains(f.id.as_str()))
        .filter_map(|f| f.file.clone())
        .collect();
    let cached_formats = &src.formats;
    let mut to_probe: Vec<String> = Vec::new();
    for item in &body.add {
        let explicit = item.format.is_some()
            || item
                .feed
                .as_ref()
                .and_then(|v| v.get("format"))
                .and_then(Value::as_str)
                .is_some();
        let has_existing_feed = existing_files.contains(&item.file);
        let needs_probe = cached_formats
            .get(&item.file)
            .is_none_or(|prev| prev.outcome == "error");
        if !explicit && !has_existing_feed && needs_probe && !to_probe.contains(&item.file) {
            to_probe.push(item.file.clone());
        }
    }
    if to_probe.len() > 50 {
        return Err(ApiError::bad_request(
            "at most 50 unprobed files can be auto-detected in one apply request",
        ));
    }
    if !to_probe.is_empty()
        && let Err(e) = super::check::probe_files(s, &src.pdef, &to_probe, src.source_gen).await
    {
        tracing::warn!(provider = %id, error = %e, "auto-probe during provider files apply failed");
    }
    Ok(())
}

fn validate_apply_removals(
    pid: &str,
    before: &crate::config::Model,
    remove: &[String],
    issues: &mut Vec<crate::config::validate::Issue>,
) -> Vec<String> {
    let mut remove_ids = Vec::new();
    let mut remove_set = std::collections::BTreeSet::new();
    for (i, fid) in remove.iter().enumerate() {
        if !remove_set.insert(fid.clone()) {
            continue;
        }
        match before.feeds.get(fid) {
            None => issues.push(provider_apply_issue(
                pid,
                &format!("remove[{i}]"),
                "unknown_feed",
                format!("no feed {fid:?}"),
            )),
            Some(f) if f.provider.as_deref() != Some(pid) => issues.push(provider_apply_issue(
                pid,
                &format!("remove[{i}]"),
                "wrong_provider",
                format!("feed {fid:?} does not belong to provider {pid:?}"),
            )),
            Some(f) if f.system => {
                issues.push(provider_apply_issue(
                    pid,
                    &format!("remove[{i}]"),
                    "system_feed",
                    format!("feed {fid:?} is a system feed and cannot be removed"),
                ));
            }
            Some(_) => remove_ids.push(fid.clone()),
        }
    }
    remove_ids
}

fn resolve_apply_item_format(
    pid: &str,
    field: &str,
    item: &ApplyFileAdd,
    existing_feed: Option<crate::config::model::FeedFormat>,
    file_formats: &std::collections::HashMap<String, store::ProviderFileFormat>,
    issues: &mut Vec<crate::config::validate::Issue>,
) -> Option<(
    crate::config::model::FeedFormat,
    Option<crate::config::model::FeedFormat>,
)> {
    // Reject an explicit invalid `feed.format` value instead of silently ignoring it.
    let from_feed_val = match item.feed.as_ref().and_then(|v| v.get("format")) {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => match parse_feed_format_str(s) {
            Some(f) => Some(f),
            None => {
                issues.push(provider_apply_issue(
                    pid,
                    &format!("{field}.feed.format"),
                    "bad_format",
                    format!("unknown feed format {s:?}"),
                ));
                return None;
            }
        },
        Some(_) => {
            issues.push(provider_apply_issue(
                pid,
                &format!("{field}.feed.format"),
                "bad_format",
                "feed format must be a string".into(),
            ));
            return None;
        }
    };
    if let Some(f) = item.format.or(from_feed_val) {
        return Some((f, Some(f)));
    }
    if let Some(f) = existing_feed {
        return Some((f, None));
    }
    if let Some(f) =
        super::select::resolved_file_format(file_formats, &item.file).and_then(parse_feed_format_str)
    {
        return Some((f, None));
    }
    if let Some(ff) = file_formats.get(&item.file) {
        let (code, msg) = if ff.outcome == "ambiguous" {
            (
                "ambiguous_format",
                format!(
                    "format for {:?} is ambiguous ({}); choose a format explicitly",
                    item.file,
                    ff.candidates.join(", ")
                ),
            )
        } else {
            (
                "format_required",
                format!(
                    "format for {:?} could not be detected ({}); choose a format explicitly",
                    item.file, ff.outcome
                ),
            )
        };
        issues.push(provider_apply_issue(pid, &format!("{field}.format"), code, msg));
        return None;
    }
    issues.push(provider_apply_issue(
        pid,
        &format!("{field}.format"),
        "format_required",
        format!(
            "format for {:?} could not be detected; choose a format explicitly",
            item.file
        ),
    ));
    None
}

struct ApplyResolveInput<'a> {
    pid: &'a str,
    lists: bool,
    listing: Option<&'a crate::modules::download::Listing>,
    file_formats: &'a std::collections::HashMap<String, store::ProviderFileFormat>,
    active_by_file: &'a std::collections::BTreeMap<&'a str, &'a crate::config::model::FeedDef>,
}

fn validate_apply_ignores(
    input: &ApplyResolveInput<'_>,
    ignore: &[String],
    existing_excludes: &[String],
    issues: &mut Vec<crate::config::validate::Issue>,
) {
    for (idx, ig) in ignore.iter().enumerate() {
        let field = format!("ignore[{idx}]");
        if ig.trim().is_empty() {
            issues.push(provider_apply_issue(
                input.pid,
                &field,
                "empty_file",
                "file path cannot be empty".into(),
            ));
            continue;
        }
        if input.active_by_file.contains_key(ig.as_str()) {
            issues.push(provider_apply_issue(
                input.pid,
                &field,
                "active_feed",
                format!(
                    "file {ig:?} already has an active feed; remove the feed explicitly instead of ignoring it"
                ),
            ));
            continue;
        }
        let escaped = crate::modules::download::glob::escape(ig);
        let already_excluded = existing_excludes.iter().any(|x| x == ig || x == &escaped);
        if input.lists
            && !already_excluded
            && input
                .listing
                .is_some_and(|l| l.whole && !l.files.iter().any(|f| f == ig))
        {
            issues.push(provider_apply_issue(
                input.pid,
                &field,
                "unknown_file",
                format!("file {ig:?} is not in the provider's listing"),
            ));
        }
    }
}

fn resolve_apply_adds(
    input: &ApplyResolveInput<'_>,
    body: &ApplyFilesRequest,
    issues: &mut Vec<crate::config::validate::Issue>,
) -> Vec<ResolvedApplyAdd> {
    let ignore_set: std::collections::BTreeSet<&str> = body.ignore.iter().map(String::as_str).collect();
    let mut seen_add = std::collections::BTreeSet::new();
    let mut resolved = Vec::new();
    for (idx, item) in body.add.iter().enumerate() {
        let field = format!("add[{idx}]");
        if item.file.trim().is_empty() {
            issues.push(provider_apply_issue(
                input.pid,
                &field,
                "empty_file",
                "file path cannot be empty".into(),
            ));
            continue;
        }
        if !seen_add.insert(item.file.clone()) {
            issues.push(provider_apply_issue(
                input.pid,
                &field,
                "duplicate",
                format!("file {:?} listed more than once", item.file),
            ));
            continue;
        }
        if ignore_set.contains(item.file.as_str()) {
            issues.push(provider_apply_issue(
                input.pid,
                &field,
                "conflicting_file",
                format!("file {:?} cannot be both added and ignored", item.file),
            ));
            continue;
        }
        let existing_feed = input
            .active_by_file
            .get(item.file.as_str())
            .map(|feed| feed.format);
        if input.lists
            && existing_feed.is_none()
            && input
                .listing
                .is_some_and(|l| l.whole && !l.files.iter().any(|f| f == &item.file))
        {
            issues.push(provider_apply_issue(
                input.pid,
                &field,
                "unknown_file",
                format!("file {:?} is not in the provider's listing", item.file),
            ));
            continue;
        }
        let Some((fmt, explicit_format)) =
            resolve_apply_item_format(input.pid, &field, item, existing_feed, input.file_formats, issues)
        else {
            continue;
        };
        let explicit_feed = match item.feed.clone() {
            Some(Value::Object(obj)) => Some(obj),
            Some(_) => {
                issues.push(provider_apply_issue(
                    input.pid,
                    &format!("{field}.feed"),
                    "bad_feed",
                    "feed settings must be an object".into(),
                ));
                continue;
            }
            None => None,
        };
        resolved.push(ResolvedApplyAdd {
            idx,
            file: item.file.clone(),
            format: fmt,
            existing_feed,
            explicit_format,
            explicit_feed,
            bundles: item.bundles.clone(),
        });
    }
    resolved
}

struct ProspectiveApply {
    p_next: crate::config::model::FeedProviderDef,
    ignored: Vec<String>,
    unignored: Vec<String>,
    remaining_provider_files: std::collections::BTreeSet<String>,
}

struct ProspectiveApplyInput<'a> {
    before: &'a crate::config::Model,
    body: &'a ApplyFilesRequest,
    remove_ids: &'a [String],
    resolved_adds: &'a [ResolvedApplyAdd],
    md: Option<&'a dyn crate::modules::download::DownloadModule>,
    lists: bool,
}

fn apply_prospective_inclusion_pattern(
    p_next: &mut crate::config::model::FeedProviderDef,
    pat: &str,
    issues: &mut Vec<crate::config::validate::Issue>,
) {
    use crate::config::model::FileSelect;
    let pat = pat.trim();
    let glob_indices: Vec<usize> = p_next
        .files
        .iter()
        .enumerate()
        .filter(|(_, f)| crate::modules::download::glob::is_glob(&f.pattern))
        .map(|(i, _)| i)
        .collect();
    if glob_indices.len() > 1 {
        issues.push(provider_apply_issue(
            &p_next.id,
            "inclusion_pattern",
            "multiple_globs",
            "provider has multiple inclusion patterns; edit files directly so unrelated patterns and templates are not lost"
                .into(),
        ));
    } else if let Some(&idx) = glob_indices.first() {
        if pat.is_empty() {
            p_next.files.remove(idx);
        } else {
            p_next.files[idx].pattern = pat.to_string();
        }
    } else if !pat.is_empty() {
        p_next.files.push(FileSelect::new(pat.to_string(), None));
    }
}

fn apply_prospective_add(
    model_after_remove: &crate::config::Model,
    p_next: &mut crate::config::model::FeedProviderDef,
    md: Option<&dyn crate::modules::download::DownloadModule>,
    item: &ResolvedApplyAdd,
) {
    let glob_escaped = crate::modules::download::glob::escape(&item.file);
    p_next.exclude.retain(|x| *x != glob_escaped);
    if let Some(existing_fmt) = item.existing_feed {
        let changes_format = item.explicit_format.is_some_and(|f| f != existing_fmt);
        let has_custom_fields = item
            .explicit_feed
            .as_ref()
            .is_some_and(|obj| obj.iter().any(|(k, _)| k != "format"));
        if !changes_format && !has_custom_fields {
            return;
        }
    }
    // What the provider's entry for the file sets, then what the request does, option by option.
    let mut merged = md
        .and_then(|m| super::select::selects(p_next, m, &item.file).flatten())
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default();
    merged.insert("format".into(), Value::String(item.format.as_str().into()));
    super::select::drop_foreign_options(&mut merged);
    for (key, value) in item
        .explicit_feed
        .iter()
        .flatten()
        .filter(|(k, _)| *k != "format")
    {
        match (merged.get_mut(key), value) {
            (Some(Value::Object(set)), Value::Object(more)) if key == "format_options" => {
                set.extend(more.clone());
            }
            _ => {
                merged.insert(key.clone(), value.clone());
            }
        }
    }
    select_file(
        model_after_remove,
        p_next,
        &item.file,
        Some(Value::Object(merged)),
    );
}

fn build_prospective_apply(
    input: &ProspectiveApplyInput<'_>,
    p_before: crate::config::model::FeedProviderDef,
    issues: &mut Vec<crate::config::validate::Issue>,
) -> (ProspectiveApply, crate::config::Model) {
    let mut model_after_remove = input.before.clone();
    let mut p_next = p_before;
    for fid in input.remove_ids {
        if let Some(removed) = model_after_remove.feeds.remove(fid)
            && let Some(file) = removed.file.as_deref()
        {
            let esc = crate::modules::download::glob::escape(file);
            // Its own entry only: where entries are patterns, the path as written can be one.
            let own = if input.lists { esc.as_str() } else { file };
            p_next.files.retain(|f| f.pattern != own);
            if !p_next
                .exclude
                .iter()
                .any(|x| crate::modules::download::glob::matches(x, file))
            {
                p_next.exclude.push(esc);
            }
        }
    }
    let mut unignored = Vec::new();
    for u in &input.body.unignore {
        let prev_len = p_next.exclude.len();
        p_next.exclude.retain(|x| x != u);
        if p_next.exclude.len() != prev_len {
            unignored.push(u.clone());
        }
    }
    let mut ignored = Vec::new();
    for ig in &input.body.ignore {
        let pat = crate::modules::download::glob::escape(ig);
        if !p_next.exclude.contains(&pat) {
            p_next.exclude.push(pat);
            ignored.push(ig.clone());
        }
    }
    if let Some(pat) = &input.body.inclusion_pattern {
        apply_prospective_inclusion_pattern(&mut p_next, pat, issues);
    }
    for item in input.resolved_adds {
        apply_prospective_add(&model_after_remove, &mut p_next, input.md, item);
    }
    let pid = p_next.id.as_str();
    let remaining_provider_files = provider_files(&model_after_remove, pid);
    (
        ProspectiveApply {
            p_next,
            ignored,
            unignored,
            remaining_provider_files,
        },
        model_after_remove,
    )
}

/// The files of provider `pid` that have a feed.
fn provider_files(m: &crate::config::Model, pid: &str) -> std::collections::BTreeSet<String> {
    m.feeds
        .values()
        .filter(|f| f.provider.as_deref() == Some(pid))
        .filter_map(|f| f.file.clone())
        .collect()
}

struct CapacityCheck<'a> {
    before: &'a crate::config::Model,
    model_after_remove: &'a crate::config::Model,
    prospective: &'a ProspectiveApply,
    resolved_adds: &'a [ResolvedApplyAdd],
    md: Option<&'a dyn crate::modules::download::DownloadModule>,
    listing: Option<&'a crate::modules::download::Listing>,
    file_formats: &'a std::collections::HashMap<String, store::ProviderFileFormat>,
}

fn validate_prospective_capacity(c: &CapacityCheck<'_>, issues: &mut Vec<crate::config::validate::Issue>) {
    use crate::config::model::EntityKind;
    use crate::config::validate;
    let pid = c.prospective.p_next.id.as_str();
    let add_files: std::collections::BTreeSet<&str> =
        c.resolved_adds.iter().map(|a| a.file.as_str()).collect();
    // The files `p` selects that have no feed yet, among `with_feed`, and would get one.
    let without_feed = |p: &crate::config::model::FeedProviderDef,
                        with_feed: &std::collections::BTreeSet<String>| {
        let proposed = super::select::selected(p, c.md?, c.listing)?;
        let would_get_one = proposed
            .iter()
            .filter(|s| !with_feed.contains(&s.file))
            .filter(|s| {
                let has_explicit = s
                    .template
                    .as_ref()
                    .and_then(|t| t.get("format"))
                    .and_then(Value::as_str)
                    .is_some();
                has_explicit
                    || add_files.contains(s.file.as_str())
                    || super::select::resolved_file_format(c.file_formats, &s.file).is_some()
            });
        Some(would_get_one.count())
    };
    let new_feeds_count =
        if let Some(n) = without_feed(&c.prospective.p_next, &c.prospective.remaining_provider_files) {
            n
        } else {
            c.resolved_adds
                .iter()
                .filter(|a| !c.prospective.remaining_provider_files.contains(&a.file))
                .count()
        };

    let cap = c.before.settings.feeds.max_per_provider as usize;
    let projected_provider = c.prospective.remaining_provider_files.len() + new_feeds_count;
    // A provider that selects more files than it may have feeds keeps the rest without one: only
    // selecting more is refused, not ignoring a file or removing its feed.
    let selected_before = c.before.feed_providers.get(pid).map_or(0, |p| {
        let files = provider_files(c.before, pid);
        files.len() + without_feed(p, &files).unwrap_or(0)
    });
    let adds_feed = add_files
        .iter()
        .any(|f| !c.prospective.remaining_provider_files.contains(*f));
    let selects_more = adds_feed || projected_provider > selected_before;
    if projected_provider > cap && selects_more {
        issues.push(provider_apply_issue(
            pid,
            "add",
            "provider_cap",
            format!("selection would result in {projected_provider} feeds for provider {pid:?}, exceeding max_per_provider ({cap})"),
        ));
    }
    let max_feeds = validate::max_entities(EntityKind::Feed);
    let projected_total = c
        .model_after_remove
        .count(EntityKind::Feed)
        .saturating_add(new_feeds_count);
    if projected_total > max_feeds && selects_more {
        issues.push(provider_apply_issue(
            pid,
            "add",
            "feed_limit_reached",
            format!("selection would result in {projected_total} total feeds, exceeding the installation limit ({max_feeds})"),
        ));
    }
}

struct ApplyTxContext<'a> {
    now: jiff::Timestamp,
    pid: &'a str,
    actor: &'a crate::config::store::Actor,
    modules: &'a crate::modules::Catalogues,
    initial_source_gen: Option<i64>,
    accept_subdomains: super::attach::Accept,
}

fn attach_apply_bundles_tx(
    tx: &rusqlite::Transaction<'_>,
    ctx: &ApplyTxContext<'_>,
    resolved_adds: &[ResolvedApplyAdd],
    outcome: &mut crate::config::store::Outcome,
) -> crate::error::CoreResult<Vec<String>> {
    use crate::config::model::{BundleFeed, EntityKind};
    let mid_model =
        crate::config::store::load_selected(tx, None, ctx.modules).map_err(crate::error::CoreError::Other)?;
    let mut bundle_additions: std::collections::BTreeMap<String, Vec<String>> =
        std::collections::BTreeMap::new();
    for item in resolved_adds {
        let Some(feed) = mid_model.feeds.values().find(|f| {
            f.provider.as_deref() == Some(ctx.pid) && f.file.as_deref() == Some(item.file.as_str())
        }) else {
            return Err(crate::error::CoreError::Validation(vec![provider_apply_issue(
                ctx.pid,
                &format!("add[{}]", item.idx),
                "feed_not_created",
                format!(
                    "requested file {:?} could not be created for provider {:?}",
                    item.file, ctx.pid
                ),
            )]));
        };
        store::set_confirmed_format(tx, &feed.id, Some(feed.format.as_str()))
            .map_err(|e| crate::error::CoreError::Other(e.into()))?;
        store::set_provider_file_confirmed(tx, ctx.pid, &item.file, feed.format.as_str())
            .map_err(|e| crate::error::CoreError::Other(e.into()))?;
        for bid in &item.bundles {
            bundle_additions
                .entry(bid.clone())
                .or_default()
                .push(feed.id.clone());
        }
    }

    // The whole request is reviewed at its end.
    let opts = crate::config::store::SaveOpts {
        accept_subdomains: super::attach::Accept::Unchecked,
        ..Default::default()
    };
    let mut bundles_updated = Vec::new();
    for (bid, fids) in bundle_additions {
        let m_b = crate::config::store::load_selected(tx, None, ctx.modules)
            .map_err(crate::error::CoreError::Other)?;
        let Some(mut b) = m_b.bundles.get(&bid).cloned() else {
            return Err(crate::error::CoreError::Validation(vec![provider_apply_issue(
                ctx.pid,
                "add",
                "unknown_bundle",
                format!("no bundle {bid:?}"),
            )]));
        };
        if b.trial_profile.is_some() {
            return Err(crate::error::CoreError::Validation(vec![provider_apply_issue(
                ctx.pid,
                "add",
                "trial_bundle_single_feed",
                format!("cannot attach feeds to single-feed trial bundle {bid:?}"),
            )]));
        }
        let mut changed = false;
        for fid in fids {
            if !b.feeds.iter().any(|bf| bf.feed == fid) {
                b.feeds.push(BundleFeed {
                    feed: fid,
                    rule_types: None,
                    tier: None,
                });
                changed = true;
            }
        }
        if changed {
            let b_val = serde_json::to_value(&b).map_err(|e| crate::error::CoreError::Other(e.into()))?;
            let b_out = crate::config::store::apply_selected(
                tx,
                ctx.now,
                EntityKind::Bundle,
                crate::config::Op::Update(bid.clone(), b_val),
                ctx.actor,
                opts,
                ctx.modules,
            )?;
            outcome.revision = b_out.revision;
            outcome.warnings.extend(b_out.warnings);
            outcome.set_off.extend(b_out.set_off);
            bundles_updated.push(bid);
        }
    }
    Ok(bundles_updated)
}

fn apply_provider_files_tx(
    tx: &rusqlite::Transaction<'_>,
    ctx: &ApplyTxContext<'_>,
    body: &ApplyFilesRequest,
) -> crate::error::CoreResult<ApplyFilesResult> {
    use crate::config::model::EntityKind;
    let before =
        crate::config::store::load_selected(tx, None, ctx.modules).map_err(crate::error::CoreError::Other)?;
    let Some(p_before) = before.feed_providers.get(ctx.pid).cloned() else {
        return Err(crate::error::CoreError::NotFound(format!(
            "no feed provider {:?}",
            ctx.pid
        )));
    };
    let current_source_gen =
        store::provider_source_gen(tx, ctx.pid).map_err(|e| crate::error::CoreError::Other(e.into()))?;
    check_source_version(body.source_version.as_deref(), current_source_gen)?;
    if current_source_gen != ctx.initial_source_gen {
        return Err(crate::error::CoreError::ConflictCode(
            "source_changed",
            SOURCE_CHANGED_MSG.into(),
        ));
    }
    let md = ctx.modules.downloads.get(&p_before.module);
    let lists = md.as_ref().is_some_and(|m| m.can_list(&p_before.config));
    let listing =
        super::select::stored_listing(tx, ctx.pid).map_err(|e| crate::error::CoreError::Other(e.into()))?;
    let file_formats = store::load_provider_file_formats(tx, ctx.pid)
        .map_err(|e| crate::error::CoreError::Other(e.into()))?;

    let mut issues = Vec::new();
    let remove_ids = validate_apply_removals(ctx.pid, &before, &body.remove, &mut issues);
    let remove_set: std::collections::BTreeSet<&str> = remove_ids.iter().map(String::as_str).collect();
    let active_by_file: std::collections::BTreeMap<&str, &crate::config::model::FeedDef> = before
        .feeds
        .values()
        .filter(|f| f.provider.as_deref() == Some(ctx.pid) && !remove_set.contains(f.id.as_str()))
        .filter_map(|f| f.file.as_deref().map(|file| (file, f)))
        .collect();
    let resolve_input = ApplyResolveInput {
        pid: ctx.pid,
        lists,
        listing: listing.as_ref(),
        file_formats: &file_formats,
        active_by_file: &active_by_file,
    };
    validate_apply_ignores(&resolve_input, &body.ignore, &p_before.exclude, &mut issues);
    let resolved_adds = resolve_apply_adds(&resolve_input, body, &mut issues);
    let (prospective, model_after_remove) = build_prospective_apply(
        &ProspectiveApplyInput {
            before: &before,
            body,
            remove_ids: &remove_ids,
            resolved_adds: &resolved_adds,
            md: md.as_deref(),
            lists,
        },
        p_before,
        &mut issues,
    );
    validate_prospective_capacity(
        &CapacityCheck {
            before: &before,
            model_after_remove: &model_after_remove,
            prospective: &prospective,
            resolved_adds: &resolved_adds,
            md: md.as_deref(),
            listing: listing.as_ref(),
            file_formats: &file_formats,
        },
        &mut issues,
    );
    if !issues.is_empty() {
        return Err(crate::error::CoreError::Validation(issues));
    }

    let opts = crate::config::store::SaveOpts::default();
    let delete_opts = crate::config::store::SaveOpts { batch: true, ..opts };
    let mut del_warnings = Vec::new();
    let mut del_set_off = Vec::new();
    for fid in &remove_ids {
        let del_out = crate::config::store::apply_selected(
            tx,
            ctx.now,
            EntityKind::Feed,
            crate::config::Op::Delete(fid.clone()),
            ctx.actor,
            delete_opts,
            ctx.modules,
        )?;
        del_warnings.extend(del_out.warnings);
        del_set_off.extend(del_out.set_off);
    }
    if !remove_ids.is_empty() {
        let deleted = crate::config::store::load_selected(tx, None, ctx.modules)
            .map_err(crate::error::CoreError::Other)?;
        crate::config::change::journal_batch(tx, ctx.now, ctx.actor, &before, &deleted, ctx.pid)
            .map_err(crate::error::CoreError::Other)?;
    }
    for item in &resolved_adds {
        if !prospective.remaining_provider_files.contains(&item.file) {
            store::set_provider_file_confirmed(tx, ctx.pid, &item.file, item.format.as_str())
                .map_err(|e| crate::error::CoreError::Other(e.into()))?;
        }
    }

    let p_body = crate::config::feed_live::provider_body(&prospective.p_next)?;
    let mut outcome = crate::config::store::apply_selected(
        tx,
        ctx.now,
        EntityKind::FeedProvider,
        crate::config::Op::Update(ctx.pid.to_owned(), p_body),
        ctx.actor,
        opts,
        ctx.modules,
    )?;
    outcome.warnings.extend(del_warnings);
    outcome.set_off.extend(del_set_off);

    let bundles_updated = attach_apply_bundles_tx(tx, ctx, &resolved_adds, &mut outcome)?;
    let mut after =
        crate::config::store::load_selected(tx, None, ctx.modules).map_err(crate::error::CoreError::Other)?;
    // A feed that takes the id of one this request removes is another feed: what was accepted for
    // the old one says nothing about it.
    super::attach::check(tx, &model_after_remove, &after, ctx.accept_subdomains)?;
    if after.count(EntityKind::Feed) < before.count(EntityKind::Feed) {
        let retried =
            super::select::retry_capacity_in(tx, ctx.now, &mut after, before.count(EntityKind::Feed))
                .map_err(crate::error::CoreError::Other)?;
        for feed in retried {
            outcome
                .set_off
                .push(crate::config::store::SetOff::FeedSource(feed.clone()));
            outcome
                .set_off
                .push(crate::config::store::SetOff::FeedEpoch(feed));
        }
    }
    outcome.models = Some(std::sync::Arc::new((before, after)));
    let added = outcome.feeds_added.clone();
    Ok(ApplyFilesResult {
        added,
        removed: remove_ids,
        ignored: prospective.ignored,
        unignored: prospective.unignored,
        bundles_updated,
        outcome,
    })
}

async fn apply_provider_files(
    State(s): State<SharedState>,
    peer: Option<axum::Extension<PeerAddr>>,
    ApiPath(id): ApiPath<String>,
    ApiJson(body): ApiJson<ApplyFilesRequest>,
) -> ApiResult<Json<ApplyFilesResult>> {
    let accept_subdomains = super::attach::Accept::parse(body.accept_subdomains.as_deref())?;
    let src = authoritative_provider_source(&s, &id).await?;
    let initial_source_gen = src.source_gen;
    check_source_version(body.source_version.as_deref(), initial_source_gen)?;
    let actor = actor(peer);
    probe_missing_apply_formats(&s, &id, &src, &body).await?;

    let modules = s.config.modules.clone();
    let clock = s.clock.clone();
    let pid = id.clone();
    let mut result = s
        .config
        .change(move |tx| {
            let ctx = ApplyTxContext {
                now: clock.now(),
                pid: &pid,
                actor: &actor,
                modules: &modules,
                initial_source_gen,
                accept_subdomains,
            };
            apply_provider_files_tx(tx, &ctx, &body)
        })
        .await?;

    result.outcome = crate::edges::effects::fill(&s, result.outcome).await;
    Ok(Json(result))
}

/// Query params for `GET /feed-summaries` and `GET /feeds/{id}/summaries`.
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
pub struct FeedSummariesQuery {
    /// Optional feed id filter (for `GET /feed-summaries`).
    pub feed_id: Option<String>,
    /// Inclusive start day (`YYYY-MM-DD`).
    pub from: Option<String>,
    /// Inclusive end day (`YYYY-MM-DD`).
    pub to: Option<String>,
}

async fn list_feed_summaries(
    State(s): State<SharedState>,
    ApiQuery(q): ApiQuery<FeedSummariesQuery>,
) -> ApiResult<Json<Vec<store::FeedDailySummary>>> {
    let rows =
        s.db.read(move |c| {
            Ok::<_, anyhow::Error>(store::query_daily_summaries(
                c,
                q.feed_id.as_deref(),
                q.from.as_deref(),
                q.to.as_deref(),
            )?)
        })
        .await?;
    Ok(Json(rows))
}

async fn get_feed_summaries(
    State(s): State<SharedState>,
    ApiPath(id): ApiPath<String>,
    ApiQuery(q): ApiQuery<FeedSummariesQuery>,
) -> ApiResult<Json<Vec<store::FeedDailySummary>>> {
    def_of(&s, &id).await?;
    let rows =
        s.db.read(move |c| {
            Ok::<_, anyhow::Error>(store::query_daily_summaries(
                c,
                Some(&id),
                q.from.as_deref(),
                q.to.as_deref(),
            )?)
        })
        .await?;
    Ok(Json(rows))
}

/// One provider check.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct ProviderCheckView {
    pub id: i64,
    pub t: String,
    /// `trigger`, `sqs`, `backstop`, `check_now`, `first`, `edit`.
    pub cause: String,
    pub duration_ms: Option<i64>,
    pub ok: bool,
    pub error: Option<String>,
    /// Why an archive was refused, when `error` reports an archive refusal.
    pub archive_refusal: Option<ArchiveRefusal>,
}

async fn provider_checks(
    State(s): State<SharedState>,
    ApiPath(id): ApiPath<String>,
    ApiQuery(q): ApiQuery<RangedPageQuery>,
) -> ApiResult<Json<RangedPage<ProviderCheckView>>> {
    provider_of(&s, &id).await?;
    let page = q.page();
    let before = cursor_i64(&page)?;
    let lim = limit(&page)?;
    let range = q.range.parse(false, s.clock.now())?;
    let (from, to) = bounds(range);
    let (mut items, oldest) =
        s.db.read(move |c| {
            let mut st = c.prepare(
                "SELECT id, t, cause, duration_ms, ok, error FROM feed_provider_checks
                 WHERE provider_id = ?1 AND id < ?2 AND (?4 IS NULL OR t >= ?4) AND (?5 IS NULL OR t < ?5)
                 ORDER BY id DESC LIMIT ?3",
            )?;
            let oldest: Option<String> = c.query_row(
                "SELECT min(t) FROM feed_provider_checks WHERE provider_id = ?1",
                [&id],
                |r| r.get(0),
            )?;
            let v = st
                .query_map(params![id, before, lim + 1, from, to], |r| {
                    let error: Option<String> = r.get(5)?;
                    Ok(ProviderCheckView {
                        id: r.get(0)?,
                        t: r.get(1)?,
                        cause: r.get(2)?,
                        duration_ms: r.get(3)?,
                        ok: r.get::<_, i64>(4)? != 0,
                        archive_refusal: error.as_deref().and_then(ArchiveRefusal::of_error),
                        error,
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok::<_, anyhow::Error>((v, oldest))
        })
        .await?;
    let next = page_end(&mut items, lim, |r| r.id);
    Ok(Json(RangedPage {
        items,
        next_cursor: next,
        range: range.map(|r| ranged(r, oldest.as_deref())),
    }))
}

/// The backtest's `days`: 1 to 60 (feed check history is kept 60 days, README §2), default 7.
pub const BACKTEST_DAYS: std::ops::RangeInclusive<i64> = 1..=60;
/// The backtest's `k`: 0.1 to 50.
pub const BACKTEST_K: std::ops::RangeInclusive<f64> = 0.1..=50.0;

/// `?days=&k=` on the backtest; a value out of range is refused (`400`), as every `limit` is.
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
pub struct BacktestQuery {
    /// How far back in days (1–60, default 7; else 400).
    #[schemars(range(min = *BACKTEST_DAYS.start(), max = *BACKTEST_DAYS.end()))]
    pub days: Option<i64>,
    /// One k, 0.1–50 (default: 1, 2, 3 and 5; else 400).
    #[schemars(range(min = *BACKTEST_K.start(), max = *BACKTEST_K.end()))]
    pub k: Option<f64>,
}

/// `GET feed-providers/{id}/backtest`: replays the provider's recorded history through the
/// learner with simulated checks (feed-scheduling.md §6).
async fn backtest(
    State(s): State<SharedState>,
    ApiPath(id): ApiPath<String>,
    ApiQuery(q): ApiQuery<BacktestQuery>,
) -> ApiResult<Json<Vec<super::schedule::learner::SimResult>>> {
    let p = provider_of(&s, &id).await?;
    if let Some(k) = q.k
        && !BACKTEST_K.contains(&k)
    {
        return Err(ApiError::bad_request("k: 0.1 to 50"));
    }
    let days = q.days.unwrap_or(7);
    if !BACKTEST_DAYS.contains(&days) {
        return Err(ApiError::bad_request("days: 1 to 60"));
    }
    let r = super::check::backtest(&s, &p, days, q.k).await?;
    Ok(Json(r))
}

/// A new feed awaiting review (an open `feed_added`).
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct ReviewItem {
    pub feed: String,
    pub name: String,
    pub provider: Option<String>,
    pub file: Option<String>,
    pub alert: i64,
    pub since: String,
}

async fn review_queue(State(s): State<SharedState>) -> ApiResult<Json<Vec<ReviewItem>>> {
    let v = s
        .db
        .read(|c| {
            let mut st = c.prepare(
                "SELECT a.feed_id, f.name, f.provider_id, f.file, a.id, a.first_seen FROM alerts a JOIN feeds f ON f.id = a.feed_id
                 WHERE a.kind = 'feed_added' AND a.state = 'open' ORDER BY a.first_seen, a.id LIMIT ?1",
            )?;
            // One open `feed_added` per existing feed, so the feed limit holds them all.
            let max = crate::config::validate::max_entities(crate::config::EntityKind::Feed);
            let v = st
                .query_map([max], |r| {
                    Ok(ReviewItem {
                        feed: r.get(0)?,
                        name: r.get(1)?,
                        provider: r.get(2)?,
                        file: r.get(3)?,
                        alert: r.get(4)?,
                        since: r.get(5)?,
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok::<_, anyhow::Error>(v)
        })
        .await?;
    Ok(Json(v))
}

/// Adding a feed by URL.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
pub struct AddUrl {
    pub url: String,
    /// The id of a provider to create when none fits (default: from the URL).
    #[serde(default)]
    pub provider: Option<String>,
    /// Its name (default: the id).
    #[serde(default)]
    pub name: Option<String>,
    /// The feed's settings. Without a `format` it is detected from the file, and the feed is added
    /// by the provider's first check that finds one.
    #[serde(default)]
    pub feed: Option<Value>,
}

/// What adding by URL did.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct AddedUrl {
    pub provider: String,
    /// A new provider was created for the URL.
    pub created_provider: bool,
    /// The file added to the provider's `files` (an http provider's one file, `response`).
    pub file: String,
    /// The feed reading it (an existing one when the URL had a feed already); null until the
    /// file's format is detected.
    pub feed: Option<String>,
    /// The URL had its feed already: nothing changed.
    #[serde(default)]
    pub existing: bool,
    /// What the UI says about the mapping (jsDelivr's cache).
    pub notice: Option<String>,
    pub outcome: crate::config::Outcome,
}

/// The outcome of adding a URL whose feed exists: nothing changed, the provider as it is, masked
/// as every entity the UI API returns (an older release's literal credential).
fn unchanged_provider(p: &FeedProviderDef) -> crate::config::Outcome {
    crate::config::Outcome {
        id: p.id.clone(),
        entity: serde_json::to_value(p)
            .ok()
            .map(|v| crate::config::store::for_ui(crate::config::EntityKind::FeedProvider, v)),
        warnings: vec![],
        feeds_added: vec![],
        effects: Some(crate::config::store::Effects {
            none: true,
            ..Default::default()
        }),
        revision: None,
        models: None,
        set_off: vec![],
        grant_edges: vec![],
    }
}

async fn add_by_url(
    State(s): State<SharedState>,
    peer: Option<axum::Extension<PeerAddr>>,
    crate::web::error::ApiJson(body): crate::web::error::ApiJson<AddUrl>,
) -> ApiResult<Json<AddedUrl>> {
    let actor = actor(peer);
    let template = body.feed.clone().unwrap_or_else(|| serde_json::json!({}));
    // A user name or password can't be carried over: refused, not dropped (README §2 Secrets:
    // credentials go in a header with a secret).
    if url::Url::parse(body.url.trim()).is_ok_and(|u| picket_provider_sdk::download::http::has_user_info(&u))
    {
        return Err(ApiError::unprocessable(
            "the URL can't hold a user name or password; use a header with a secret",
        ));
    }
    // github forms first; then any https URL as http (providers.md §3).
    match crate::modules::download::github::parse_url(&body.url) {
        Ok(url) => Ok(Json(github_url::add(&s, url, body, template, actor).await?)),
        Err(gh_err) => {
            let url = url::Url::parse(&body.url)
                .ok()
                .filter(|u| u.scheme() == "https" && u.host_str().is_some())
                .ok_or_else(|| ApiError::unprocessable(format!("the URL isn't a feed URL: {gh_err}")))?;
            if url.host_str().is_some_and(|h| {
                let h = h.to_ascii_lowercase();
                h == "raw.githubusercontent.com" || h == "cdn.jsdelivr.net" || h == "github.com"
            }) {
                return Err(ApiError::unprocessable(gh_err));
            }
            // providers.md §3: an http provider is one URL. The one whose url is this URL
            // (scheme and host lowercase, no default port, otherwise exact, the query too), else
            // a new one; its one feed takes the provider's id (feeds.md §1).
            use crate::modules::download::http;
            let url = http::check_feed_url(url.as_str()).map_err(|e| {
                ApiError::unprocessable(format!(
                    "{e}: give the list's https:// URL, without user info or a #fragment"
                ))
            })?;
            let key = picket_provider_sdk::download::http::url_key(&url);
            let same_url = |p: &FeedProviderDef| {
                p.module == "http"
                    && p.config
                        .get("url")
                        .and_then(Value::as_str)
                        .and_then(|u| url::Url::parse(u).ok())
                        .is_some_and(|u| picket_provider_sdk::download::http::url_key(&u) == key)
            };
            let feed_of = |m: &crate::config::Model, pid: &str| {
                m.feeds
                    .values()
                    .find(|f| f.provider.as_deref() == Some(pid) && f.file.as_deref() == Some(http::FILE))
                    .map(|f| f.id.clone())
            };
            let (model, _, _) = super::feed_config(&s).await?;
            let existing = model.feed_providers.values().find(|p| same_url(p)).cloned();
            let had_feed = existing
                .as_ref()
                .is_some_and(|p| feed_of(&model, &p.id).is_some());
            let (pid, created, outcome) = match existing {
                // Its feed is there: returned as it is (no duplicate), nothing changed.
                Some(p) if feed_of(&model, &p.id).is_some() => {
                    let outcome = unchanged_provider(&p);
                    (p.id, false, outcome)
                }
                // Its feed was deleted: added again.
                Some(p) => {
                    let outcome = add_file_to(&s, &p.id, http::FILE, Some(template), None, actor).await?;
                    (p.id, false, outcome)
                }
                None => {
                    let (base_id, readable) = super::select::http_identity(&url);
                    let taken = |c: &str| {
                        c == crate::config::validate::NEW_ID
                            || model.feed_providers.contains_key(c)
                            || model.feeds.contains_key(c)
                    };
                    let id = body
                        .provider
                        .clone()
                        .unwrap_or_else(|| super::select::unique_id(&base_id, &taken));
                    let p = FeedProviderDef {
                        id: id.clone(),
                        name: body.name.clone().unwrap_or(readable),
                        module: "http".into(),
                        config: serde_json::json!({ "url": key }),
                        files: vec![crate::config::model::FileSelect::new(
                            http::FILE.into(),
                            Some(template),
                        )],
                        // It sets its URL; everything else follows the defaults (#70).
                        stored: Some(serde_json::json!({"config": { "url": key }})),
                        ..Default::default()
                    };
                    let v = crate::config::feed_live::provider_body(&p)?;
                    let outcome = s
                        .config
                        .apply(
                            crate::config::EntityKind::FeedProvider,
                            crate::config::Op::Create(v),
                            actor,
                            None,
                        )
                        .await?;
                    (id, true, crate::edges::effects::fill(&s, outcome).await)
                }
            };
            let now = s.config.model_of(crate::config::EntityKind::Feed).await?;
            Ok(Json(AddedUrl {
                feed: feed_of(&now, &pid),
                provider: pid,
                created_provider: created,
                existing: had_feed,
                file: http::FILE.into(),
                notice: None,
                outcome,
            }))
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Export and import (feeds.md §4, api.md §7)

/// `?as=file` on the export.
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
pub struct ExportQuery {
    /// file: the file export (json or left out: the JSON export).
    #[serde(rename = "as")]
    #[schemars(extend("enum" = ["file", "json"]))]
    pub as_: Option<String>,
}

async fn export(
    State(s): State<SharedState>,
    ApiPath(id): ApiPath<String>,
    ApiQuery(q): ApiQuery<ExportQuery>,
) -> ApiResult<Response> {
    let def = def_of(&s, &id).await?;
    let as_file = match q.as_.as_deref() {
        None | Some("json") => false,
        Some("file") => true,
        Some(_) => return Err(ApiError::bad_request("as is file or json")),
    };
    let slot = s.feeds.upload_slot().ok_or_else(|| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "busy",
            "too many exports and uploads are in progress; try again later",
        )
    })?;
    let e = super::transfer::export(&s, &def, as_file, slot).await?;
    Ok((
        [
            (axum::http::header::CONTENT_TYPE, e.content_type.to_string()),
            (
                axum::http::header::CONTENT_DISPOSITION,
                super::transfer::disposition(&e.filename),
            ),
        ],
        e.body,
    )
        .into_response())
}

async fn export_size(
    State(s): State<SharedState>,
    ApiPath(id): ApiPath<String>,
) -> ApiResult<Json<super::transfer::ExportSize>> {
    def_of(&s, &id).await?;
    Ok(Json(super::transfer::export_size(&s, &id).await?))
}

/// The feed settings an import's query may name (feeds.md §4, api.md §7): the admin's picks
/// for a plain list file; an export's own settings win, and one that differs is `422`.
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
pub struct ImportSettingsQuery {
    /// A plain list file's format (default adblock). Another than an export's, or than the
    /// feed's when importing into one: 422 (field format).
    pub format: Option<crate::config::model::FeedFormat>,
    /// The format_options.domains_as of a plain, adblock or hosts list (exact or subdomains).
    /// Another than an export's, or than the feed's: 422 (field format_options).
    pub domains_as: Option<crate::config::model::DomainsAs>,
    /// The format_options.bare_ips of a plain or adblock list (keep or ignore). Another than an
    /// export's, or than the feed's: 422 (field format_options).
    pub bare_ips: Option<crate::config::model::BareIps>,
    /// The format_options.literal_punycode of a plain, adblock or hosts list. Another than an
    /// export's, or than the feed's: 422 (field format_options).
    #[serde(default, deserialize_with = "query_bool")]
    pub literal_punycode: Option<bool>,
    /// The format_options.all_as_dns of an adblock list. Another than an export's, or than the
    /// feed's: 422 (field format_options).
    #[serde(default, deserialize_with = "query_bool")]
    pub all_as_dns: Option<bool>,
    /// The format_options.important_all_as_dns of an adblock list. Another than an export's, or than
    /// the feed's: 422 (field format_options).
    #[serde(default, deserialize_with = "query_bool")]
    pub important_all_as_dns: Option<bool>,
    /// Apply IDNA2008 validation to the feed’s literal hostnames.
    #[serde(default, deserialize_with = "query_bool")]
    pub strict_hostnames: Option<bool>,
    /// The feed's category. Another than an export's, or than the feed's: 422 (field
    /// category).
    pub category: Option<crate::config::model::Category>,
    /// rule_policy.redirects, drop or keep (a manual feed's default: keep). Another than an
    /// export's, or than the feed's as it applies: 422 (field rule_policy).
    pub redirects: Option<crate::config::model::PolicyOption>,
    /// rule_policy.client_rules, drop or keep (a manual feed's default: keep). Another than an
    /// export's, or than the feed's as it applies: 422 (field rule_policy).
    pub client_rules: Option<crate::config::model::PolicyOption>,
    /// rule_policy.browser_changes, drop or keep (default keep). Another than an export's, or
    /// than the feed's as it applies: 422 (field rule_policy).
    pub browser_changes: Option<crate::config::model::PolicyOption>,
}

// serde(flatten) passes URL query values through as text.
pub(crate) fn query_bool<'de, D: serde::Deserializer<'de>>(value: D) -> Result<Option<bool>, D::Error> {
    String::deserialize(value)?
        .parse::<bool>()
        .map(Some)
        .map_err(serde::de::Error::custom)
}

impl ImportSettingsQuery {
    fn settings(self) -> super::transfer::QuerySettings {
        super::transfer::QuerySettings {
            format: self.format,
            domains_as: self.domains_as,
            bare_ips: self.bare_ips,
            literal_punycode: self.literal_punycode,
            all_as_dns: self.all_as_dns,
            important_all_as_dns: self.important_all_as_dns,
            strict_hostnames: self.strict_hostnames,
            category: self.category,
            redirects: self.redirects,
            client_rules: self.client_rules,
            browser_changes: self.browser_changes,
        }
    }
}

/// `POST feeds/import?id=&name=…`: a new manual feed from an export or a plain list file.
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
pub struct ImportNewQuery {
    /// The new feed's id (default: the export's).
    #[schemars(length(max = crate::config::validate::MAX_SLUG))]
    pub id: Option<String>,
    /// Its name (default: the export's).
    #[schemars(length(max = crate::config::validate::MAX_NAME))]
    pub name: Option<String>,
    #[serde(flatten)]
    pub settings: ImportSettingsQuery,
    #[serde(flatten)]
    #[schemars(skip)]
    pub no_others: crate::web::error::NoOtherNames,
}

/// What an import body is, by its media type alone (a MISP list is JSON text, but a file).
fn import_body(h: &HeaderMap) -> Result<super::transfer::ImportBody, ApiError> {
    match media::of(h) {
        Some(Media::Json) => Ok(super::transfer::ImportBody::Export),
        Some(Media::File) => Ok(super::transfer::ImportBody::File),
        None => Err(media::unsupported(
            "a feed export as JSON (Content-Type: application/json), or a file as it is (text/plain or application/octet-stream)",
        )),
    }
}

async fn import_new(
    State(s): State<SharedState>,
    peer: Option<axum::Extension<PeerAddr>>,
    ApiQuery(q): ApiQuery<ImportNewQuery>,
    headers: HeaderMap,
    body: axum::body::Body,
) -> ApiResult<Response> {
    let kind = import_body(&headers)?;
    let r = super::transfer::import(
        &s,
        super::transfer::Target::NewManual {
            // An empty one (`?id=`) is one left out.
            id: q.id.filter(|id| !id.is_empty()),
            name: q.name,
            settings: q.settings.settings(),
        },
        kind,
        body,
        encoding(&headers).as_deref(),
        actor(peer),
    )
    .await
    .map_err(import_error)?;
    Ok((StatusCode::CREATED, Json(r)).into_response())
}

/// `POST feeds/{id}/import?mode=replace|merge&base_version=…`.
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
pub struct ImportQuery {
    /// replace or merge (default merge; a provider feed: merge only).
    #[schemars(extend("enum" = ["replace", "merge"]))]
    pub mode: Option<String>,
    /// The manual feed's file version the import was made against.
    pub base_version: Option<String>,
    /// Each setting named must be the feed's own (`422` naming the field otherwise).
    #[serde(flatten)]
    pub settings: ImportSettingsQuery,
    #[serde(flatten)]
    #[schemars(skip)]
    pub no_others: crate::web::error::NoOtherNames,
}

async fn import_into(
    State(s): State<SharedState>,
    peer: Option<axum::Extension<PeerAddr>>,
    ApiPath(id): ApiPath<String>,
    ApiQuery(q): ApiQuery<ImportQuery>,
    headers: HeaderMap,
    body: axum::body::Body,
) -> ApiResult<Json<super::transfer::Imported>> {
    let kind = import_body(&headers)?;
    let replace = match q.mode.as_deref() {
        Some("replace") => true,
        Some("merge") | None => false,
        Some(_) => return Err(ApiError::bad_request("mode is replace or merge")),
    };
    super::transfer::import(
        &s,
        super::transfer::Target::Existing {
            feed: id,
            replace,
            base_version: q.base_version,
            settings: q.settings.settings(),
        },
        kind,
        body,
        encoding(&headers).as_deref(),
        actor(peer),
    )
    .await
    .map(Json)
    .map_err(import_error)
}

/// An import refused: as a save's, with a taken id a `409`.
fn import_error(e: manual::SaveError) -> ApiError {
    match e {
        manual::SaveError::Conflict { current } if current.starts_with("feed ") => {
            ApiError::new(StatusCode::CONFLICT, "conflict", current)
        }
        e => save_error(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// [`key_page`]'s cursor names the last key after a marker: a page ending at the empty key
    /// continues past it; a cursor given before the marker still reads as its key.
    #[tokio::test]
    async fn key_pages_past_an_empty_key() {
        let entries: std::collections::BTreeMap<String, u8> =
            [(String::new(), 0), ("a.txt".into(), 1), ("b".into(), 2)].into();
        let page = |cursor: Option<String>| {
            let entries = &entries;
            async move {
                let q = PageQuery {
                    cursor,
                    limit: Some(1),
                };
                key_page(entries, &KeyPage::of(&q).unwrap(), |v| std::future::ready(Ok(*v)))
                    .await
                    .unwrap()
            }
        };
        let p1 = page(None).await;
        assert_eq!(p1.items, [0]);
        let c1 = p1.next_cursor.unwrap();
        assert_ne!(c1, "", "differs from no cursor");
        let p2 = page(Some(c1)).await;
        assert_eq!(p2.items, [1]);
        let p3 = page(p2.next_cursor).await;
        assert_eq!((p3.items, p3.next_cursor), (vec![2], None));
        let old = page(Some(encode_cursor("a.txt"))).await;
        assert_eq!(old.items, [2], "a cursor without the marker is the key");
        assert!(cursor_key("!!").is_err());
    }

    #[test]
    fn utf8_chunks_and_escaping() {
        let (s, rest) = utf8_lossy_prefix("aé".as_bytes().split_at(2).0);
        assert_eq!(s, "a");
        assert_eq!(rest, vec![0xc3]);
        let (s, rest) = utf8_lossy_prefix(b"a\xffb");
        assert_eq!(s, "a\u{fffd}b");
        assert!(rest.is_empty());
        assert_eq!(escape_json("a\"b\\c\nd\u{1}"), "a\\\"b\\\\c\\nd\\u0001");
    }

    #[test]
    fn a_feeds_hits_are_its_own_series_only() {
        // core.md §6 `feed_hits{feed, role}`: a feed's 24 h hits sum its own two series within
        // the window, never another feed's (one whose id it starts with included), nor another
        // series carrying its label.
        let d = tempfile::tempdir().unwrap();
        let opts = crate::db::DbOptions::metrics(d.path());
        crate::db::schema::create_fresh(&opts, &crate::db::schema::METRICS).unwrap();
        let c = crate::db::open_connection(&opts, 1024).unwrap();
        let since = 1_000_000;
        let series = |name: &str, feed: &str, role: &str, points: &[(i64, f64)]| {
            let l = crate::metrics::labels("", &[("feed", feed), ("role", role)]);
            c.execute(
                "INSERT INTO series(name, labels_json) VALUES (?1, ?2)",
                rusqlite::params![name, serde_json::to_string(&l).unwrap()],
            )
            .unwrap();
            let id = c.last_insert_rowid();
            for (ts, v) in points {
                c.execute(
                    "INSERT INTO points(series_id, ts, value) VALUES (?1, ?2, ?3)",
                    rusqlite::params![id, ts, v],
                )
                .unwrap();
            }
        };
        series(
            "feed_hits",
            "a\"b",
            "decisive",
            &[(since - 1, 7.0), (since, 1.0), (since + 5, 2.0)],
        );
        series("feed_hits", "a\"b", "also_matched", &[(since + 1, 1.0)]);
        series("feed_hits", "a", "decisive", &[(since + 1, 5.0)]);
        series("trial_would_block", "a\"b", "decisive", &[(since + 1, 9.0)]);
        let h = hits_in(&c, "a\"b", since).unwrap();
        assert_eq!((h.decisive, h.also_matched), (3.0, 1.0));
        let h = hits_in(&c, "a", since).unwrap();
        assert_eq!((h.decisive, h.also_matched), (5.0, 0.0));
        let h = hits_in(&c, "none", since).unwrap();
        assert_eq!((h.decisive, h.also_matched), (0.0, 0.0));
    }

    /// The export's JSON answer is a feed export or a MISP file export, each branch requiring its
    /// own fields; the imports still read `FeedExport` alone.
    #[test]
    fn export_response_describes_both_json_shapes() {
        let d = crate::web::openapi::document();
        let op =
            |path: &str, method: &str| &d["paths"][format!("{}{path}", crate::web::openapi::PREFIX)][method];
        let json = |at: &serde_json::Value| at["content"]["application/json"]["schema"].clone();
        let export = json(&op("/feeds/{id}/export", "get")["responses"]["200"]);
        let branches = export["oneOf"].as_array().expect("oneOf");
        assert_eq!(branches.len(), 2, "{export}");
        assert_eq!(branches[0]["allOf"][0]["$ref"], "#/components/schemas/FeedExport");
        assert_eq!(
            branches[0]["allOf"][1]["required"],
            serde_json::json!(["picket_feed_export"])
        );
        assert_eq!(branches[1]["$ref"], "#/components/schemas/MispFeedExport");
        let misp = &d["components"]["schemas"]["MispFeedExport"];
        for f in ["name", "type", "picket_feed", "list", "picket_first_seen"] {
            assert!(misp["properties"][f].is_object(), "{f}");
            assert!(
                misp["required"]
                    .as_array()
                    .unwrap()
                    .contains(&serde_json::json!(f)),
                "{f}"
            );
        }
        let feed_export = serde_json::json!({"$ref": "#/components/schemas/FeedExport"});
        assert_eq!(json(&op("/feeds/import", "post")["requestBody"]), feed_export);
        assert_eq!(
            json(&op("/feeds/{id}/import", "post")["requestBody"]),
            feed_export
        );
        assert!(d["components"]["schemas"]["FeedExport"].get("required").is_none());
    }
}
