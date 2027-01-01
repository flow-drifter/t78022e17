//! A provider's discoveries (UI needs A-8, A-41): the feeds core made for selected files that
//! wait for a review, the review itself, and the selected files that got no feed and why.
//!
//! - **Pending:** a provider feed that is on, in no bundle, and not kept (`feed_state.
//!   review_action` is not `keep`). Stored per feed, never read from alert rows. A feed reviewed
//!   another way (turned off, added to a bundle) that is on and in no bundle again is pending
//!   once more, `reopened`. Today's `feed_added` alerts stay as they are (decision record 0070);
//!   a kept feed's is resolved with the review.
//! - **Review** (`POST …/discoveries/review`): one action for a list of the provider's feeds,
//!   applied to each feed on its own (one configuration write per feed: an outcome per feed, so
//!   one refusal doesn't undo the others): `keep` (stays on and in no bundle, no longer waits),
//!   `disable`, `delete` (core adds its file to the provider's `exclude`) or `add_to_bundle`. A feed
//!   that would let the subdomains of its names through in that bundle is refused until the request
//!   accepts it for that feed ([`super::attach`]).
//! - **No feed:** a selected file without a feed is `provider_cap` when the provider's last
//!   selection skipped it past `feeds.max_per_provider` (`feed_provider_state.skipped_json`, the
//!   whole list), else `install_limit` when that selection skipped files for lack of room (every
//!   selected file is considered in one pass, so a selected file without a feed that the cap
//!   didn't skip was skipped for room), else `pending` (core hasn't applied the selection since
//!   the file was selected).

use std::collections::{BTreeMap, BTreeSet};

use axum::Json;
use axum::extract::State;
use rusqlite::{OptionalExtension, params};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::attach::Accept;
use super::select::{CapacitySkipped, FilesView};
use crate::alerts::Changes as AlertChanges;
use crate::config::model::{BundleFeed, EntityKind, FeedProviderDef, Model};
use crate::config::{Actor, Op, SaveOpts};
use crate::error::CoreError;
use crate::state::SharedState;
use crate::web::error::{ApiError, ApiJson, ApiPath, ApiQuery, ApiResult};
use crate::web::openapi::{Op as RouteOp, Routes};

/// Most feeds one review names.
pub const MAX_REVIEW: usize = 256;

/// What a provider's last selection left without a feed, as stored.
#[derive(Clone, Debug, Default)]
pub struct SkipState {
    /// Skipped past `feeds.max_per_provider`: the whole list.
    pub provider_cap: BTreeSet<String>,
    /// Skipped for lack of room: how many, and a sample.
    pub install_limit: CapacitySkipped,
}

impl SkipState {
    /// Why a selected file has no feed (module docs); none for a file that has one or isn't
    /// selected.
    pub fn no_feed(&self, selected: bool, feed: Option<&str>, file: &str) -> Option<&'static str> {
        if !selected || feed.is_some() {
            return None;
        }
        Some(if self.provider_cap.contains(file) {
            "provider_cap"
        } else if self.install_limit.count > 0 {
            "install_limit"
        } else {
            "pending"
        })
    }
}

/// The stored skip state of `provider`.
pub fn skip_state(c: &rusqlite::Connection, provider: &str) -> rusqlite::Result<SkipState> {
    let row: Option<(Option<String>, Option<String>)> = c
        .query_row(
            "SELECT skipped_json, capacity_skipped_json FROM feed_provider_state WHERE provider_id = ?1",
            [provider],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let (cap, room) = row.unwrap_or_default();
    Ok(SkipState {
        provider_cap: cap
            .and_then(|s| serde_json::from_str::<Vec<String>>(&s).ok())
            .unwrap_or_default()
            .into_iter()
            .collect(),
        install_limit: room
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default(),
    })
}

/// Counts of the selected files without a feed, by reason.
#[derive(Clone, Debug, Default, Serialize, JsonSchema)]
pub struct SkippedCounts {
    pub provider_cap: u64,
    pub install_limit: u64,
    pub pending: u64,
    /// `feeds.max_per_provider`.
    pub cap: u32,
    /// The installation's feed limit.
    pub limit: u64,
}

/// A selected file without a feed.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct SkippedFile {
    pub file: String,
    /// `provider_cap`, `install_limit` or `pending`.
    pub reason: String,
}

/// The selected files of `p` without a feed, in path order, each with why.
pub fn skipped_files(
    model: &Model,
    p: &FeedProviderDef,
    listing: Option<crate::modules::download::Listing>,
    st: &SkipState,
) -> Vec<SkippedFile> {
    let view = FilesView::new(model, p, listing);
    view.list("", false)
        .into_iter()
        .filter_map(|e| match e {
            super::select::Entry::File(path) => {
                let (selected, feed) = view.row(path);
                st.no_feed(selected, feed.as_deref(), path).map(|r| SkippedFile {
                    file: path.to_string(),
                    reason: r.into(),
                })
            }
            super::select::Entry::Prefix { .. } => None,
        })
        .collect()
}

fn counts(model: &Model, files: &[SkippedFile]) -> SkippedCounts {
    let n = |r: &str| files.iter().filter(|f| f.reason == r).count() as u64;
    SkippedCounts {
        provider_cap: n("provider_cap"),
        install_limit: n("install_limit"),
        pending: n("pending"),
        cap: model.settings.feeds.max_per_provider,
        limit: crate::config::validate::max_entities(EntityKind::Feed) as u64,
    }
}

/// The model, the provider and its skipped files.
async fn load(s: &SharedState, id: &str) -> ApiResult<(Model, FeedProviderDef, Vec<SkippedFile>)> {
    // The settings, feeds and feed providers (what a listing reads).
    let model = s.config.model_of(EntityKind::Feed).await?;
    let p = model
        .feed_providers
        .get(id)
        .cloned()
        .ok_or_else(|| ApiError::not_found(format!("no feed provider {id:?}")))?;
    let i = id.to_string();
    let (listing, st) = s
        .db
        .read(move |c| Ok::<_, anyhow::Error>((super::select::stored_listing(c, &i)?, skip_state(c, &i)?)))
        .await?;
    let files = skipped_files(&model, &p, listing, &st);
    Ok((model, p, files))
}

/// The skip counts of `p`, for its status.
pub async fn skipped_counts(s: &SharedState, id: &str) -> ApiResult<SkippedCounts> {
    let (model, _, files) = load(s, id).await?;
    Ok(counts(&model, &files))
}

/// `GET feed-providers/{id}/skipped?cursor&limit`.
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
pub struct SkippedQuery {
    /// The `next_cursor` of the previous page.
    #[schemars(length(min = 1))]
    pub cursor: Option<String>,
    /// Items per page (default 100, 1 to 500; else 400).
    #[schemars(range(min = 1, max = crate::web::api::MAX_LIMIT))]
    pub limit: Option<usize>,
}

/// A page of a provider's selected files without a feed.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct SkippedPage {
    /// In path order.
    pub items: Vec<SkippedFile>,
    pub next_cursor: Option<String>,
    /// Over every such file, exact.
    pub counts: SkippedCounts,
}

async fn skipped(
    State(s): State<SharedState>,
    ApiPath(id): ApiPath<String>,
    ApiQuery(q): ApiQuery<SkippedQuery>,
) -> ApiResult<Json<SkippedPage>> {
    let limit = crate::web::api::limit_param(
        q.limit,
        crate::web::api::DEFAULT_LIMIT,
        crate::web::api::MAX_LIMIT,
    )?;
    let after = match q.cursor.as_deref() {
        None => None,
        Some(c) => Some(
            crate::web::api::decode_cursor(c)
                .and_then(|c| c.strip_prefix('k').map(str::to_string))
                .ok_or_else(|| ApiError::bad_request("cursor: not one this list gave"))?,
        ),
    };
    let (model, _, files) = load(&s, &id).await?;
    let counts = counts(&model, &files);
    let mut items: Vec<SkippedFile> = files
        .into_iter()
        .filter(|f| after.as_deref().is_none_or(|a| f.file.as_str() > a))
        .take(limit + 1)
        .collect();
    let more = items.len() > limit;
    items.truncate(limit);
    Ok(Json(SkippedPage {
        next_cursor: more
            .then(|| {
                items
                    .last()
                    .map(|f| crate::web::api::encode_cursor(&format!("k{}", f.file)))
            })
            .flatten(),
        items,
        counts,
    }))
}

/// A provider feed waiting for a review.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct PendingFeed {
    pub feed: String,
    pub file: Option<String>,
    pub name: String,
    /// When core made it for its file; null for a feed made before core recorded it.
    pub discovered_at: Option<String>,
    /// It was reviewed before (turned off or added to a bundle) and waits again.
    pub reopened: bool,
    /// Its open `feed_added` alert, if any.
    pub alert: Option<i64>,
}

/// `GET feed-providers/{id}/discoveries`.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct Discoveries {
    /// In feed id order.
    pub pending: Vec<PendingFeed>,
    /// The selected files without a feed, by reason (`GET …/skipped` lists them).
    pub skipped: SkippedCounts,
    /// The provider's feeds that don't wait: in a bundle, off, or kept.
    pub reviewed: u64,
}

/// SQL predicate matching feeds awaiting discovery review: enabled, not in any bundle,
/// and not explicitly marked `keep`. Shared by `GET …/discoveries` and `ProviderStatus.pending_review`.
const PENDING_PREDICATE: &str = "f.enabled = 1 \
    AND NOT EXISTS (SELECT 1 FROM bundle_feeds b WHERE b.feed_id = f.id) \
    AND coalesce(s.review_action, '') != 'keep'";

/// Count of a provider's feeds currently awaiting discovery review (including reopened feeds).
pub fn pending_count(c: &rusqlite::Connection, provider: &str) -> rusqlite::Result<u64> {
    let sql = format!(
        "SELECT count(*) FROM feeds f LEFT JOIN feed_state s ON s.feed_id = f.id \
         WHERE f.provider_id = ?1 AND {PENDING_PREDICATE}"
    );
    let n: i64 = c.query_row(&sql, [provider], |r| r.get(0))?;
    Ok(crate::util::nonneg(n))
}

fn pending_rows(c: &rusqlite::Connection, provider: &str) -> rusqlite::Result<(Vec<PendingFeed>, u64)> {
    let sql = format!(
        "SELECT f.id, f.file, f.name, s.discovered_at, s.review_action,
                (SELECT a.id FROM alerts a WHERE a.dedupe_key = 'feed_added:' || f.id AND a.state = 'open'),
                {PENDING_PREDICATE}
         FROM feeds f LEFT JOIN feed_state s ON s.feed_id = f.id
         WHERE f.provider_id = ?1 ORDER BY f.id"
    );
    let mut st = c.prepare(&sql)?;
    let mut pending = Vec::new();
    let mut reviewed = 0u64;
    let rows = st.query_map([provider], |r| {
        Ok((
            PendingFeed {
                feed: r.get(0)?,
                file: r.get(1)?,
                name: r.get(2)?,
                discovered_at: r.get(3)?,
                reopened: r.get::<_, Option<String>>(4)?.is_some(),
                alert: r.get(5)?,
            },
            r.get::<_, bool>(6)?,
        ))
    })?;
    for row in rows {
        let (p, waits) = row?;
        if waits {
            pending.push(p);
        } else {
            reviewed += 1;
        }
    }
    Ok((pending, reviewed))
}

async fn discoveries(
    State(s): State<SharedState>,
    ApiPath(id): ApiPath<String>,
) -> ApiResult<Json<Discoveries>> {
    let (model, _, files) = load(&s, &id).await?;
    let skipped = counts(&model, &files);
    let i = id.clone();
    let (pending, reviewed) =
        s.db.read(move |c| Ok::<_, anyhow::Error>(pending_rows(c, &i)?))
            .await?;
    Ok(Json(Discoveries {
        pending,
        skipped,
        reviewed,
    }))
}

/// `keep`, `disable` or `delete`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PlainAction {
    Keep,
    Disable,
    Delete,
}

/// What a review does: `"keep"`, `"disable"`, `"delete"` or `{"add_to_bundle": "<bundle>"}`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(untagged, deny_unknown_fields)]
pub enum ReviewAction {
    Plain(PlainAction),
    AddToBundle { add_to_bundle: String },
}

/// `POST feed-providers/{id}/discoveries/review`.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReviewBody {
    /// The provider's feeds, 1 to 256.
    pub feeds: Vec<String>,
    pub action: ReviewAction,
    /// Optional `source_version` from the provider's listing or status; refused (`409 source_changed`)
    /// if the provider's source changed since that read.
    #[serde(default)]
    pub source_version: Option<String>,
    /// `add_to_bundle`: the feeds that may let the subdomains of their names through in the bundle,
    /// each with the `accept` of the `subdomains_review` its result had. A feed is refused with that
    /// without it, and again when adding it opens other places.
    #[serde(default)]
    pub accept_subdomains: BTreeMap<String, String>,
}

/// What a review did to one feed.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct ReviewResult {
    pub feed: String,
    pub ok: bool,
    /// Why not, as the write would answer (`not_found`, `validation`, `conflict`, …).
    pub code: Option<String>,
    pub message: Option<String>,
    /// The `details` of that answer, as for `subdomains_review`; null where it has none.
    pub details: Option<Value>,
}

/// One result per feed, in the order each first appears in the request (a repeated id is
/// reviewed once).
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct Reviewed {
    pub results: Vec<ReviewResult>,
}

/// Records the review of `feed`, clears its mark for a `feed_added` still to raise (a feed waiting
/// at an alert cap needs none once reviewed) and, for `keep`, resolves its `feed_added`.
async fn mark(s: &SharedState, feed: &str, action: &'static str) -> anyhow::Result<()> {
    let alerts = s.alerts.clone();
    let clock = s.clock.clone();
    let feed = feed.to_string();
    let ch =
        s.db.write(move |c| {
            let tx = c.transaction()?;
            tx.execute(
                "UPDATE feed_state
                 SET reviewed_at = ?2,
                     review_action = ?3,
                     added_pending = 0
                 WHERE feed_id = ?1",
                params![feed, clock.now_ts(), action],
            )?;
            let mut ch = AlertChanges::default();
            if action == "keep" {
                alerts.resolve_in(
                    &tx,
                    &format!("feed_added:{feed}"),
                    Some(&json!({"by": "feed kept"})),
                    &mut ch,
                )?;
            }
            tx.commit()?;
            alerts.committed(&ch);
            Ok::<_, anyhow::Error>(ch)
        })
        .await?;
    s.alerts.announce(ch);
    Ok(())
}

async fn review_one(
    s: &SharedState,
    provider: &str,
    feed: &str,
    action: &ReviewAction,
    accept_subdomains: Accept,
) -> Result<(), ApiError> {
    let actor = Actor::ui(None);
    let m = s.config.model().await?;
    let f = m
        .feeds
        .get(feed)
        .ok_or_else(|| ApiError::not_found(format!("no feed {feed:?}")))?;
    if f.provider.as_deref() != Some(provider) {
        return Err(ApiError::new(
            axum::http::StatusCode::UNPROCESSABLE_ENTITY,
            "not_this_provider",
            format!("feed {feed:?} isn't one of provider {provider:?}'s feeds"),
        ));
    }
    match action {
        ReviewAction::Plain(PlainAction::Keep) => {
            mark(s, feed, "keep").await?;
        }
        ReviewAction::Plain(PlainAction::Disable) => {
            // Its intent (#70) with `enabled` off, read in the save's own transaction, so what it
            // inherits stays inherited and a change made meanwhile isn't written over.
            let id = feed.to_string();
            s.config
                .apply_from(EntityKind::Feed, actor, Default::default(), move |m| {
                    let f = m
                        .feeds
                        .get(&id)
                        .ok_or_else(|| crate::error::CoreError::NotFound(format!("no feed {id:?}")))?;
                    let mut body = crate::config::feed_live::feed_body(f)?;
                    body["enabled"] = Value::Bool(false);
                    Ok(Op::Update(id, body))
                })
                .await?;
            mark(s, feed, "disable").await?;
        }
        ReviewAction::Plain(PlainAction::Delete) => {
            s.config
                .apply(EntityKind::Feed, Op::Delete(feed.to_string()), actor, None)
                .await?;
        }
        ReviewAction::AddToBundle { add_to_bundle: b } => {
            let bundle_id = b.clone();
            let feed_id = feed.to_string();
            let opts = SaveOpts {
                accept_subdomains,
                ..SaveOpts::default()
            };
            s.config
                .apply_if(EntityKind::Bundle, actor, opts, move |m| {
                    if !m.feeds.contains_key(&feed_id) {
                        return Err(CoreError::NotFound(format!("no feed {feed_id:?}")));
                    }
                    let mut bundle = m
                        .bundles
                        .get(&bundle_id)
                        .cloned()
                        .ok_or_else(|| CoreError::NotFound(format!("no bundle {bundle_id:?}")))?;
                    if bundle.feeds.iter().any(|x| x.feed == feed_id) {
                        return Ok(None);
                    }
                    bundle.feeds.push(BundleFeed {
                        feed: feed_id,
                        rule_types: None,
                        tier: None,
                    });
                    let body = serde_json::to_value(&bundle).map_err(|e| CoreError::Other(e.into()))?;
                    Ok(Some(Op::Update(bundle_id, body)))
                })
                .await?;
            mark(s, feed, "add_to_bundle").await?;
        }
    }
    Ok(())
}

async fn review(
    State(s): State<SharedState>,
    ApiPath(id): ApiPath<String>,
    ApiJson(b): ApiJson<ReviewBody>,
) -> ApiResult<Json<Reviewed>> {
    if b.feeds.is_empty() || b.feeds.len() > MAX_REVIEW {
        return Err(ApiError::bad_request(format!(
            "feeds: 1 to {MAX_REVIEW} feed ids"
        )));
    }
    let accepted = b
        .accept_subdomains
        .iter()
        .map(|(feed, accept)| Accept::parse(Some(accept.as_str())).map(|a| (feed.as_str(), a)))
        .collect::<ApiResult<BTreeMap<_, _>>>()?;
    if !s
        .config
        .model_of(EntityKind::FeedProvider)
        .await?
        .feed_providers
        .contains_key(&id)
    {
        return Err(ApiError::not_found(format!("no feed provider {id:?}")));
    }
    if b.source_version.is_some() {
        let pid = id.clone();
        let current_gen =
            s.db.read(move |c| Ok::<_, anyhow::Error>(super::store::provider_source_gen(c, &pid)?))
                .await?;
        super::api::check_source_version(b.source_version.as_deref(), current_gen)?;
    }
    let mut results = Vec::with_capacity(b.feeds.len());
    let mut seen = BTreeSet::new();
    for feed in b.feeds {
        if !seen.insert(feed.clone()) {
            continue;
        }
        let accept = accepted.get(feed.as_str()).copied().unwrap_or_default();
        let r = review_one(&s, &id, &feed, &b.action, accept).await;
        results.push(match r {
            Ok(()) => ReviewResult {
                feed,
                ok: true,
                code: None,
                message: None,
                details: None,
            },
            Err(e) => ReviewResult {
                feed,
                ok: false,
                code: Some(e.code.to_string()),
                message: Some(e.message),
                details: e.details,
            },
        });
    }
    super::select::resolve_reviewed(&s).await;
    Ok(Json(Reviewed { results }))
}

pub fn routes() -> Routes {
    Routes::new()
        .route(
            RouteOp::get(
                "/feed-providers/{id}/discoveries",
                "getFeedProviderDiscoveries",
                "The provider's feeds that wait for a review (on, in no bundle, not kept), stored per feed, and its selected files without a feed by reason (A-8)",
                "feeds",
            )
            .ok::<Discoveries>(),
            discoveries,
        )
        .route(
            RouteOp::post(
                "/feed-providers/{id}/discoveries/review",
                "reviewFeedProviderDiscoveries",
                "Review some of the provider's feeds: keep, disable, delete or add to a bundle, each feed on its own, with a result per feed (A-8)",
                "feeds",
            )
            .body::<ReviewBody>()
            .ok::<Reviewed>()
            .err(
                "409",
                "`source_changed`: source_version no longer matches the provider's current source; refresh its files and review again.",
            ),
            review,
        )
        .route(
            RouteOp::get(
                "/feed-providers/{id}/skipped",
                "listFeedProviderSkipped",
                "The provider's selected files without a feed, each with why: past feeds.max_per_provider, the installation's feed limit, or not made yet (A-41)",
                "feeds",
            )
            .query::<SkippedQuery>()
            .ok::<SkippedPage>(),
            skipped,
        )
}

#[cfg(test)]
pub(super) mod tests {
    use std::time::Duration;

    use serde_json::json;
    use tokio_util::sync::CancellationToken;

    use super::*;
    use crate::config::store;

    async fn headless_state() -> (tempfile::TempDir, crate::run::Headless) {
        let dir = tempfile::tempdir().unwrap();
        crate::instance::init(&crate::instance::InitOptions {
            data_dir: dir.path().to_path_buf(),
            ..Default::default()
        })
        .unwrap();
        let headless = crate::run::open_headless(
            dir.path(),
            CancellationToken::new(),
            crate::run::StartOptions::default(),
        )
        .await
        .unwrap();
        // Fixed-file HTTP provider creates feed "prov" and its feed_state row immediately.
        headless
            .config
            .apply(
                EntityKind::FeedProvider,
                Op::Create(json!({
                    "id": "prov",
                    "name": "Prov",
                    "module": "http",
                    "config": {"url": "https://example.invalid/list.txt"},
                    "files": [{"match": "response", "feed": {"format": "plain", "category": "security"}}]
                })),
                Actor::cli(),
                None,
            )
            .await
            .unwrap();
        headless
            .config
            .apply(
                EntityKind::Feed,
                Op::Create(json!({
                    "id": "other-feed",
                    "name": "Other",
                    "category": "security",
                    "format": "plain"
                })),
                Actor::cli(),
                None,
            )
            .await
            .unwrap();
        (dir, headless)
    }

    pub(in crate::feeds) async fn hold_writer(
        state: &SharedState,
    ) -> (
        std::sync::mpsc::Sender<()>,
        impl std::future::Future<Output = anyhow::Result<()>>,
    ) {
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let barrier = state
            .db
            .enqueue_write(move |_| {
                entered_tx.send(()).unwrap();
                release_rx.recv().unwrap_or_default();
                Ok::<_, anyhow::Error>(())
            })
            .await
            .unwrap();
        entered_rx.await.unwrap();
        (release_tx, barrier)
    }

    pub(in crate::feeds) async fn wait_pending(state: &SharedState, want: usize) {
        tokio::time::timeout(Duration::from_secs(5), async {
            while state.db.pending_writes() < want {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("expected writes to queue behind the writer barrier");
    }

    pub(in crate::feeds) async fn config_revision(state: &SharedState) -> i64 {
        state
            .db
            .read(|c| Ok::<_, anyhow::Error>(store::revision(c)?))
            .await
            .unwrap()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn add_to_bundle_preserves_concurrent_bundle_edits() {
        let (_dir, headless) = headless_state().await;
        let state = headless.state().clone();

        let mut edited = state.config.model().await.unwrap().bundles["block-common"].clone();
        edited.name = "Edited by operator".into();
        edited.description = "Concurrent edit".into();
        edited.feeds.push(BundleFeed {
            feed: "other-feed".into(),
            rule_types: None,
            tier: None,
        });
        let edited_body = serde_json::to_value(&edited).unwrap();

        let (release, barrier) = hold_writer(&state).await;

        let s1 = state.clone();
        let op_edit = tokio::spawn(async move {
            s1.config
                .apply(
                    EntityKind::Bundle,
                    Op::Update("block-common".into(), edited_body),
                    Actor::ui(None),
                    None,
                )
                .await
        });
        wait_pending(&state, 1).await;

        let s2 = state.clone();
        let add = tokio::spawn(async move {
            review_one(
                &s2,
                "prov",
                "prov",
                &ReviewAction::AddToBundle {
                    add_to_bundle: "block-common".into(),
                },
                Accept::None,
            )
            .await
        });
        wait_pending(&state, 2).await;

        release.send(()).unwrap();
        barrier.await.unwrap();
        op_edit.await.unwrap().unwrap();
        add.await.unwrap().unwrap();

        let bundle = state.config.model().await.unwrap().bundles["block-common"].clone();
        assert_eq!(bundle.name, "Edited by operator");
        assert_eq!(bundle.description, "Concurrent edit");
        let feed_ids: Vec<&str> = bundle.feeds.iter().map(|f| f.feed.as_str()).collect();
        assert_eq!(
            feed_ids,
            vec!["manual-block", "picket--block", "other-feed", "prov"]
        );

        let review_action: Option<String> = state
            .db
            .read(|c| {
                Ok::<_, anyhow::Error>(c.query_row(
                    "SELECT review_action FROM feed_state WHERE feed_id = 'prov'",
                    [],
                    |r| r.get(0),
                )?)
            })
            .await
            .unwrap();
        assert_eq!(review_action.as_deref(), Some("add_to_bundle"));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn add_to_bundle_skips_write_when_feed_already_added_concurrently() {
        let (_dir, headless) = headless_state().await;
        let state = headless.state().clone();

        let mut edited = state.config.model().await.unwrap().bundles["block-common"].clone();
        edited.name = "Operator added feed".into();
        edited.feeds.push(BundleFeed {
            feed: "prov".into(),
            rule_types: None,
            tier: None,
        });
        let edited_body = serde_json::to_value(&edited).unwrap();
        let rev_before = config_revision(&state).await;

        let (release, barrier) = hold_writer(&state).await;

        let s1 = state.clone();
        let op_edit = tokio::spawn(async move {
            s1.config
                .apply(
                    EntityKind::Bundle,
                    Op::Update("block-common".into(), edited_body),
                    Actor::ui(None),
                    None,
                )
                .await
        });
        wait_pending(&state, 1).await;

        let s2 = state.clone();
        let add = tokio::spawn(async move {
            review_one(
                &s2,
                "prov",
                "prov",
                &ReviewAction::AddToBundle {
                    add_to_bundle: "block-common".into(),
                },
                Accept::None,
            )
            .await
        });
        wait_pending(&state, 2).await;

        release.send(()).unwrap();
        barrier.await.unwrap();
        op_edit.await.unwrap().unwrap();
        add.await.unwrap().unwrap();

        assert_eq!(
            config_revision(&state).await,
            rev_before + 1,
            "only the operator edit should write a new configuration revision"
        );
        let bundle = state.config.model().await.unwrap().bundles["block-common"].clone();
        assert_eq!(bundle.name, "Operator added feed");
        let feed_ids: Vec<&str> = bundle.feeds.iter().map(|f| f.feed.as_str()).collect();
        assert_eq!(feed_ids, vec!["manual-block", "picket--block", "prov"]);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn add_to_bundle_returns_not_found_when_bundle_deleted_concurrently() {
        let (_dir, headless) = headless_state().await;
        let state = headless.state().clone();

        state
            .config
            .apply(
                EntityKind::Bundle,
                Op::Create(json!({
                    "id": "temp-block",
                    "name": "Temp",
                    "purpose": "block",
                    "feeds": []
                })),
                Actor::cli(),
                None,
            )
            .await
            .unwrap();

        let (release, barrier) = hold_writer(&state).await;

        let s1 = state.clone();
        let delete = tokio::spawn(async move {
            s1.config
                .apply(
                    EntityKind::Bundle,
                    Op::Delete("temp-block".into()),
                    Actor::ui(None),
                    None,
                )
                .await
        });
        wait_pending(&state, 1).await;

        let s2 = state.clone();
        let add = tokio::spawn(async move {
            review_one(
                &s2,
                "prov",
                "prov",
                &ReviewAction::AddToBundle {
                    add_to_bundle: "temp-block".into(),
                },
                Accept::None,
            )
            .await
        });
        wait_pending(&state, 2).await;

        release.send(()).unwrap();
        barrier.await.unwrap();
        delete.await.unwrap().unwrap();
        let err = add.await.unwrap().unwrap_err();
        assert_eq!(err.code, "not_found");
        assert!(
            !state
                .config
                .model()
                .await
                .unwrap()
                .bundles
                .contains_key("temp-block")
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn add_to_bundle_returns_not_found_when_feed_deleted_concurrently() {
        let (_dir, headless) = headless_state().await;
        let state = headless.state().clone();

        let (release, barrier) = hold_writer(&state).await;

        let s1 = state.clone();
        let delete = tokio::spawn(async move {
            s1.config
                .apply(EntityKind::Feed, Op::Delete("prov".into()), Actor::ui(None), None)
                .await
        });
        wait_pending(&state, 1).await;

        let s2 = state.clone();
        let add = tokio::spawn(async move {
            review_one(
                &s2,
                "prov",
                "prov",
                &ReviewAction::AddToBundle {
                    add_to_bundle: "block-common".into(),
                },
                Accept::None,
            )
            .await
        });
        wait_pending(&state, 2).await;

        release.send(()).unwrap();
        barrier.await.unwrap();
        delete.await.unwrap().unwrap();
        let err = add.await.unwrap().unwrap_err();
        assert_eq!(err.code, "not_found");
        assert!(
            !state.config.model().await.unwrap().bundles["block-common"]
                .feeds
                .iter()
                .any(|f| f.feed == "prov")
        );
    }
}
