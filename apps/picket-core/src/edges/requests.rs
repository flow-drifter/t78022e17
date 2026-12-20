//! Requests to an edge (core.md §4, api.md §4): **Update** (`install_now`), a flush of the DNS
//! cache or of one lookup provider's RAM tier, and a revoke of a temporary allow. Each is a field
//! of the edge's manifest (`requests`), apart from its config and targets, so an offline edge
//! applies it when it reconnects and a config the edge can't apply never holds one back (#154).
//!
//! - `edge_requests` holds the latest request of each kind per edge (several requests made while
//!   the edge is offline collapse into one), with a new random 64-bit id each time and the time
//!   it was made, for display.
//! - A request is pending until the edge's `applied` (hello and heartbeats) carries its id; the
//!   edge compares ids only for equality.
//! - A request that can't apply is refused when made (a flush of a provider the edge doesn't
//!   run: `not_on_edge`), and one that stops applying before the edge applied it is retired by
//!   the next render (`retired_at`, `retired_reason`; `edges::render::retired`): it is no longer
//!   sent and shows as retired, never as pending for ever.
//! - The revoke list (`revoked_allows`) holds every allow the UI revoked that hasn't ended and
//!   that no acknowledged list covered yet. It gets a new id whenever it changes. Core removes an
//!   allow only once the edge acknowledges a covering list or its log reports the end.
//!   Expiry never prunes a revoke, even for a core-issued grant: the edge can repeatedly extend
//!   that allow offline, so the grant's expiry plus the maximum duration is no lifetime bound.
//!   At most 1,024 revokes wait per edge; a new entry beyond that is 409 `revoke_list_full`.
//!   Unknown ids are accepted (the edge may not have logged them yet), count against the same
//!   cap, and stay until acknowledged or logged as ended. Decision record 0131 reserves this
//!   bounded share of the manifest so revokes cannot prevent their own delivery.

use rusqlite::{OptionalExtension, Transaction, params};
use serde::Serialize;

use crate::config::store::edge_exists;
use crate::error::{CoreError, CoreResult};
use crate::state::AppState;

/// Most outstanding revokes per edge: at most 1,027 JSON values and under 400 KiB even
/// with 64-byte ids needing six-byte JSON escapes. Leaves room for the other manifest fields.
pub const MAX_REVOKED_ALLOWS: usize = 1_024;

/// Request kinds as stored in `edge_requests.kind`.
pub mod kind {
    pub const FLUSH_DNS: &str = "flush_dns";
    pub const FLUSH_LOOKUPS: &str = "flush_lookups";
    pub const INSTALL_NOW: &str = "install_now";
    pub const REVOKED_ALLOWS: &str = "revoked_allows";
}

/// Where a request stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RequestState {
    /// Sent; the edge hasn't reported applying it yet.
    Pending,
    /// The edge's `applied` carries its id.
    Applied,
    /// It stopped applying before the edge applied it, and is no longer sent (`retired_reason`).
    Retired,
}

/// One request, for display.
#[derive(Clone, Debug, Serialize, schemars::JsonSchema)]
pub struct RequestView {
    pub kind: String,
    /// The lookup provider of a `flush_lookups` request.
    pub provider: Option<String>,
    pub request_id: String,
    pub requested_at: String,
    /// The release an `install_now` request is for.
    pub version: Option<String>,
    /// True while `state` is `pending`.
    pub pending: bool,
    pub state: RequestState,
    /// Why a retired request stopped applying: `provider_not_on_edge` (no profile of the edge
    /// attaches its lookup provider for synchronous lookups any more, or it was deleted) or
    /// `release_not_offered` (core no longer offers that release).
    pub retired_reason: Option<String>,
    pub retired_at: Option<String>,
}

fn upsert(
    tx: &Transaction<'_>,
    edge: &str,
    kind: &str,
    provider: &str,
    version: Option<&str>,
    blake3: Option<&str>,
    now: &str,
) -> rusqlite::Result<String> {
    let id = picket_api::ids::new_id64();
    tx.execute(
        "INSERT INTO edge_requests(edge_id, kind, provider, request_id, version, blake3, requested_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT(edge_id, kind, provider) DO UPDATE SET request_id = excluded.request_id,
            version = excluded.version, blake3 = excluded.blake3, requested_at = excluded.requested_at,
            downgrade_from = NULL, retired_at = NULL, retired_reason = NULL",
        params![edge, kind, provider, id, version, blake3, now],
    )?;
    Ok(id)
}

/// Requests a flush of `edge`'s DNS cache (`provider: None`) or of one lookup provider's RAM
/// tier. Returns the request id. A provider the edge doesn't run (no profile attaches it for
/// synchronous lookups, so the edge keeps no cache of it) is refused with `not_on_edge`: such a
/// request could never be applied (#154).
pub async fn flush(state: &AppState, edge: &str, provider: Option<String>) -> CoreResult<String> {
    if let Some(p) = &provider {
        let m = state.config.model().await?;
        if !m.lookup_providers.contains_key(p) {
            return Err(CoreError::NotFound(format!("no lookup provider {p:?}")));
        }
        // What the edge is served now; before its first render, what it would be.
        let on_edge = match state.edges.publisher.current(edge) {
            Some(cur) => cur.config.lookup_providers.contains_key(p),
            None => crate::edges::render::sync_providers(&m).contains(p),
        };
        if !on_edge {
            return Err(CoreError::ConflictCode(
                "not_on_edge",
                format!(
                    "lookup provider {p:?} doesn't run on this edge: no profile uses it for lookups while \
                     answering, so the edge keeps no cache of it to flush"
                ),
            ));
        }
    }
    let edge_s = edge.to_string();
    let clock = state.clock.clone();
    let id = state
        .db
        .write(move |c| {
            let tx = c.transaction()?;
            if !edge_exists(&tx, &edge_s)? {
                return Err(CoreError::NotFound(format!("no edge {edge_s:?}")));
            }
            let now_s = clock.now_ts();
            let id = match provider.as_deref() {
                None => upsert(&tx, &edge_s, kind::FLUSH_DNS, "", None, None, &now_s)?,
                Some(p) => {
                    let id = upsert(&tx, &edge_s, kind::FLUSH_LOOKUPS, p, None, None, &now_s)?;
                    let generation: String = tx
                        .query_row(
                            "SELECT cache_generation FROM lookup_providers WHERE id = ?1",
                            [p],
                            |r| r.get(0),
                        )
                        .optional()?
                        .unwrap_or_default();
                    crate::lookups::record_flush_in(
                        &tx,
                        &crate::lookups::FlushInsert {
                            provider_id: p,
                            scope: "edge",
                            edge_id: Some(&edge_s),
                            request_id: Some(&id),
                            cache_generation: &generation,
                            requested_at: &now_s,
                            confirmed_at: None,
                        },
                    )?;
                    id
                }
            };
            tx.commit()?;
            Ok::<_, CoreError>(id)
        })
        .await?;
    state.edges.publisher.trigger(Some(edge));
    Ok(id)
}

/// **Update** sets `release.install_now` to a new id with the offered release's
/// version and BLAKE3 for the edge's architecture. Refused while core offers no release, or the
/// edge's architecture isn't known yet (it reports it in `hello`); an unknown edge is
/// `NotFound` first.
///
/// An edge that runs a newer release than the offered one is downgraded only on purpose (#184):
/// the request is refused unless `downgrade` is set, and then it is recorded as a downgrade from
/// the release the edge runs now (the offer's `install_now.downgrade_from`, which the edge
/// checks against what it runs). `downgrade` for an edge that isn't newer is an ordinary
/// update request.
pub async fn install_now(state: &AppState, edge: &str, downgrade: bool) -> CoreResult<String> {
    // An unknown edge is 404 before any release or architecture check (#344).
    let key = install_key(super::row_key_read(&state.db, edge).await?, edge)?;
    let offer = state
        .edges
        .releases
        .offer()
        .ok_or_else(|| CoreError::Conflict("core offers no edge release (see release_invalid)".into()))?;
    let live = state.edges.hub.live_with_hello_for(edge, &key);
    let arch = live.hello.as_ref().map(|h| h.arch.clone()).ok_or_else(|| {
        CoreError::Conflict("the edge hasn't connected yet, so its architecture is unknown".into())
    })?;
    let running = live.hello.as_ref().map(|h| h.edge_version.clone());
    if let Some(why) = running.as_deref().and_then(crate::instance::unsupported_release) {
        return Err(CoreError::Conflict(format!(
            "edge {why}. Reinstall a supported release on the device."
        )));
    }
    let newer = crate::edges::render::release_relation(running.as_deref(), &offer.version)
        == crate::edges::render::ReleaseRelation::EdgeNewer;
    if newer && !downgrade {
        return Err(CoreError::ConflictCode(
            "would_downgrade",
            format!(
                "the edge runs {}, newer than the release core offers ({}); installing the older release \
             is a downgrade and must be asked for as one (downgrade: true)",
                running.as_deref().unwrap_or_default(),
                offer.version
            ),
        ));
    }
    let downgrade_from = running.filter(|_| newer);
    let blake3 = offer
        .manifests
        .get(&arch)
        .cloned()
        .ok_or_else(|| CoreError::Conflict(format!("core has no {arch} release to offer")))?;
    let edge_s = edge.to_string();
    let version = offer.version.clone();
    let clock = state.clock.clone();
    let id = state
        .db
        .write(move |c| {
            let tx = c.transaction()?;
            if install_key(super::row_key(&tx, &edge_s)?, &edge_s)? != key {
                return Err(CoreError::Conflict("the edge key changed before the install request was saved".into()));
            }
            let id = upsert(&tx, &edge_s, kind::INSTALL_NOW, "", Some(&version), Some(&blake3), &clock.now_ts())?;
            tx.execute(
                "UPDATE edge_requests SET downgrade_from = ?3 WHERE edge_id = ?1 AND kind = ?2 AND provider = ''",
                params![edge_s, kind::INSTALL_NOW, downgrade_from],
            )?;
            tx.commit()?;
            Ok::<_, CoreError>(id)
        })
        .await?;
    state.edges.publisher.trigger(Some(edge));
    Ok(id)
}

fn install_key(row: super::RowKey, edge: &str) -> CoreResult<String> {
    match row {
        super::RowKey::Key(key) => Ok(key),
        super::RowKey::NoRow => Err(CoreError::NotFound(format!("no edge {edge:?}"))),
        super::RowKey::Undecodable => Err(CoreError::Unavailable(
            "cannot read the registered edge key".into(),
        )),
    }
}

/// The pending revokes, bounded when admitted by [`revoke_allow`].
pub(crate) fn revoke_list(c: &rusqlite::Connection, edge: &str) -> rusqlite::Result<Vec<String>> {
    let mut st = c.prepare(
        "SELECT allow_id FROM temp_allows WHERE edge_id = ?1 AND revoke_requested_at IS NOT NULL
           AND ended_at IS NULL AND revoke_acked_at IS NULL ORDER BY allow_id",
    )?;
    st.query_map([edge], |r| r.get(0))?.collect()
}

/// Gives the revoke list a new id when the allows it holds changed (api.md §4: a new id
/// whenever it changes). Call inside the transaction that changed `temp_allows`.
pub fn refresh_revoke_list(tx: &Transaction<'_>, edge: &str, now: &str) -> rusqlite::Result<bool> {
    let listed = revoke_list(tx, edge)?;
    let fingerprint = picket_api::ids::object_id(listed.join("\n").as_bytes());
    // `blake3` of the row keeps the list's content hash, so an unchanged list keeps its id.
    let current: Option<Option<String>> = tx
        .query_row(
            "SELECT blake3 FROM edge_requests WHERE edge_id = ?1 AND kind = ?2 AND provider = ''",
            params![edge, kind::REVOKED_ALLOWS],
            |r| r.get(0),
        )
        .optional()?;
    match current {
        Some(Some(h)) if h == fingerprint => Ok(false),
        None if listed.is_empty() => Ok(false),
        _ => {
            upsert(tx, edge, kind::REVOKED_ALLOWS, "", None, Some(&fingerprint), now)?;
            Ok(true)
        }
    }
}

/// Revokes a temporary allow on `edge` (Temporary allows → revoke): it joins the edge's revoke
/// list, which gets a new id. An allow core hasn't heard of yet is recorded too, so the edge
/// still ends it (it ignores unknown ones).
pub async fn revoke_allow(state: &AppState, edge: &str, allow_id: &str) -> CoreResult<String> {
    if allow_id.is_empty() || allow_id.len() > 64 {
        return Err(CoreError::Invalid("an allow id is 1–64 characters".into()));
    }
    let (edge_s, allow) = (edge.to_string(), allow_id.to_string());
    let coalesced = state.events.coalesced().clone();
    let clock = state.clock.clone();
    let id = state
        .db
        .write(move |c| {
            let tx = c.transaction()?;
            if !edge_exists(&tx, &edge_s)? {
                return Err(CoreError::NotFound(format!("no edge {edge_s:?}")));
            }
            let ended: Option<Option<String>> = tx
                .query_row(
                    "SELECT ended_at FROM temp_allows WHERE edge_id = ?1 AND allow_id = ?2",
                    params![edge_s, allow],
                    |r| r.get(0),
                )
                .optional()?;
            let grant_ended: bool = tx
                .query_row(
                    "SELECT ended_at IS NOT NULL FROM edge_grants WHERE edge_id = ?1 AND grant_id = ?2",
                    params![edge_s, allow],
                    |r| r.get(0),
                )
                .optional()?
                .unwrap_or(false);
            if matches!(ended, Some(Some(_))) || grant_ended {
                return Err(CoreError::Conflict("that allow has already ended".into()));
            }
            let now = clock.now_ts();
            tx.execute(
                "INSERT INTO temp_allows(edge_id, allow_id, revoke_requested_at) VALUES (?1, ?2, ?3)
                 ON CONFLICT(edge_id, allow_id) DO UPDATE SET revoke_requested_at = excluded.revoke_requested_at,
                    revoke_acked_at = NULL",
                params![edge_s, allow, now],
            )?;
            // A grant of that id (A-26) keeps the revoke itself: this row goes with retention.
            crate::edges::grants::revoked(&tx, &edge_s, &allow, &now)?;
            refresh_revoke_list(&tx, &edge_s, &now)?;
            let count: usize = tx.query_row(
                "SELECT count(*) FROM temp_allows WHERE edge_id = ?1
                   AND revoke_requested_at IS NOT NULL AND ended_at IS NULL AND revoke_acked_at IS NULL",
                [&edge_s], |r| r.get(0),
            )?;
            if count > MAX_REVOKED_ALLOWS {
                return Err(CoreError::ConflictCode("revoke_list_full",
                    format!("this edge already has {MAX_REVOKED_ALLOWS} pending revokes; retry after acknowledgement or a logged end")));
            }
            let id: String = tx.query_row(
                "SELECT request_id FROM edge_requests WHERE edge_id = ?1 AND kind = ?2 AND provider = ''",
                params![edge_s, kind::REVOKED_ALLOWS],
                |r| r.get(0),
            )?;
            tx.commit()?;
            // On the writer, right after the commit (`web::events` module docs).
            coalesced.temp_allow(&edge_s, crate::web::events::AllowChange::RevokeRequested);
            Ok::<_, CoreError>(id)
        })
        .await?;
    state.edges.publisher.trigger(Some(edge));
    Ok(id)
}

/// What an acknowledgement did ([`ack_revoke_list`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Acked {
    /// The revoke list changed (the config must be re-rendered).
    pub changed: bool,
    /// Allows whose revoke was acknowledged (their state is now `revoked`).
    pub allows: usize,
}

/// Acknowledgements in a hello or heartbeat (`applied.revoked_allows`): when the edge applied
/// the current revoke list's id, every allow on it is acknowledged and leaves the list, which
/// then gets a new id.
pub fn ack_revoke_list(
    tx: &Transaction<'_>,
    edge: &str,
    applied: Option<&str>,
    now: &str,
) -> rusqlite::Result<Acked> {
    let Some(applied) = applied else {
        return Ok(Acked::default());
    };
    let current: Option<String> = tx
        .query_row(
            "SELECT request_id FROM edge_requests WHERE edge_id = ?1 AND kind = ?2 AND provider = ''",
            params![edge, kind::REVOKED_ALLOWS],
            |r| r.get(0),
        )
        .optional()?;
    // Ids compare only for equality (api.md §4): an older id acknowledges nothing.
    if current.as_deref() != Some(applied) {
        return Ok(Acked::default());
    }
    let n = tx.execute(
        "UPDATE temp_allows SET revoke_acked_at = ?2 WHERE edge_id = ?1 AND revoke_requested_at IS NOT NULL
           AND ended_at IS NULL AND revoke_acked_at IS NULL",
        params![edge, now],
    )?;
    if n == 0 {
        return Ok(Acked::default());
    }
    Ok(Acked {
        changed: refresh_revoke_list(tx, edge, now)?,
        allows: n,
    })
}

/// `edge`'s requests with their state against `applied`.
pub fn views(
    c: &rusqlite::Connection,
    edge: &str,
    applied: &picket_api::session::Applied,
) -> rusqlite::Result<Vec<RequestView>> {
    let mut st = c.prepare(
        "SELECT kind, provider, request_id, requested_at, version, blake3, retired_at, retired_reason
         FROM edge_requests WHERE edge_id = ?1 ORDER BY kind, provider",
    )?;
    type Row = (
        String,
        String,
        String,
        String,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
    );
    let rows = st.query_map([edge], |r| -> rusqlite::Result<Row> {
        Ok((
            r.get(0)?,
            r.get(1)?,
            r.get(2)?,
            r.get(3)?,
            r.get(4)?,
            r.get(5)?,
            r.get(6)?,
            r.get(7)?,
        ))
    })?;
    let empty_list = picket_api::ids::object_id(b"");
    let mut out = Vec::new();
    for row in rows {
        let (kind, provider, request_id, requested_at, version, blake3, retired_at, retired_reason) = row?;
        // An emptied revoke list isn't rendered (api.md §4: null when there are none), so there
        // is nothing for the edge to apply.
        if kind == kind::REVOKED_ALLOWS && blake3.as_deref() == Some(empty_list.as_str()) {
            continue;
        }
        let applied_id = match kind.as_str() {
            kind::FLUSH_DNS => applied.flush_dns.as_deref(),
            kind::FLUSH_LOOKUPS => applied.flush_lookups.get(&provider).map(String::as_str),
            kind::INSTALL_NOW => applied.install_now.as_deref(),
            kind::REVOKED_ALLOWS => applied.revoked_allows.as_deref(),
            _ => None,
        };
        let state = if applied_id == Some(request_id.as_str()) {
            RequestState::Applied
        } else if retired_at.is_some() {
            RequestState::Retired
        } else {
            RequestState::Pending
        };
        out.push(RequestView {
            pending: state == RequestState::Pending,
            state,
            retired_reason: retired_reason.filter(|_| state == RequestState::Retired),
            retired_at: retired_at.filter(|_| state == RequestState::Retired),
            provider: (!provider.is_empty()).then_some(provider),
            kind,
            request_id,
            requested_at,
            version,
        });
    }
    Ok(out)
}
