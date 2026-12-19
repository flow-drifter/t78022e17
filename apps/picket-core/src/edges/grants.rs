//! Temporary allows made from core (UI need A-26; edge.md §12; api.md §4 `granted_allows`).
//!
//! - **Asked for** (`POST edges/{id}/allows`): lifts the block a query record logged (`record`)
//!   for `duration_s`, on the record's edge, for the device the record's source address belongs
//!   to. Core refuses what the edge would refuse or revoke at its next re-check: a record that
//!   is not a block with a `block_id` (409 `not_a_block`), a profile that is gone (409
//!   `profile_gone`) or doesn't permit temporary allows (403 `forbidden`: its `temporary_allows.self_service`
//!   is `false`), a duration over the profile's `temporary_allows.max_duration` (409 `too_long`); a
//!   duration under [`MIN_DURATION_S`] or another edge's record is 422. One record has one live
//!   grant: asking again while one waits or is in force answers that one (`created: false`). At
//!   most [`MAX_WAITING`] grants wait per edge (409 `too_many_grants`).
//! - **Listed** in the edge's `granted_allows` while `requested`, unexpired and not revoked. It
//!   leaves the list once the edge reports it (`applied.grants`: made, or the code it refused it
//!   with; or the allow record under the grant's id), expires, or is revoked (the revoke list
//!   then carries its id, in case the edge made it meanwhile). A revoke is stored on the grant
//!   ([`revoked`], `state` and `revoked_at`): the revoke's `temp_allows` row goes with
//!   temporary-allow retention, and the grant must not come back when it does. Its id is the
//!   allow's id, so the edge never makes it twice and `GET temp-allows` lists the allow once the
//!   edge logs it.
//! - **Read** with `GET allow-grants` (`requested`, `made`, `refused`, `expired`, `revoked`).

use std::collections::BTreeMap;

use rusqlite::{OptionalExtension, Transaction, params};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use picket_api::edge_config::{GRANT_MADE, GrantedAllow, MAX_GRANTED_ALLOWS};

use crate::error::{CoreError, CoreResult};
use crate::state::AppState;

/// Most grants waiting for one edge (the `granted_allows` an object carries).
pub const MAX_WAITING: usize = MAX_GRANTED_ALLOWS;
/// The shortest allow core asks for: a shorter one would end before a browser reloads the page.
pub const MIN_DURATION_S: u64 = 60;

/// `POST edges/{id}/allows`.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
pub struct GrantBody {
    /// The query record whose block to lift (its `id` in `GET logs`); a record of this edge.
    pub record: String,
    /// How long the allow lasts, in seconds: 60 up to the profile's `temporary_allows.max_duration`.
    pub duration_s: u64,
    /// Also allow the names below the blocked one.
    #[serde(default)]
    pub subdomains: bool,
}

/// Where a grant stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum GrantState {
    /// Listed in the edge's config object; the edge hasn't reported it yet.
    Requested,
    /// The edge made the allow (the allow's id is the grant's).
    Made,
    /// The edge refused it (`refusal`).
    Refused,
    /// It expired before the edge reported it.
    Expired,
    /// Revoked before the edge reported it.
    Revoked,
}

/// A temporary allow core asked an edge to make.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct AllowGrant {
    /// The grant's id: also the id of the allow the edge makes (`GET temp-allows`).
    pub id: String,
    pub edge: String,
    /// The query record whose block it lifts.
    pub record: String,
    /// The blocked query's source address.
    pub source_addr: String,
    /// The device the record named (client name or MAC).
    pub device: Option<String>,
    pub target: String,
    pub subdomains: bool,
    pub block_id: Option<String>,
    pub profile: Option<String>,
    pub requested_at: String,
    pub expires_at: String,
    pub state: GrantState,
    /// Refused: the edge's code, `limit` (the edge holds as many allows as it keeps),
    /// `max_active` (the device has as many as its profiles permit), `bypass_off` (a profile
    /// governing the device doesn't permit temporary allows now), `unknown_device` (the address
    /// belongs to another device now) or `invalid`.
    pub refusal: Option<String>,
    /// When the edge reported it made or refused it.
    pub reported_at: Option<String>,
}

/// The answer to `POST edges/{id}/allows`.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct GrantAnswer {
    pub grant: AllowGrant,
    /// False when the record already had a live grant: that one is answered.
    pub created: bool,
}

/// `GET allow-grants` filters.
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
pub struct GrantQuery {
    /// One edge's grants.
    pub edge: Option<String>,
    /// The grants of one query record.
    pub record: Option<String>,
    /// Only grants in this state.
    pub state: Option<GrantState>,
    /// The `next_cursor` of the previous page.
    #[schemars(length(min = 1))]
    pub cursor: Option<String>,
    /// Items per page (default 100, 1 to 500; else 400).
    #[schemars(range(min = 1, max = crate::web::api::MAX_LIMIT))]
    pub limit: Option<usize>,
}

const COLUMNS: &str =
    "g.edge_id, g.grant_id, g.record_id, g.client, g.device, g.target, g.subdomains, g.block_id,
    g.profile, g.requested_at, g.expires_at, g.state, g.refusal, g.reported_at";

/// SQL: the grant is listed in its edge's config object at `?now` (module docs). A revoked one
/// is `revoked` ([`revoked`]).
const LISTED_SQL: &str = "g.state = 'requested' AND g.expires_at > ?now";

fn row(r: &rusqlite::Row<'_>, now: &str) -> rusqlite::Result<AllowGrant> {
    let stored: String = r.get(11)?;
    let expires_at: String = r.get(10)?;
    let state = match stored.as_str() {
        "made" => GrantState::Made,
        "refused" => GrantState::Refused,
        "revoked" => GrantState::Revoked,
        _ if expires_at.as_str() <= now => GrantState::Expired,
        _ => GrantState::Requested,
    };
    Ok(AllowGrant {
        edge: r.get(0)?,
        id: r.get(1)?,
        record: r.get(2)?,
        source_addr: r.get(3)?,
        device: r.get(4)?,
        target: r.get(5)?,
        subdomains: r.get(6)?,
        block_id: r.get(7)?,
        profile: r.get(8)?,
        requested_at: r.get(9)?,
        expires_at,
        state,
        refusal: r.get(12)?,
        reported_at: r.get(13)?,
    })
}

fn one(c: &rusqlite::Connection, edge: &str, id: &str, now: &str) -> rusqlite::Result<Option<AllowGrant>> {
    c.query_row(
        &format!("SELECT {COLUMNS} FROM edge_grants g WHERE g.edge_id = ?1 AND g.grant_id = ?2"),
        params![edge, id],
        |r| row(r, now),
    )
    .optional()
}

fn new_grant_id() -> String {
    format!("g-{:012x}", rand::random::<u64>() & 0xffff_ffff_ffff)
}

/// `POST edges/{id}/allows` (module docs).
pub async fn create(state: &AppState, edge: &str, body: GrantBody) -> CoreResult<GrantAnswer> {
    if body.duration_s < MIN_DURATION_S {
        return Err(CoreError::Invalid(format!(
            "duration_s: at least {MIN_DURATION_S} seconds"
        )));
    }
    let Some((hour, rec_edge, boot, seq)) = crate::logs::record::parse_record_id(&body.record) else {
        return Err(CoreError::Invalid(
            "record: a record id from the query log".into(),
        ));
    };
    if rec_edge != edge {
        return Err(CoreError::Invalid(format!(
            "record: a record of edge {rec_edge:?}, not of {edge:?}"
        )));
    }
    let store = state.logs.writer().store().clone();
    let rec = tokio::task::spawn_blocking(move || -> anyhow::Result<Option<crate::logs::record::Rec>> {
        let Some(p) = store.open(&hour, false)? else {
            return Ok(None);
        };
        Ok(crate::logs::record::load(
            &p,
            "WHERE e.edge_id = ?1 AND e.boot = ?2 AND e.seq = ?3",
            &[&rec_edge, &boot, &seq],
        )?
        .into_iter()
        .next())
    })
    .await
    .map_err(|e| CoreError::Other(anyhow::anyhow!("grant record task: {e}")))?
    .map_err(CoreError::Other)?
    .ok_or_else(|| CoreError::NotFound("no such record (it may be past the query log's retention)".into()))?;
    let block_id = rec
        .reason
        .as_ref()
        .and_then(|r| r.block_id.clone())
        .filter(|_| rec.decision == "block");
    let Some(block_id) = block_id else {
        return Err(CoreError::ConflictCode(
            "not_a_block",
            "the record is not a block with a block id: there is nothing to lift".into(),
        ));
    };
    let profile_id = rec
        .profile
        .clone()
        .ok_or_else(|| CoreError::ConflictCode("profile_gone", "the record names no profile".into()))?;
    let model = state.config.model_of(crate::config::EntityKind::Profile).await?;
    let Some(p) = model.profiles.get(&profile_id) else {
        return Err(CoreError::ConflictCode(
            "profile_gone",
            format!("profile {profile_id:?} no longer exists"),
        ));
    };
    let temporary_allows = &p.edge.temporary_allows;
    if !temporary_allows.self_service {
        return Err(CoreError::Forbidden(format!(
            "profile {profile_id:?} doesn't permit temporary allows (temporary_allows.self_service is false): the edge would \
             revoke the allow at its next check"
        )));
    }
    let max = temporary_allows.max_duration.as_secs();
    if body.duration_s > max {
        return Err(CoreError::ConflictCode(
            "too_long",
            format!(
                "duration_s: at most {max} seconds (profile {profile_id:?} temporary_allows.max_duration)"
            ),
        ));
    }
    let now = state.clock.now();
    let now_s = crate::util::ts(&now);
    let expires =
        crate::util::ts(&(now + jiff::SignedDuration::from_secs(crate::util::sat_i64(body.duration_s))));
    let (edge_s, record) = (edge.to_string(), body.record.clone());
    let coalesced = state.events.coalesced().clone();
    let answer = state
        .db
        .write(move |c| {
            let tx = c.transaction()?;
            if tx
                .query_row("SELECT 1 FROM edges WHERE id = ?1", [&edge_s], |_| Ok(()))
                .optional()?
                .is_none()
            {
                return Err(CoreError::NotFound(format!("no edge {edge_s:?}")));
            }
            // One live grant per record: waiting, or made and not yet expired.
            let live: Option<String> = tx
                .query_row(
                    "SELECT g.grant_id FROM edge_grants g WHERE g.edge_id = ?1 AND g.record_id = ?2
                       AND g.state IN ('requested', 'made') AND g.revoked_at IS NULL AND g.expires_at > ?3
                       AND NOT EXISTS (SELECT 1 FROM temp_allows t WHERE t.edge_id = g.edge_id
                         AND t.allow_id = g.grant_id AND (t.revoke_requested_at IS NOT NULL OR t.ended_at IS NOT NULL))
                     ORDER BY g.requested_at DESC LIMIT 1",
                    params![edge_s, record, now_s],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(id) = live {
                let grant = one(&tx, &edge_s, &id, &now_s)?
                    .ok_or_else(|| CoreError::Other(anyhow::anyhow!("grant {id} vanished")))?;
                return Ok(GrantAnswer {
                    grant,
                    created: false,
                });
            }
            let waiting: i64 = tx.query_row(
                &format!(
                    "SELECT count(*) FROM edge_grants g WHERE g.edge_id = ?1 AND {}",
                    LISTED_SQL.replace("?now", "?2")
                ),
                params![edge_s, now_s],
                |r| r.get(0),
            )?;
            if waiting >= crate::util::sat_i64(MAX_WAITING) {
                return Err(CoreError::ConflictCode(
                    "too_many_grants",
                    format!(
                        "{MAX_WAITING} temporary allows already wait for this edge to make them; ask again once it \
                         has reported them"
                    ),
                ));
            }
            // 48 random bits: an id this edge already has (a grant's, or an allow's) is drawn
            // again rather than failing the request (bounded: a few draws at most in practice).
            let mut id = new_grant_id();
            for _ in 0..8 {
                let taken: bool = tx.query_row(
                    "SELECT EXISTS (SELECT 1 FROM edge_grants WHERE edge_id = ?1 AND grant_id = ?2)
                        OR EXISTS (SELECT 1 FROM temp_allows WHERE edge_id = ?1 AND allow_id = ?2)",
                    params![edge_s, id],
                    |r| r.get(0),
                )?;
                if !taken {
                    break;
                }
                id = new_grant_id();
            }
            tx.execute(
                "INSERT INTO edge_grants(edge_id, grant_id, record_id, client, link, device, target, subdomains, block_id,
                    profile, block_time, requested_at, expires_at, state)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, 'requested')",
                params![
                    edge_s,
                    id,
                    record,
                    rec.client_ip,
                    rec.link.map(i64::from),
                    rec.device,
                    rec.qname,
                    body.subdomains,
                    block_id,
                    profile_id,
                    rec.ts,
                    now_s,
                    expires
                ],
            )?;
            let grant = one(&tx, &edge_s, &id, &now_s)?
                .ok_or_else(|| CoreError::Other(anyhow::anyhow!("grant {id} not stored")))?;
            tx.commit()?;
            coalesced.temp_allow(&edge_s, crate::web::events::AllowChange::Granted);
            Ok::<_, CoreError>(GrantAnswer {
                grant,
                created: true,
            })
        })
        .await?;
    if answer.created {
        state.edges.publisher.trigger(Some(edge));
    }
    Ok(answer)
}

/// Unix seconds of a stored timestamp.
fn unix(ts: &str) -> Option<i64> {
    ts.parse::<jiff::Timestamp>().ok().map(|t| t.as_second())
}

/// The grants `edge`'s config object lists at `now` (module docs), oldest first.
pub fn listed(c: &rusqlite::Connection, edge: &str, now: &str) -> rusqlite::Result<Vec<GrantedAllow>> {
    let mut st = c.prepare(&format!(
        "SELECT g.grant_id, g.client, g.link, g.device, g.target, g.subdomains, g.block_id, g.profile, g.block_time,
                g.expires_at
         FROM edge_grants g WHERE g.edge_id = ?1 AND {} ORDER BY g.requested_at, g.grant_id LIMIT ?3",
        LISTED_SQL.replace("?now", "?2")
    ))?;
    let rows = st.query_map(
        params![edge, now, crate::util::sat_i64(MAX_GRANTED_ALLOWS)],
        |r| {
            Ok(GrantedAllow {
                id: r.get(0)?,
                source_addr: r.get(1)?,
                link: r
                    .get::<_, Option<i64>>(2)?
                    .and_then(|v| u32::try_from(v).ok())
                    .filter(|&l| l != 0),
                device: r.get(3)?,
                target: r.get(4)?,
                subdomains: r.get(5)?,
                block_id: r.get(6)?,
                profile: r.get(7)?,
                block_time: r.get::<_, Option<String>>(8)?.as_deref().and_then(unix),
                expires_at: unix(&r.get::<_, String>(9)?).unwrap_or(0),
            })
        },
    )?;
    rows.collect()
}

/// What an edge reported of its grants (`applied.grants`): each still `requested` becomes
/// `made` or `refused`. True when any changed (the config object no longer lists it).
pub fn ack(
    tx: &Transaction<'_>,
    edge: &str,
    reported: &BTreeMap<String, String>,
    now: &str,
) -> rusqlite::Result<bool> {
    let mut changed = false;
    for (id, what) in reported.iter().take(MAX_GRANTED_ALLOWS) {
        let n = if what == GRANT_MADE {
            tx.execute(
                "UPDATE edge_grants SET state = 'made', reported_at = ?3
                 WHERE edge_id = ?1 AND grant_id = ?2 AND state = 'requested'",
                params![edge, id, now],
            )?
        } else {
            tx.execute(
                "UPDATE edge_grants SET state = 'refused', refusal = ?3, reported_at = ?4
                 WHERE edge_id = ?1 AND grant_id = ?2 AND state = 'requested'",
                params![edge, id, what, now],
            )?
        };
        changed |= n > 0;
    }
    Ok(changed)
}

/// Allow `allow_id` of `edge` was revoked: a grant of that id records it (`revoked_at`), and one
/// still `requested` is `revoked`, off the edge's list for good. True when a grant has that id.
pub fn revoked(tx: &Transaction<'_>, edge: &str, allow_id: &str, now: &str) -> rusqlite::Result<bool> {
    Ok(tx.execute(
        "UPDATE edge_grants SET state = CASE state WHEN 'requested' THEN 'revoked' ELSE state END,
            revoked_at = coalesce(revoked_at, ?3)
         WHERE edge_id = ?1 AND grant_id = ?2",
        params![edge, allow_id, now],
    )? > 0)
}

/// The edge logged allow `allow_id`: a grant of that id still `requested` is `made`. True when
/// one was.
pub fn logged(tx: &Transaction<'_>, edge: &str, allow_id: &str, now: &str) -> rusqlite::Result<bool> {
    Ok(tx.execute(
        "UPDATE edge_grants SET state = 'made', reported_at = ?3
         WHERE edge_id = ?1 AND grant_id = ?2 AND state = 'requested'",
        params![edge, allow_id, now],
    )? > 0)
}

/// `GET allow-grants`: newest first.
pub fn list(
    c: &rusqlite::Connection,
    q: &GrantQuery,
    limit: usize,
    after: Option<&str>,
    now: &str,
) -> rusqlite::Result<(Vec<AllowGrant>, Option<String>)> {
    let mut st = c.prepare(&format!(
        "SELECT {COLUMNS}, g.requested_at || char(31) || g.edge_id || char(31) || g.grant_id AS k
         FROM edge_grants g
         WHERE (?1 IS NULL OR g.edge_id = ?1) AND (?2 IS NULL OR g.record_id = ?2) AND (?3 IS NULL OR k < ?3)
         ORDER BY k DESC"
    ))?;
    let mut rows = st.query(params![q.edge, q.record, after])?;
    // The state is worked out per row (expired from the time), so the filter is
    // here; grants are few per edge (bounded by the waiting cap and the retention window).
    let mut out: Vec<(String, AllowGrant)> = Vec::new();
    let mut more = false;
    while let Some(r) = rows.next()? {
        let g = row(r, now)?;
        if q.state.is_some_and(|s| s != g.state) {
            continue;
        }
        if out.len() == limit {
            more = true;
            break;
        }
        out.push((r.get(14)?, g));
    }
    let next = more.then(|| out.last().map(|(k, _)| k.clone())).flatten();
    Ok((out.into_iter().map(|(_, g)| g).collect(), next))
}
