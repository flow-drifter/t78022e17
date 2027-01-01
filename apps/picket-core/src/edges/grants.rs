//! Temporary allows requested from core (`granted_allows`).
//!
//! - **Asked for** (`POST edges/{id}/allows`): lifts the block a query record logged (`record`)
//!   for `duration_s`, on the record's edge, for the verified device MAC that made the query. Core
//!   refuses what the edge would refuse or revoke at its next re-check: a record that is not a
//!   block with a `block_id` (409 `not_a_block`), a profile that is gone (409 `profile_gone`), a
//!   gateway with no configured UniFi controller or no active unexpired UniFi assignment (503), a
//!   query with no verified device MAC or of the gateway's own, an unauthorised device, or a governing profile that
//!   doesn't permit temporary allows (403 `forbidden`: `temporary_allows.self_service` is `false`
//!   or `max_duration` is below [`MIN_DURATION_S`]), or a duration over the governing
//!   `temporary_allows.max_duration` (409 `too_long`); a duration under [`MIN_DURATION_S`] or
//!   another edge's record is 422. While core holds a newer config back, the one the edge runs must
//!   permit the allow too, as the edge judges it by that one, and a refusal would be final (409
//!   `config_held`). One record has one live grant: asking again while one waits or
//!   is in force answers that one (`created: false`). At most [`MAX_WAITING`] grants wait per edge
//!   (409 `too_many_grants`).
//! - **Listed** in the edge's `granted_allows` while `requested`, unexpired and not revoked. It
//!   leaves the list once the edge reports it (`applied.grants`: made, or the code it refused it
//!   with; or an allow record under the grant's id), expires, or is revoked (the revoke list
//!   then carries its id, in case the edge made it meanwhile). A revoke is stored on the grant
//!   ([`revoked`], `state` and `revoked_at`), and a gateway-reported end is stored in `ended_at`
//!   and `end_action`: the `temp_allows` row goes with temporary-allow retention or ended-row
//!   pruning, and the grant must not come back or appear active when it does. If the edge reports
//!   that it activated a grant that was cancelled before delivery (`applied.grants: made` or an
//!   allow record), the grant transitions from `revoked` to `made` while keeping `revoked_at`, so
//!   `GET allow-grants` reports `allow_state: revoke_pending` (then `revoked`) matching
//!   `GET temp-allows`. Its id is the allow's id, so the edge never makes it twice and
//!   `GET temp-allows` lists the allow once the edge logs it.
//! - **Refused** by the edge (`applied.grants` code, final: the edge acts on a grant once) or by
//!   core when a profile or UniFi change leaves a waiting grant unpermitted ([`recheck_pending_in`]).
//!   A gateway may have made the allow from an earlier object before core's refusal reached it;
//!   once it reports so (`applied.grants: made` or an allow record), a core-refused grant is
//!   `made` like any other, its refusal and `temporary_allow_refused` alert withdrawn
//!   ([`gateway_made_core_refused`]). The allow then answers to the edge's own re-check after it
//!   activates the changed config, as every made allow does.
//! - **Read** with `GET allow-grants` (`requested`, `made`, `refused`, `expired`, `revoked`).

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::{OptionalExtension, Transaction, params};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::json;

use picket_api::edge_config::{GRANT_MADE, GrantedAllow, MAX_GRANTED_ALLOWS};
use picket_api::edge_limits::{BYPASS_MAX_DURATION_S, BYPASS_MIN_DURATION_S};
use picket_api::reason::Reason;

use crate::alerts::{Alerts, Changes, RaiseSpec, Severity, names};
use crate::error::{CoreError, CoreResult};
use crate::state::AppState;

/// Most grants waiting for one edge (the `granted_allows` an object carries).
pub const MAX_WAITING: usize = MAX_GRANTED_ALLOWS;
/// The shortest allow core asks for (1 minute).
pub const MIN_DURATION_S: u64 = BYPASS_MIN_DURATION_S;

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

/// Lifecycle of a `made` grant's allow on the edge.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum GrantAllowState {
    /// Acknowledged and active on the edge.
    Active,
    /// Revocation was requested and awaits gateway confirmation.
    RevokePending,
    /// Revocation was confirmed by the gateway (or the allow ended after revoke was requested).
    Revoked,
    /// Ended early on the gateway without an operator revoke request.
    Ended,
    /// Past its effective expiry time.
    Expired,
}

/// One governing profile evaluated for a temporary allow request.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct GoverningProfile {
    pub id: String,
    pub name: String,
    pub max_duration_s: u64,
}

/// Core's live temporary-allow eligibility evaluation for a blocked query record.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct TemporaryAllowEligibility {
    pub eligible: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub governing_profiles: Vec<GoverningProfile>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_duration_s: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limiting_profile: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limiting_profile_name: Option<String>,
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
    /// The device's verified MAC address from the blocked query.
    pub device: Option<String>,
    /// The controller's ID of `device` now; null when none lists it. Filled by the API.
    pub device_id: Option<String>,
    pub target: String,
    pub subdomains: bool,
    pub block_id: Option<String>,
    pub profile: Option<String>,
    pub requested_at: String,
    pub expires_at: String,
    pub state: GrantState,
    /// Post-acknowledgement lifecycle of a `made` grant's allow (`active`, `revoke_pending`,
    /// `revoked`, `ended`, or `expired`). Omitted for non-`made` grants.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_state: Option<GrantAllowState>,
    /// Latest expiry reported by the edge in `temp_allows`, when present on a `made` grant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_expires_at: Option<String>,
    /// Refused: the edge's code, `limit` (the edge holds as many allows as it keeps),
    /// `bypass_off` (a profile governing the device doesn't permit temporary allows now),
    /// `profile_gone` (the block's profile was deleted), `unknown_device` (the request names no
    /// device by its MAC address) or `invalid`.
    pub refusal: Option<String>,
    /// When the edge reported it made or refused it (or when core refused it on a profile change).
    pub reported_at: Option<String>,
    /// Refused: the alert created for this refusal, when recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alert_id: Option<i64>,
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
    g.profile, g.requested_at, g.expires_at, g.state, g.refusal, g.reported_at, a.id,
    g.revoked_at, g.ended_at, g.end_action, t.expires_at, t.ended_at, t.revoke_requested_at, t.revoke_acked_at";

/// SQL: the grant is listed in its edge's config object at `?now` (module docs). A revoked or
/// ended grant leaves `requested` immediately (`revoked()`, `logged_end()`).
const LISTED_SQL: &str = "g.state = 'requested' AND g.expires_at > ?now";

/// Effective expiry of a `made` grant: the gateway's latest reported `temp_allows.expires_at`,
/// falling back to `edge_grants.expires_at` before an allow record arrives.
const EFFECTIVE_EXPIRES_SQL: &str = "coalesce(t.expires_at, g.expires_at)";

fn effective_expires<'a>(grant_expires: &'a str, temp_expires: Option<&'a str>) -> &'a str {
    temp_expires.unwrap_or(grant_expires)
}

/// A waiting grant expires by `now`, an allow its edge made by `over_by` ([`crate::clock::Clock::over_by`]).
fn row(r: &rusqlite::Row<'_>, now: &str, over_by: &str) -> rusqlite::Result<AllowGrant> {
    let stored: String = r.get(11)?;
    let expires_at: String = r.get(10)?;
    let state = match stored.as_str() {
        "made" => GrantState::Made,
        "refused" => GrantState::Refused,
        "revoked" => GrantState::Revoked,
        _ if expires_at.as_str() <= now => GrantState::Expired,
        _ => GrantState::Requested,
    };
    let grant_revoked_at: Option<String> = r.get(15)?;
    let grant_ended_at: Option<String> = r.get(16)?;
    let grant_end_action: Option<String> = r.get(17)?;
    let temp_expires_at: Option<String> = r.get(18)?;
    let temp_ended_at: Option<String> = r.get(19)?;
    let revoke_requested_at: Option<String> = r.get(20)?;
    let revoke_acked_at: Option<String> = r.get(21)?;
    let ended_at = temp_ended_at.or(grant_ended_at);
    let (allow_state, allow_expires_at) = if state == GrantState::Made {
        let effective_expires = effective_expires(&expires_at, temp_expires_at.as_deref());
        let derived = if let Some(ended) = ended_at.as_deref() {
            if revoke_requested_at.is_some() || grant_revoked_at.is_some() {
                GrantAllowState::Revoked
            } else if match grant_end_action.as_deref() {
                Some("expired") => true,
                Some(_) => false,
                None => ended >= effective_expires,
            } {
                GrantAllowState::Expired
            } else {
                GrantAllowState::Ended
            }
        } else if revoke_requested_at.is_some() {
            if revoke_acked_at.is_some() {
                GrantAllowState::Revoked
            } else {
                GrantAllowState::RevokePending
            }
        } else if grant_revoked_at.is_some() {
            GrantAllowState::Revoked
        } else if effective_expires <= over_by {
            GrantAllowState::Expired
        } else {
            GrantAllowState::Active
        };
        (Some(derived), temp_expires_at)
    } else {
        (None, None)
    };
    Ok(AllowGrant {
        edge: r.get(0)?,
        id: r.get(1)?,
        record: r.get(2)?,
        source_addr: r.get(3)?,
        device: r.get(4)?,
        device_id: None,
        target: r.get(5)?,
        subdomains: r.get(6)?,
        block_id: r.get(7)?,
        profile: r.get(8)?,
        requested_at: r.get(9)?,
        expires_at,
        state,
        allow_state,
        allow_expires_at,
        refusal: r.get(12)?,
        reported_at: r.get(13)?,
        alert_id: r.get(14)?,
    })
}

fn one(
    c: &rusqlite::Connection,
    edge: &str,
    id: &str,
    now: &str,
    over_by: &str,
) -> rusqlite::Result<Option<AllowGrant>> {
    c.query_row(
        &format!(
            "SELECT {COLUMNS} FROM edge_grants g
             LEFT JOIN alerts a ON a.id = g.alert_id
             LEFT JOIN temp_allows t ON t.edge_id = g.edge_id AND t.allow_id = g.grant_id
             WHERE g.edge_id = ?1 AND g.grant_id = ?2"
        ),
        params![edge, id],
        |r| row(r, now, over_by),
    )
    .optional()
}

fn new_grant_id() -> String {
    format!("g-{:012x}", rand::random::<u64>() & 0xffff_ffff_ffff)
}

/// `POST edges/{id}/allows` (module docs).
pub async fn create(
    state: &crate::state::SharedState,
    edge: &str,
    body: GrantBody,
) -> CoreResult<GrantAnswer> {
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
    // Read first, and checked again in the transaction: so the publisher's decision below, whether it
    // holds a config back, is about this revision.
    let (model, checked_revision) = state.config.model_at_revision().await?;
    state
        .edges
        .publisher
        .render(state, Some(BTreeSet::from([edge.to_owned()])))
        .await?;
    let held = HeldPolicy::of(&state.edges.publisher, edge);
    let clock = state.clock.clone();
    let (edge_s, record) = (edge.to_string(), body.record.clone());
    let duration_s = body.duration_s;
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
            if crate::config::change::revision(&tx)? != checked_revision {
                return Err(CoreError::ConflictCode(
                    "config_changed",
                    "configuration changed while authorising this temporary allow; retry".into(),
                ));
            }
            // The end is a time of core's clock: with one that is behind, the edge ends the allow early or
            // doesn't make it.
            if !clock.synced() {
                return Err(CoreError::Unavailable(
                    "core's clock isn't synchronised yet, so it can't tell when a temporary allow \
                     ends. Try again once it is"
                        .into(),
                ));
            }
            let now = clock.now_noted();
            let (now_s, over_by) = (crate::util::ts(&now), clock.over_by());
            let raw = crate::unifi::store::load_inputs_from(&tx)?;
            let inputs = crate::unifi::inputs_from_raw(raw, now);
            authorize_grant_create(&tx, &model, &inputs, &edge_s, &rec, duration_s, held.as_ref())?;
            // Only after the check above: a duration without a limit overflows the timestamp.
            let expires = crate::util::ts(
                &(now + jiff::SignedDuration::from_secs(crate::util::sat_i64(duration_s))),
            );
            // One live grant per record: waiting, or made and not yet expired under its effective
            // expiry (matching `row()`).
            let live: Option<String> = tx
                .query_row(
                    &format!(
                        "SELECT g.grant_id
                         FROM edge_grants g
                         LEFT JOIN temp_allows t ON t.edge_id = g.edge_id AND t.allow_id = g.grant_id
                         WHERE g.edge_id = ?1 AND g.record_id = ?2
                           AND g.revoked_at IS NULL
                           AND g.ended_at IS NULL
                           AND t.revoke_requested_at IS NULL
                           AND t.ended_at IS NULL
                           AND (
                             (g.state = 'requested' AND g.expires_at > ?3)
                             OR (g.state = 'made' AND {EFFECTIVE_EXPIRES_SQL} > ?4)
                           )
                         ORDER BY g.requested_at DESC, g.grant_id DESC LIMIT 1"
                    ),
                    params![edge_s, record, now_s, over_by],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(id) = live {
                let grant = one(&tx, &edge_s, &id, &now_s, &over_by)?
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
                        "{MAX_WAITING} temporary allows already wait for this edge to make them; cancel one, or ask \
                         again once it has reported them"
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
            let device = rec.mac.as_deref().filter(|m| picket_api::unifi::is_mac(m));
            tx.execute(
                "INSERT INTO edge_grants(edge_id, grant_id, record_id, client, link, device, network, target, subdomains, block_id,
                    profile, block_time, requested_at, expires_at, state)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, 'requested')",
                params![
                    edge_s,
                    id,
                    record,
                    rec.client_ip,
                    rec.link.map(i64::from),
                    device,
                    rec.network,
                    rec.qname,
                    body.subdomains,
                    block_id,
                    profile_id,
                    rec.ts,
                    now_s,
                    expires
                ],
            )?;
            let grant = one(&tx, &edge_s, &id, &now_s, &over_by)?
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
                g.expires_at, g.requested_at
         FROM edge_grants g WHERE g.edge_id = ?1 AND {} ORDER BY g.requested_at, g.grant_id LIMIT ?3",
        LISTED_SQL.replace("?now", "?2")
    ))?;
    let rows = st.query_map(
        params![edge, now, crate::util::sat_i64(MAX_GRANTED_ALLOWS)],
        |r| {
            let ends = crate::util::parse_ts(&r.get::<_, String>(9)?);
            // Both by one clock, so right also where that was ahead.
            let asked = crate::util::parse_ts(&r.get::<_, String>(10)?);
            let duration = ends
                .zip(asked)
                .map(|(to, from)| to.duration_since(from).as_secs());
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
                expires_at: ends.map_or(0, |t| t.as_second()),
                duration_s: duration.and_then(|s| u64::try_from(s).ok()).unwrap_or(0),
            })
        },
    )?;
    rows.collect()
}

/// Ends the waiting grants that are dated ahead of `now` and whose time is over: they were asked for before
/// the clock's `last_step` ([`crate::clock::Clock::last_step`]), so it is once their duration has passed
/// since. The same can then be asked for again.
pub fn end_grants_dated_ahead(
    tx: &Transaction<'_>,
    now: jiff::Timestamp,
    last_step: jiff::Timestamp,
) -> rusqlite::Result<()> {
    let rows: Vec<(String, String, String, String)> = tx
        .prepare_cached(
            "SELECT edge_id, grant_id, requested_at, expires_at FROM edge_grants
             WHERE state = 'requested' AND requested_at > ?1",
        )?
        .query_map([crate::util::ts(&crate::clock::latest(now))], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
        })?
        .collect::<rusqlite::Result<_>>()?;
    for (edge, grant, requested, expires) in rows {
        let Some((from, to)) = crate::util::parse_ts(&requested).zip(crate::util::parse_ts(&expires)) else {
            continue;
        };
        let end = picket_api::time::saturating_add(last_step, to.duration_since(from));
        if end <= now {
            tx.execute(
                "UPDATE edge_grants SET requested_at = ?3, expires_at = ?4 WHERE edge_id = ?1 AND grant_id = ?2",
                params![
                    edge,
                    grant,
                    crate::util::ts(&last_step),
                    crate::util::ts(&end)
                ],
            )?;
        }
    }
    Ok(())
}

fn refusal_reason(code: &str) -> &'static str {
    match code {
        "limit" => "The edge reached its temporary-allow capacity limit.",
        "bypass_off" => {
            "The profile doesn't apply to the device now, or no longer permits temporary allows. The device may be on another network, or the gateway's UniFi data out of date. Ask again once the device is back."
        }
        "profile_gone" => "The block's profile no longer exists.",
        "unknown_device" => "The request names no device by its MAC address.",
        "invalid" => "The temporary allow request was invalid.",
        _ => "The edge refused the temporary allow request.",
    }
}

struct RefusalMeta<'a> {
    edge: &'a str,
    edge_name: &'a str,
    grant_id: &'a str,
    record: &'a str,
    device: Option<&'a str>,
    source_addr: &'a str,
    target: &'a str,
    profile: Option<&'a str>,
    code: &'a str,
}

/// The `temporary_allow_refused` alert's key for grant `grant_id` of `edge`; a recovery builds the
/// same key in SQL (`recovery::install`).
pub(crate) fn refusal_key(edge: &str, grant_id: &str) -> String {
    format!("temporary_allow_refused:{edge}:{grant_id}")
}

fn raise_refusal_alert_in(
    tx: &Transaction<'_>,
    alerts: &Alerts,
    m: &RefusalMeta<'_>,
    ch: &mut Changes,
) -> rusqlite::Result<Option<i64>> {
    let target_s = crate::util::sanitize_for_message(m.target, 120);
    let name = crate::unifi::topology::device_display_name(
        tx,
        &crate::logs::record::Rec {
            edge: m.edge.into(),
            ts: alerts.now_ts(),
            client_ip: m.source_addr.into(),
            mac: m.device.map(Into::into),
            ..Default::default()
        },
    )?;
    let subject = name.as_deref().or(m.device).unwrap_or(m.source_addr);
    let subject = crate::util::sanitize_for_message(subject, 128);
    let spec = RaiseSpec::new(
        "temporary_allow_refused",
        Severity::Warning,
        refusal_key(m.edge, m.grant_id),
        format!("Temporary allow refused for {subject} on {}", m.edge_name),
        json!({
            "edge": m.edge,
            "grant": m.grant_id,
            "record": m.record,
            "device": m.device,
            "source_addr": m.source_addr,
            "name": target_s,
            "profile": m.profile,
            "code": m.code,
            "reason": refusal_reason(m.code),
        }),
    )
    .edge(m.edge);
    Ok(alerts.raise_in(tx, &spec, ch)?.map(|a| a.id))
}

struct AckGrantMeta {
    record: String,
    device: Option<String>,
    source_addr: String,
    target: String,
    profile: Option<String>,
}

/// What an edge reported of its grants (`applied.grants`): each still `requested` becomes
/// `made` or `refused`, and a `revoked` grant reported `made` (cancelled before delivery while
/// the gateway activated it in flight) becomes `made` while preserving `revoked_at`, as does a
/// grant core refused meanwhile ([`gateway_made_core_refused`]). Refusals raise a
/// `temporary_allow_refused` alert linked via `alert_id`. True when any grant changed.
pub fn ack(
    tx: &Transaction<'_>,
    alerts: &Alerts,
    edge: &str,
    edge_name: &str,
    reported: &BTreeMap<String, String>,
    now: &str,
    ch: &mut Changes,
) -> rusqlite::Result<bool> {
    let mut changed = false;
    for (id, what) in reported.iter().take(MAX_GRANTED_ALLOWS) {
        let n = if what == GRANT_MADE {
            tx.execute(
                "UPDATE edge_grants SET state = 'made', reported_at = coalesce(reported_at, ?3)
                 WHERE edge_id = ?1 AND grant_id = ?2 AND state IN ('requested', 'revoked')",
                params![edge, id, now],
            )? + usize::from(gateway_made_core_refused(tx, alerts, edge, id, now, ch)?)
        } else {
            let meta = tx
                .query_row(
                    "SELECT record_id, device, client, target, profile FROM edge_grants
                     WHERE edge_id = ?1 AND grant_id = ?2 AND state = 'requested'",
                    params![edge, id],
                    |r| {
                        Ok(AckGrantMeta {
                            record: r.get(0)?,
                            device: r.get(1)?,
                            source_addr: r.get(2)?,
                            target: r.get(3)?,
                            profile: r.get(4)?,
                        })
                    },
                )
                .optional()?;
            let updated = tx.execute(
                "UPDATE edge_grants SET state = 'refused', refusal = ?3, refused_by = 'edge', reported_at = ?4
                 WHERE edge_id = ?1 AND grant_id = ?2 AND state = 'requested'",
                params![edge, id, what, now],
            )?;
            if updated > 0
                && let Some(m) = meta
                && let Some(alert_id) = raise_refusal_alert_in(
                    tx,
                    alerts,
                    &RefusalMeta {
                        edge,
                        edge_name,
                        grant_id: id,
                        record: &m.record,
                        device: m.device.as_deref(),
                        source_addr: &m.source_addr,
                        target: &m.target,
                        profile: m.profile.as_deref(),
                        code: what,
                    },
                    ch,
                )?
            {
                tx.execute(
                    "UPDATE edge_grants SET alert_id = ?3 WHERE edge_id = ?1 AND grant_id = ?2",
                    params![edge, id, alert_id],
                )?;
            }
            updated
        };
        changed |= n > 0;
    }
    Ok(changed)
}

/// What the profiles that govern a device allow: every one of them must permit temporary allows,
/// and the shortest `max_duration` counts.
struct EvaluatedPolicy {
    governing_profiles: Vec<GoverningProfile>,
    max_duration_s: u64,
    limiting_profile: String,
    limiting_profile_name: String,
}

/// Why the profiles that govern a device rule a temporary allow out.
enum PolicyRefusal {
    /// This governing profile no longer exists.
    ProfileGone(String),
    /// The device may no longer use the block's profile.
    NotAuthorised,
    /// This governing profile doesn't permit temporary allows.
    NotPermitted(String),
}

/// Whose temporary-allow settings count.
#[derive(Clone, Copy)]
enum PolicyOf<'a> {
    /// The saved configuration's.
    Saved(&'a crate::config::model::Model),
    /// A config's that an edge runs.
    Running(&'a picket_api::edge_config::EdgeConfig),
}

impl<'a> PolicyOf<'a> {
    fn of(self, profile: &str) -> Option<&'a picket_api::edge_config::TemporaryAllows> {
        match self {
            PolicyOf::Saved(m) => m.profiles.get(profile).map(|p| &p.edge.temporary_allows),
            PolicyOf::Running(c) => c.profiles.get(profile).map(|p| &p.temporary_allows),
        }
    }
}

/// The policy of an edge whose newest config core holds back.
pub struct HeldPolicy {
    /// Why core holds it.
    why: Reason,
    /// What the edge is served instead; `None` when it gets no policy, and so no grants.
    running: Option<std::sync::Arc<super::publish::Published>>,
}

impl HeldPolicy {
    /// `edge`'s, or `None` when core holds nothing back.
    pub fn of(publisher: &super::publish::Publisher, edge: &str) -> Option<Self> {
        let (served, decision) = publisher.served(edge);
        let held = decision.held?;
        Some(Self {
            why: held.message,
            running: served.filter(|_| decision.update.is_none()),
        })
    }

    fn refusal(&self, c: &rusqlite::Connection, what: &str) -> CoreError {
        CoreError::ConflictCode(
            "config_held",
            format!(
                "core holds back a newer configuration for this edge, and {what}. {}",
                names::held(Some(c), &self.why)
            ),
        )
    }

    /// What the config the edge runs allows `device`, under the assignment it was sent with.
    fn evaluate(
        &self,
        c: &rusqlite::Connection,
        model: &crate::config::model::Model,
        inputs: &crate::unifi::Inputs,
        issued: &crate::unifi::Issued,
        device: &GrantDevice<'_>,
        profile: &str,
    ) -> CoreResult<EvaluatedPolicy> {
        let Some(p) = &self.running else {
            return Err(self.refusal(c, "the edge gets no temporary allows meanwhile"));
        };
        let sent = match p.manifest.assignment.as_ref().filter(|l| l.id != issued.lease.id) {
            Some(l) => crate::unifi::store::assignment_body(c, &p.edge, &l.id)?
                .and_then(|(body, _)| serde_json::from_slice::<picket_api::unifi::Assignment>(&body).ok()),
            None => None,
        };
        let assignment = sent.as_ref().unwrap_or(&issued.assignment);
        let policy = PolicyOf::Running(&p.config);
        evaluate_governing(model, policy, inputs, &p.edge, assignment, device, profile)
            .map_err(|_| self.refusal(c, "the one it runs doesn't permit this temporary allow"))
    }
}

/// The device a temporary allow is for, as its query had it.
struct GrantDevice<'a> {
    mac: &'a str,
    network: Option<&'a str>,
    client_ip: &'a str,
}

/// Whether the profiles that govern `device` under `issued` (`block_profile` among them) permit a
/// temporary allow, and for how long at most. A new allow and the recheck of a waiting one both
/// ask this, so Core never makes an allow that it refuses at its next check.
fn evaluate_governing(
    model: &crate::config::model::Model,
    policy: PolicyOf<'_>,
    inputs: &crate::unifi::Inputs,
    edge: &str,
    assignment: &picket_api::unifi::Assignment,
    device: &GrantDevice<'_>,
    block_profile: &str,
) -> Result<EvaluatedPolicy, PolicyRefusal> {
    let (mut governing, authorised) = governing_profiles_for(
        assignment,
        inputs.snapshots.get(edge).map(|s| s.inventory.as_ref()),
        device.mac,
        device.network,
        Some(device.client_ip),
        block_profile,
    );
    if !authorised {
        return Err(PolicyRefusal::NotAuthorised);
    }
    governing.insert(block_profile.to_owned());
    let display_name = |id: &str| {
        model
            .profiles
            .get(id)
            .filter(|p| !p.name.is_empty())
            .map_or_else(|| id.to_owned(), |p| p.name.clone())
    };
    let mut eval = EvaluatedPolicy {
        governing_profiles: Vec::with_capacity(governing.len()),
        max_duration_s: BYPASS_MAX_DURATION_S,
        limiting_profile: block_profile.to_owned(),
        limiting_profile_name: display_name(block_profile),
    };
    for id in governing {
        let Some(allows) = policy.of(&id) else {
            return Err(PolicyRefusal::ProfileGone(id));
        };
        let max_duration_s = allows.max_duration.as_secs().min(BYPASS_MAX_DURATION_S);
        if !allows.self_service || max_duration_s < MIN_DURATION_S {
            return Err(PolicyRefusal::NotPermitted(id));
        }
        let name = display_name(&id);
        if max_duration_s < eval.max_duration_s {
            eval.max_duration_s = max_duration_s;
            eval.limiting_profile.clone_from(&id);
            eval.limiting_profile_name.clone_from(&name);
        }
        eval.governing_profiles.push(GoverningProfile {
            id,
            name,
            max_duration_s,
        });
    }
    Ok(eval)
}

/// Evaluates whether a temporary allow may be requested for `rec` on `edge` under `model` and
/// `inputs`, and under the config the edge runs while core holds a newer one back (`held`): the second
/// result, when that one permits less time. Shared between `POST edges/{id}/allows` enforcement and `GET logs/{id}` eligibility
/// preview so the UI never reimplements Core policy rules.
fn evaluate_grant_policy(
    c: &rusqlite::Connection,
    model: &crate::config::model::Model,
    inputs: &crate::unifi::Inputs,
    edge: &str,
    rec: &crate::logs::record::Rec,
    held: Option<&HeldPolicy>,
) -> CoreResult<(EvaluatedPolicy, Option<EvaluatedPolicy>)> {
    let has_block_id =
        rec.decision == "block" && rec.reason.as_ref().and_then(|r| r.block_id.as_deref()).is_some();
    if !has_block_id {
        return Err(CoreError::ConflictCode(
            "not_a_block",
            "the record is not a block with a block id: there is nothing to lift".into(),
        ));
    }
    let Some(profile_id) = rec.profile.as_deref() else {
        return Err(CoreError::ConflictCode(
            "profile_gone",
            "the record names no profile".into(),
        ));
    };
    if !model.profiles.contains_key(profile_id) {
        return Err(CoreError::ConflictCode(
            "profile_gone",
            format!("profile {profile_id:?} no longer exists"),
        ));
    }
    if !inputs.controllers.contains_key(edge) {
        return Err(CoreError::Unavailable(
            "the gateway has no configured UniFi controller; temporary allows require an active UniFi assignment"
                .into(),
        ));
    }
    let issued = model
        .edges
        .get(edge)
        .and_then(|edge_def| crate::unifi::issue(inputs, model, edge_def))
        .filter(|i| i.lease.expires_at > inputs.now.as_second())
        .ok_or_else(|| {
            CoreError::Unavailable(
                "the gateway's UniFi assignment is unavailable or expired; refresh the controller before granting temporary allows"
                    .into(),
            )
        })?;
    let Some(mac) = rec.mac.as_deref().filter(|m| picket_api::unifi::is_mac(m)) else {
        return Err(CoreError::Forbidden(
            "the blocked query has no verified device MAC address".into(),
        ));
    };
    if issued.assignment.device(mac).is_some_and(|d| d.is_gateway) {
        return Err(CoreError::Forbidden(
            "the query is the gateway's own: a temporary allow is for a device behind it".into(),
        ));
    }
    let device = GrantDevice {
        mac,
        network: rec.network.as_deref(),
        client_ip: &rec.client_ip,
    };
    let saved = PolicyOf::Saved(model);
    let eval = evaluate_governing(
        model,
        saved,
        inputs,
        edge,
        &issued.assignment,
        &device,
        profile_id,
    )
    .map_err(|refusal| match refusal {
        PolicyRefusal::ProfileGone(id) => {
            CoreError::ConflictCode("profile_gone", format!("profile {id:?} no longer exists"))
        }
        PolicyRefusal::NotAuthorised => CoreError::Forbidden(format!(
            "device {mac:?} is no longer authorised for profile {profile_id:?}"
        )),
        PolicyRefusal::NotPermitted(id) => CoreError::Forbidden(format!(
            "profile {id:?} doesn't permit temporary allows: the edge would \
             revoke the allow at its next check"
        )),
    })?;
    let running = held
        .map(|h| h.evaluate(c, model, inputs, &issued, &device, profile_id))
        .transpose()?
        .filter(|r| r.max_duration_s < eval.max_duration_s);
    Ok((eval, running))
}

/// Evaluates temporary-allow eligibility for a logged block record (`GET logs/{id}`).
pub fn eligibility_for_record(
    c: &rusqlite::Connection,
    model: &crate::config::model::Model,
    inputs: &crate::unifi::Inputs,
    rec: &crate::logs::record::Rec,
    held: Option<&HeldPolicy>,
) -> TemporaryAllowEligibility {
    match evaluate_grant_policy(c, model, inputs, &rec.edge, rec, held) {
        Ok((eval, running)) => {
            let eval = running.unwrap_or(eval);
            let limited = eval.max_duration_s < BYPASS_MAX_DURATION_S;
            TemporaryAllowEligibility {
                eligible: true,
                reason: None,
                governing_profiles: eval.governing_profiles,
                max_duration_s: Some(eval.max_duration_s),
                limiting_profile: limited.then_some(eval.limiting_profile),
                limiting_profile_name: limited.then_some(eval.limiting_profile_name),
            }
        }
        Err(err) => TemporaryAllowEligibility {
            eligible: false,
            reason: Some(err.to_string()),
            governing_profiles: Vec::new(),
            max_duration_s: None,
            limiting_profile: None,
            limiting_profile_name: None,
        },
    }
}

/// Authorises a new temporary-allow grant against `model` and `inputs` inside the committing
/// transaction. Fails closed when the gateway has no configured controller or active unexpired
/// UniFi assignment, or when device identity (verified MAC), profile authorisation, or any
/// governing profile's `temporary_allows` policy is missing.
fn authorize_grant_create(
    c: &rusqlite::Connection,
    model: &crate::config::model::Model,
    inputs: &crate::unifi::Inputs,
    edge: &str,
    rec: &crate::logs::record::Rec,
    duration_s: u64,
    held: Option<&HeldPolicy>,
) -> CoreResult<()> {
    let (eval, running) = evaluate_grant_policy(c, model, inputs, edge, rec, held)?;
    if duration_s > eval.max_duration_s {
        return Err(CoreError::ConflictCode(
            "too_long",
            format!(
                "duration_s: at most {} seconds (profile {:?} temporary_allows.max_duration)",
                eval.max_duration_s, eval.limiting_profile
            ),
        ));
    }
    if let (Some(h), Some(r)) = (held, running)
        && duration_s > r.max_duration_s
    {
        return Err(h.refusal(
            c,
            &format!(
                "the one it runs permits temporary allows of at most {} seconds",
                r.max_duration_s
            ),
        ));
    }
    Ok(())
}

fn add_ip_networks(
    assignment: &picket_api::unifi::Assignment,
    nets: &mut BTreeSet<Option<String>>,
    ip: std::net::IpAddr,
) {
    let ip = ip.to_canonical();
    for n in &assignment.networks {
        if n.subnets
            .iter()
            .filter_map(|s| s.parse::<ipnet::IpNet>().ok())
            .any(|net| net.contains(&ip))
        {
            nets.insert(Some(n.id.clone()));
        }
    }
}

fn collect_device_networks(
    assignment: &picket_api::unifi::Assignment,
    inventory: Option<&picket_api::unifi::SiteInventory>,
    mac: &str,
    rec_network: Option<&str>,
    rec_ip: Option<&str>,
) -> BTreeSet<Option<String>> {
    let mut nets: BTreeSet<Option<String>> = BTreeSet::new();
    let mut found_in_inventory = false;
    if let Some(inv) = inventory {
        for c in inv.clients.iter().filter(|c| c.mac.eq_ignore_ascii_case(mac)) {
            found_in_inventory = true;
            if let Some(n) = c.network_id.as_deref() {
                nets.insert(Some(n.to_owned()));
            }
            for &ip in &c.ips {
                add_ip_networks(assignment, &mut nets, ip);
            }
        }
        for d in inv.devices.iter().filter(|d| d.mac.eq_ignore_ascii_case(mac)) {
            found_in_inventory = true;
            if d.ips.is_empty() {
                nets.insert(None);
            } else {
                for &ip in &d.ips {
                    add_ip_networks(assignment, &mut nets, ip);
                }
            }
        }
    }
    if !found_in_inventory || nets.is_empty() {
        if let Some(n) = rec_network {
            nets.insert(Some(n.to_owned()));
        }
        if let Some(ip) = rec_ip.and_then(|s| s.parse::<std::net::IpAddr>().ok()) {
            add_ip_networks(assignment, &mut nets, ip);
        }
    }
    if nets.is_empty() {
        nets.insert(None);
    }
    nets
}

/// Computes all current governing profiles for `mac` under `assignment` and whether `mac` is
/// still authorised to use `block_profile` (either as ordinary default or as an explicitly named
/// profile).
fn governing_profiles_for(
    assignment: &picket_api::unifi::Assignment,
    inventory: Option<&picket_api::unifi::SiteInventory>,
    mac: &str,
    rec_network: Option<&str>,
    rec_ip: Option<&str>,
    block_profile: &str,
) -> (BTreeSet<String>, bool) {
    let nets = collect_device_networks(assignment, inventory, mac, rec_network, rec_ip);
    let mut governing = BTreeSet::new();
    let mut authorised = false;
    for net in &nets {
        let eff = picket_api::unifi::effective(
            assignment,
            picket_api::unifi::Source::Local {
                network: net.as_deref(),
                mac,
            },
        );
        if let Ok(ord) = &eff.ordinary {
            if ord.profile == block_profile {
                authorised = true;
            }
            governing.insert(ord.profile.clone());
        }
        if let Ok(named) = &eff.named
            && named.iter().any(|p| p == block_profile)
        {
            authorised = true;
        }
    }
    (governing, authorised)
}

struct PendingGrantRow {
    edge_id: String,
    grant_id: String,
    device: Option<String>,
    client_ip: String,
    network: Option<String>,
    profile: Option<String>,
    requested_at: String,
    expires_at: String,
}

enum PendingDecision {
    Refuse(&'static str),
    /// Judged again with the next UniFi read or change.
    Wait,
    Allow {
        max_duration_s: u64,
    },
}

fn evaluate_pending_grant(
    row: &PendingGrantRow,
    model: &crate::config::model::Model,
    inputs: &crate::unifi::Inputs,
    issued_by_edge: &mut BTreeMap<String, Option<crate::unifi::Issued>>,
    now: jiff::Timestamp,
) -> PendingDecision {
    let Some(profile_id) = row.profile.as_deref() else {
        return PendingDecision::Refuse("profile_gone");
    };
    if !model.profiles.contains_key(profile_id) {
        return PendingDecision::Refuse("profile_gone");
    }
    let issued = issued_by_edge
        .entry(row.edge_id.clone())
        .or_insert_with(|| {
            model
                .edges
                .get(&row.edge_id)
                .and_then(|def| crate::unifi::issue(inputs, model, def))
                .filter(|i| i.lease.expires_at > now.as_second())
        })
        .as_ref();
    let Some(issued) = issued else {
        // UniFi's data is there, but gives no assignment now: mostly it has ended, or the clock is wrong for a
        // moment. The edge makes no allow without one in force either, so nothing has to be final, unless the
        // block's own profile no longer permits it.
        let permits = PolicyOf::Saved(model)
            .of(profile_id)
            .is_some_and(|allows| allows.self_service && allows.max_duration.as_secs() >= MIN_DURATION_S);
        let read = inputs.controller(&row.edge_id).is_some() && inputs.snapshots.contains_key(&row.edge_id);
        return if permits && read {
            PendingDecision::Wait
        } else {
            PendingDecision::Refuse("bypass_off")
        };
    };
    let Some(mac) = row.device.as_deref().filter(|m| picket_api::unifi::is_mac(m)) else {
        return PendingDecision::Refuse("unknown_device");
    };
    let device = GrantDevice {
        mac,
        network: row.network.as_deref(),
        client_ip: &row.client_ip,
    };
    match evaluate_governing(
        model,
        PolicyOf::Saved(model),
        inputs,
        &row.edge_id,
        &issued.assignment,
        &device,
        profile_id,
    ) {
        Ok(eval) => PendingDecision::Allow {
            max_duration_s: eval.max_duration_s,
        },
        Err(PolicyRefusal::ProfileGone(_)) => PendingDecision::Refuse("profile_gone"),
        Err(PolicyRefusal::NotAuthorised | PolicyRefusal::NotPermitted(_)) => {
            PendingDecision::Refuse("bypass_off")
        }
    }
}

/// Rechecks every pending (`requested`) grant against `model` and each edge's active UniFi
/// assignment across ALL governing profiles (both the block's profile and the device's current
/// UniFi-assigned profiles): refuses grants whose governing profile was removed, disabled
/// temporary allows, lacks verified identity or UniFi data, or revoked device authorisation, and
/// clamps `expires_at` to the shortest governing `max_duration`. One whose edge has UniFi data that
/// gives no assignment now waits for the next read.
/// Returns the distinct edge IDs whose pending grants changed.
pub fn recheck_pending_in(
    tx: &Transaction<'_>,
    model: &crate::config::model::Model,
    now: jiff::Timestamp,
) -> anyhow::Result<Vec<String>> {
    let now_s = crate::util::ts(&now);
    let pending: Vec<PendingGrantRow> = {
        let mut st = tx.prepare(
            "SELECT edge_id, grant_id, device, client, network, profile, requested_at, expires_at
             FROM edge_grants
             WHERE state = 'requested' AND expires_at > ?1",
        )?;
        let rows = st.query_map(params![&now_s], |r| {
            Ok(PendingGrantRow {
                edge_id: r.get(0)?,
                grant_id: r.get(1)?,
                device: r.get(2)?,
                client_ip: r.get(3)?,
                network: r.get(4)?,
                profile: r.get(5)?,
                requested_at: r.get(6)?,
                expires_at: r.get(7)?,
            })
        })?;
        rows.collect::<rusqlite::Result<Vec<_>>>()?
    };
    if pending.is_empty() {
        return Ok(Vec::new());
    }
    let raw = crate::unifi::store::load_inputs_from(tx)?;
    let inputs = crate::unifi::inputs_from_raw(raw, now);
    let mut issued_by_edge: BTreeMap<String, Option<crate::unifi::Issued>> = BTreeMap::new();
    let mut changed_edges: BTreeSet<String> = BTreeSet::new();

    for row in &pending {
        match evaluate_pending_grant(row, model, &inputs, &mut issued_by_edge, now) {
            PendingDecision::Refuse(code) => {
                if tx.execute(
                    "UPDATE edge_grants SET state = 'refused', refusal = ?3, refused_by = 'core', reported_at = ?4
                     WHERE edge_id = ?1 AND grant_id = ?2 AND state = 'requested'",
                    params![row.edge_id, row.grant_id, code, now_s],
                )? > 0
                {
                    changed_edges.insert(row.edge_id.clone());
                }
            }
            PendingDecision::Wait => {}
            PendingDecision::Allow { max_duration_s } => {
                // One dated ahead keeps its duration, up to the longest allowed (`end_grants_dated_ahead`).
                let from = crate::util::parse_ts(&row.requested_at)
                    .filter(|t| *t > crate::clock::latest(now))
                    .unwrap_or(now);
                let capped = crate::util::ts(&picket_api::time::saturating_add(
                    from,
                    jiff::SignedDuration::from_secs(crate::util::sat_i64(max_duration_s)),
                ));
                if row.expires_at > capped
                    && tx.execute(
                        "UPDATE edge_grants SET expires_at = ?3
                         WHERE edge_id = ?1 AND grant_id = ?2 AND state = 'requested' AND expires_at > ?3",
                        params![row.edge_id, row.grant_id, capped],
                    )? > 0
                {
                    changed_edges.insert(row.edge_id.clone());
                }
            }
        }
    }
    Ok(changed_edges.into_iter().collect())
}

/// Like [`recheck_pending_in`], loading the committed configuration model from `tx` only when at
/// least one unexpired pending grant exists.
pub fn recheck_pending_for_stored_model_in(
    tx: &Transaction<'_>,
    now: jiff::Timestamp,
) -> anyhow::Result<Vec<String>> {
    let now_s = crate::util::ts(&now);
    let has_pending: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM edge_grants WHERE state = 'requested' AND expires_at > ?1)",
        params![&now_s],
        |r| r.get(0),
    )?;
    if !has_pending {
        return Ok(Vec::new());
    }
    let model = crate::config::store::load_model(tx)?;
    recheck_pending_in(tx, &model, now)
}

struct RefusalAlertRow {
    edge: String,
    edge_name: String,
    grant_id: String,
    record: String,
    device: Option<String>,
    source_addr: String,
    target: String,
    profile: Option<String>,
    code: String,
}

/// Raises and links `temporary_allow_refused` alerts for any refused grants without an `alert_id`
/// (e.g. pending grants refused directly by a profile update or deletion).
pub async fn link_refusal_alerts(state: &AppState) {
    let alerts = state.alerts.clone();
    let res = state
        .db
        .write(move |c| {
            let tx = c.transaction()?;
            let mut st = tx.prepare(
                "SELECT g.edge_id, coalesce(e.name, g.edge_id), g.grant_id, g.record_id, g.device, g.client,
                        g.target, g.profile, coalesce(g.refusal, 'bypass_off')
                 FROM edge_grants g
                 LEFT JOIN edges e ON e.id = g.edge_id
                 WHERE g.state = 'refused' AND g.alert_id IS NULL",
            )?;
            let rows: Vec<RefusalAlertRow> = st
                .query_map([], |r| {
                    Ok(RefusalAlertRow {
                        edge: r.get(0)?,
                        edge_name: r.get(1)?,
                        grant_id: r.get(2)?,
                        record: r.get(3)?,
                        device: r.get(4)?,
                        source_addr: r.get(5)?,
                        target: r.get(6)?,
                        profile: r.get(7)?,
                        code: r.get(8)?,
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            drop(st);
            if rows.is_empty() {
                return Ok::<_, anyhow::Error>((Changes::default(), BTreeSet::new()));
            }
            let mut ch = Changes::default();
            let mut edges = BTreeSet::new();
            for row in rows {
                if let Some(alert_id) = raise_refusal_alert_in(
                    &tx,
                    &alerts,
                    &RefusalMeta {
                        edge: &row.edge,
                        edge_name: &row.edge_name,
                        grant_id: &row.grant_id,
                        record: &row.record,
                        device: row.device.as_deref(),
                        source_addr: &row.source_addr,
                        target: &row.target,
                        profile: row.profile.as_deref(),
                        code: &row.code,
                    },
                    &mut ch,
                )? {
                    tx.execute(
                        "UPDATE edge_grants SET alert_id = ?3 WHERE edge_id = ?1 AND grant_id = ?2",
                        params![row.edge, row.grant_id, alert_id],
                    )?;
                    edges.insert(row.edge);
                }
            }
            tx.commit()?;
            alerts.committed(&ch);
            Ok((ch, edges))
        })
        .await;
    match res {
        Ok((ch, edges)) => {
            state.alerts.announce(ch);
            for edge in edges {
                state
                    .events
                    .coalesced()
                    .temp_allow(&edge, crate::web::events::AllowChange::Granted);
            }
        }
        Err(e) => tracing::warn!(error = %e, "linking temporary_allow_refused alerts failed"),
    }
}

/// Announces pending-grant changes (linking any refusal alerts and notifying live UI subscribers).
pub async fn notify_rechecked(state: &AppState, edges: &[String]) {
    if edges.is_empty() {
        return;
    }
    link_refusal_alerts(state).await;
    for edge in edges {
        state
            .events
            .coalesced()
            .temp_allow(edge, crate::web::events::AllowChange::Granted);
    }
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

/// Durable terminal markers stored on `edge_grants` so `temp_allows` retention or pruning
/// never allows a late record to revive an ended or already-revoked grant.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct GrantTerminal {
    pub revoked: bool,
    pub ended: bool,
}

/// Returns durable terminal markers for `(edge, allow_id)` when a matching grant exists.
pub(crate) fn terminal_state(
    tx: &Transaction<'_>,
    edge: &str,
    allow_id: &str,
) -> rusqlite::Result<Option<GrantTerminal>> {
    tx.query_row(
        "SELECT revoked_at IS NOT NULL, ended_at IS NOT NULL
         FROM edge_grants WHERE edge_id = ?1 AND grant_id = ?2",
        params![edge, allow_id],
        |r| {
            Ok(GrantTerminal {
                revoked: r.get(0)?,
                ended: r.get(1)?,
            })
        },
    )
    .optional()
}

/// Result of reconciling a grant row with an allow record from the gateway.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct LoggedOutcome {
    /// True when the grant left `requested` so `manifest.requests.granted_allows` must update.
    pub manifest_changed: bool,
    /// True when the grant's stored state transitioned to `made`.
    pub state_changed: bool,
}

/// The gateway reports it made grant `id` (`applied.grants: made` or an allow record) that core
/// refused on a profile or UniFi change while it waited: the gateway had made it from an earlier
/// object before the refusal reached it. The allow exists, so the grant is `made` (reported now),
/// and core's refusal never took effect: its code goes and its `temporary_allow_refused` alert is
/// deleted, as if core had heard of the allow first. The edge's re-check after it activates the
/// changed config then governs the allow, as it does every made allow. A grant the edge refused
/// stays refused. True when the grant changed.
fn gateway_made_core_refused(
    tx: &Transaction<'_>,
    alerts: &Alerts,
    edge: &str,
    id: &str,
    now: &str,
    ch: &mut Changes,
) -> rusqlite::Result<bool> {
    let n = tx.execute(
        "UPDATE edge_grants SET state = 'made', refusal = NULL, refused_by = NULL, alert_id = NULL,
            reported_at = ?3
         WHERE edge_id = ?1 AND grant_id = ?2 AND state = 'refused' AND refused_by = 'core'",
        params![edge, id, now],
    )?;
    if n == 0 {
        return Ok(false);
    }
    alerts.delete_by_key_in(tx, &refusal_key(edge, id), ch)?;
    Ok(true)
}

/// The edge logged allow `allow_id` (`created` or `changed`): a grant of that id still
/// `requested` or `revoked` (cancelled before delivery while the gateway activated it in flight)
/// becomes `made`, preserving `revoked_at` and any earlier `reported_at`, as does one core
/// refused meanwhile ([`gateway_made_core_refused`]).
pub(crate) fn logged_activation(
    tx: &Transaction<'_>,
    alerts: &Alerts,
    edge: &str,
    allow_id: &str,
    now: &str,
    ch: &mut Changes,
) -> rusqlite::Result<LoggedOutcome> {
    let was_requested: bool = tx
        .query_row(
            "SELECT state = 'requested' FROM edge_grants WHERE edge_id = ?1 AND grant_id = ?2",
            params![edge, allow_id],
            |r| r.get(0),
        )
        .optional()?
        .unwrap_or(false);
    let updated = tx.execute(
        "UPDATE edge_grants SET state = 'made', reported_at = coalesce(reported_at, ?3)
         WHERE edge_id = ?1 AND grant_id = ?2 AND state IN ('requested', 'revoked')",
        params![edge, allow_id, now],
    )? + usize::from(gateway_made_core_refused(tx, alerts, edge, allow_id, now, ch)?);
    Ok(LoggedOutcome {
        manifest_changed: was_requested && updated > 0,
        state_changed: updated > 0,
    })
}

/// The edge logged a terminal end (`revoked` or `expired`) for `allow_id`: records `ended_at` and
/// `end_action` on any grant of that id the edge did not refuse and transitions `requested`,
/// `revoked` or core-refused ([`gateway_made_core_refused`]) to `made` so the manifest stops
/// listing it and `GET allow-grants` reflects the terminal state even after `temp_allows`
/// retention or pruning. True when the grant left `requested` so
/// `manifest.requests.granted_allows` must update.
#[expect(
    clippy::too_many_arguments,
    reason = "an end record's fields, and the alerts a withdrawn core refusal deletes"
)]
pub(crate) fn logged_end(
    tx: &Transaction<'_>,
    alerts: &Alerts,
    edge: &str,
    allow_id: &str,
    end_action: &str,
    ended_at: &str,
    now: &str,
    ch: &mut Changes,
) -> rusqlite::Result<bool> {
    let prev: Option<String> = tx
        .query_row(
            "SELECT state FROM edge_grants WHERE edge_id = ?1 AND grant_id = ?2",
            params![edge, allow_id],
            |r| r.get(0),
        )
        .optional()?;
    let Some(prev) = prev else {
        return Ok(false);
    };
    if prev == "refused" && !gateway_made_core_refused(tx, alerts, edge, allow_id, now, ch)? {
        return Ok(false);
    }
    let updated = tx.execute(
        "UPDATE edge_grants
         SET state = 'made',
             reported_at = coalesce(reported_at, ?3),
             ended_at = coalesce(ended_at, ?4),
             end_action = coalesce(end_action, ?5)
         WHERE edge_id = ?1 AND grant_id = ?2 AND state IN ('requested', 'revoked', 'made')",
        params![edge, allow_id, now, ended_at, end_action],
    )?;
    Ok(prev == "requested" && updated > 0)
}

/// `GET allow-grants`: newest first.
pub fn list(
    c: &rusqlite::Connection,
    q: &GrantQuery,
    limit: usize,
    after: Option<&str>,
    clock: &crate::clock::Clock,
) -> rusqlite::Result<(Vec<AllowGrant>, Option<String>)> {
    let (now, over_by) = (clock.now_ts(), clock.over_by());
    let mut st = c.prepare(&format!(
        "SELECT {COLUMNS}, g.requested_at || char(31) || g.edge_id || char(31) || g.grant_id AS k
         FROM edge_grants g
         LEFT JOIN alerts a ON a.id = g.alert_id
         LEFT JOIN temp_allows t ON t.edge_id = g.edge_id AND t.allow_id = g.grant_id
         WHERE (?1 IS NULL OR g.edge_id = ?1) AND (?2 IS NULL OR g.record_id = ?2) AND (?3 IS NULL OR k < ?3)
         ORDER BY k DESC"
    ))?;
    let mut rows = st.query(params![q.edge, q.record, after])?;
    // The state is worked out per row (expired from the time), so the filter is
    // here; grants are few per edge (bounded by the waiting cap and the retention window).
    let mut out: Vec<(String, AllowGrant)> = Vec::new();
    let mut more = false;
    while let Some(r) = rows.next()? {
        let g = row(r, &now, &over_by)?;
        if q.state.is_some_and(|s| s != g.state) {
            continue;
        }
        if out.len() == limit {
            more = true;
            break;
        }
        out.push((r.get(22)?, g));
    }
    let next = more.then(|| out.last().map(|(k, _)| k.clone())).flatten();
    Ok((out.into_iter().map(|(_, g)| g).collect(), next))
}

#[cfg(test)]
mod tests {
    use picket_api::unifi::{Assignment, ClientInfo, NetworkAssignment, SiteInventory};

    use super::*;

    /// Whether a client the inventory doesn't list may have a temporary allow goes by the network and the
    /// address of its record: the client is unknown there, not gone.
    #[test]
    fn a_client_left_out_is_judged_by_its_record() {
        const MAC: &str = "aa:00:00:00:00:02";
        let network = |id: &str, subnet: &str, profile: &str| NetworkAssignment {
            id: id.into(),
            subnets: vec![subnet.into()],
            profile: Some(profile.into()),
            ..Default::default()
        };
        let assignment = Assignment {
            networks: vec![
                network("lan", "192.168.1.1/24", "home"),
                network("iot", "192.168.20.1/24", "things"),
            ],
            ..Default::default()
        };
        let listed = SiteInventory {
            clients: vec![ClientInfo {
                mac: MAC.into(),
                network_id: Some("lan".into()),
                ips: vec!["192.168.1.20".parse().unwrap()],
                ..Default::default()
            }],
            ..Default::default()
        };
        let left_out = SiteInventory {
            clients_left_out: 1,
            ..Default::default()
        };
        let allowed = |inv: &SiteInventory, (network, ip), profile: &str| {
            governing_profiles_for(&assignment, Some(inv), MAC, Some(network), Some(ip), profile).1
        };
        let (lan, iot) = (("lan", "192.168.1.20"), ("iot", "192.168.20.20"));
        for (record, home, things) in [(lan, true, false), (iot, false, true)] {
            assert_eq!(allowed(&left_out, record, "home"), home);
            assert_eq!(allowed(&left_out, record, "things"), things);
        }
        // A listed one goes by where UniFi has it, whatever its record says.
        assert!(allowed(&listed, iot, "home") && !allowed(&listed, iot, "things"));
    }
}
