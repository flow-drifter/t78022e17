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

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::{OptionalExtension, Transaction, params};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::json;

use picket_api::edge_config::{GRANT_MADE, GrantedAllow, MAX_GRANTED_ALLOWS};
use picket_api::edge_limits::{BYPASS_MAX_DURATION_S, BYPASS_MIN_DURATION_S};

use crate::alerts::{Alerts, Changes, RaiseSpec, Severity};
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
    /// The controller's ID of `device` now; null when none lists it. Filled by the API.
    pub device_id: Option<String>,
    pub target: String,
    pub subdomains: bool,
    pub block_id: Option<String>,
    pub profile: Option<String>,
    pub requested_at: String,
    pub expires_at: String,
    pub state: GrantState,
    /// Refused: the edge's code, `limit` (the edge holds as many allows as it keeps),
    /// `bypass_off` (a profile governing the device doesn't permit temporary allows now),
    /// `profile_gone` (the block's profile was deleted), `unknown_device` (the address
    /// belongs to another device now) or `invalid`.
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
    g.profile, g.requested_at, g.expires_at, g.state, g.refusal, g.reported_at, a.id";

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
        device_id: None,
        target: r.get(5)?,
        subdomains: r.get(6)?,
        block_id: r.get(7)?,
        profile: r.get(8)?,
        requested_at: r.get(9)?,
        expires_at,
        state,
        refusal: r.get(12)?,
        reported_at: r.get(13)?,
        alert_id: r.get(14)?,
    })
}

fn one(c: &rusqlite::Connection, edge: &str, id: &str, now: &str) -> rusqlite::Result<Option<AllowGrant>> {
    c.query_row(
        &format!(
            "SELECT {COLUMNS} FROM edge_grants g
             LEFT JOIN alerts a ON a.id = g.alert_id
             WHERE g.edge_id = ?1 AND g.grant_id = ?2"
        ),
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
    let (model, checked_revision) = state.config.model_at_revision().await?;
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
            let now = clock.now();
            let now_s = crate::util::ts(&now);
            let expires = crate::util::ts(
                &(now + jiff::SignedDuration::from_secs(crate::util::sat_i64(duration_s))),
            );
            let raw = crate::unifi::store::load_inputs_from(&tx)?;
            let inputs = crate::unifi::inputs_from_raw(raw, now);
            authorize_grant_create(
                &model,
                &inputs,
                &edge_s,
                &rec,
                &profile_id,
                duration_s,
            )?;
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

fn refusal_reason(code: &str) -> &'static str {
    match code {
        "limit" => "The edge reached its temporary-allow capacity limit.",
        "bypass_off" => "A governing profile no longer permits temporary allows.",
        "profile_gone" => "The block's profile no longer exists.",
        "unknown_device" => "The request's address no longer belongs to the same device.",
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

fn raise_refusal_alert_in(
    tx: &Transaction<'_>,
    alerts: &Alerts,
    m: &RefusalMeta<'_>,
    ch: &mut Changes,
) -> rusqlite::Result<Option<i64>> {
    let target_s = crate::util::sanitize_for_message(m.target, 120);
    let subject = m
        .device
        .map(|d| crate::util::sanitize_for_message(d, 64))
        .unwrap_or_else(|| crate::util::sanitize_for_message(m.source_addr, 64));
    let spec = RaiseSpec::new(
        "temporary_allow_refused",
        Severity::Warning,
        format!("temporary_allow_refused:{}:{}", m.edge, m.grant_id),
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
/// `made` or `refused`. Refusals raise a `temporary_allow_refused` alert linked via `alert_id`.
/// True when any changed (the config object no longer lists it).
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
                "UPDATE edge_grants SET state = 'made', reported_at = ?3
                 WHERE edge_id = ?1 AND grant_id = ?2 AND state = 'requested'",
                params![edge, id, now],
            )?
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
                "UPDATE edge_grants SET state = 'refused', refusal = ?3, reported_at = ?4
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

/// Authorises a new temporary-allow grant against `model` and `inputs` inside the committing
/// transaction. Fails closed on UniFi-backed edges when device identity (MAC), active assignment,
/// profile authorisation, or any governing profile's `temporary_allows` policy is missing.
fn authorize_grant_create(
    model: &crate::config::model::Model,
    inputs: &crate::unifi::Inputs,
    edge: &str,
    rec: &crate::logs::record::Rec,
    profile_id: &str,
    duration_s: u64,
) -> CoreResult<()> {
    let mut governing: BTreeSet<String> = BTreeSet::new();
    governing.insert(profile_id.to_owned());
    if inputs.controllers.contains_key(edge) {
        let Some(mac) = rec.mac.as_deref() else {
            return Err(CoreError::Forbidden(
                "the blocked query has no verified device MAC address under this gateway's UniFi controller"
                    .into(),
            ));
        };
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
        let (extra, authorised) = governing_profiles_for(
            &issued.assignment,
            inputs.snapshots.get(edge).map(|s| s.inventory.as_ref()),
            mac,
            rec.network.as_deref(),
            Some(rec.client_ip.as_str()),
            profile_id,
        );
        if !authorised {
            return Err(CoreError::Forbidden(format!(
                "device {mac:?} is no longer authorised for profile {profile_id:?}"
            )));
        }
        governing.extend(extra);
    }
    let mut min_max = BYPASS_MAX_DURATION_S;
    let mut limiting_profile = profile_id.to_owned();
    for gid in &governing {
        let Some(p) = model.profiles.get(gid) else {
            return Err(CoreError::ConflictCode(
                "profile_gone",
                format!("profile {gid:?} no longer exists"),
            ));
        };
        let temporary_allows = &p.edge.temporary_allows;
        let max_s = temporary_allows.max_duration.as_secs();
        if !temporary_allows.self_service || max_s == 0 {
            return Err(CoreError::Forbidden(format!(
                "profile {gid:?} doesn't permit temporary allows: the edge would \
                 revoke the allow at its next check"
            )));
        }
        if max_s < min_max {
            min_max = max_s;
            limiting_profile = gid.clone();
        }
    }
    if duration_s > min_max {
        return Err(CoreError::ConflictCode(
            "too_long",
            format!(
                "duration_s: at most {min_max} seconds (profile {limiting_profile:?} temporary_allows.max_duration)"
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
    if let Some(inv) = inventory {
        for c in inv.clients.iter().filter(|c| c.mac.eq_ignore_ascii_case(mac)) {
            if let Some(n) = c.network_id.as_deref() {
                nets.insert(Some(n.to_owned()));
            }
            for &ip in &c.ips {
                add_ip_networks(assignment, &mut nets, ip);
            }
        }
        for d in inv.devices.iter().filter(|d| d.mac.eq_ignore_ascii_case(mac)) {
            if d.ips.is_empty() {
                nets.insert(None);
            } else {
                for &ip in &d.ips {
                    add_ip_networks(assignment, &mut nets, ip);
                }
            }
        }
    }
    if let Some(n) = rec_network {
        nets.insert(Some(n.to_owned()));
    }
    if let Some(ip) = rec_ip.and_then(|s| s.parse::<std::net::IpAddr>().ok()) {
        add_ip_networks(assignment, &mut nets, ip);
    }
    if nets.is_empty() {
        nets.insert(None);
    }
    nets
}

/// Computes all current governing profiles for `mac` under `assignment` and whether `mac` is
/// still authorised to use `block_profile` (either as ordinary default or as an explicitly named
/// profile). Shared between `grants::create` and `grants::recheck_pending_in`.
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
    profile: Option<String>,
    expires_at: String,
}

enum PendingDecision {
    Refuse(&'static str),
    Allow { max_duration_s: u64 },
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
    let mut governing: BTreeSet<String> = BTreeSet::new();
    governing.insert(profile_id.to_owned());

    if inputs.controllers.contains_key(&row.edge_id) {
        let Some(mac) = row.device.as_deref() else {
            return PendingDecision::Refuse("unknown_device");
        };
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
            return PendingDecision::Refuse("bypass_off");
        };
        let (extra, authorised) = governing_profiles_for(
            &issued.assignment,
            inputs.snapshots.get(&row.edge_id).map(|s| s.inventory.as_ref()),
            mac,
            None,
            Some(row.client_ip.as_str()),
            profile_id,
        );
        if !authorised {
            return PendingDecision::Refuse("bypass_off");
        }
        governing.extend(extra);
    }

    let mut min_max = BYPASS_MAX_DURATION_S;
    for gid in &governing {
        let Some(p) = model.profiles.get(gid) else {
            return PendingDecision::Refuse("profile_gone");
        };
        let ta = &p.edge.temporary_allows;
        let max_s = ta.max_duration.as_secs().min(BYPASS_MAX_DURATION_S);
        if !ta.self_service || max_s == 0 {
            return PendingDecision::Refuse("bypass_off");
        }
        min_max = min_max.min(max_s);
    }
    PendingDecision::Allow {
        max_duration_s: min_max,
    }
}

/// Rechecks every pending (`requested`) grant against `model` and each edge's active UniFi
/// assignment across ALL governing profiles (both the block's profile and the device's current
/// UniFi-assigned profiles): refuses grants whose governing profile was removed, disabled
/// temporary allows, lacks verified identity/assignment, or revoked device authorisation, and
/// clamps `expires_at` to the shortest governing `max_duration`.
pub fn recheck_pending_in(
    tx: &Transaction<'_>,
    model: &crate::config::model::Model,
    now: jiff::Timestamp,
) -> anyhow::Result<bool> {
    let now_s = crate::util::ts(&now);
    let pending: Vec<PendingGrantRow> = {
        let mut st = tx.prepare(
            "SELECT edge_id, grant_id, device, client, profile, expires_at
             FROM edge_grants
             WHERE state = 'requested' AND expires_at > ?1",
        )?;
        let rows = st.query_map(params![&now_s], |r| {
            Ok(PendingGrantRow {
                edge_id: r.get(0)?,
                grant_id: r.get(1)?,
                device: r.get(2)?,
                client_ip: r.get(3)?,
                profile: r.get(4)?,
                expires_at: r.get(5)?,
            })
        })?;
        rows.collect::<rusqlite::Result<Vec<_>>>()?
    };
    if pending.is_empty() {
        return Ok(false);
    }
    let raw = crate::unifi::store::load_inputs_from(tx)?;
    let inputs = crate::unifi::inputs_from_raw(raw, now);
    let mut issued_by_edge: BTreeMap<String, Option<crate::unifi::Issued>> = BTreeMap::new();
    let mut changed = false;

    for row in &pending {
        match evaluate_pending_grant(row, model, &inputs, &mut issued_by_edge, now) {
            PendingDecision::Refuse(code) => {
                changed |= tx.execute(
                    "UPDATE edge_grants SET state = 'refused', refusal = ?3, reported_at = ?4
                     WHERE edge_id = ?1 AND grant_id = ?2 AND state = 'requested'",
                    params![row.edge_id, row.grant_id, code, now_s],
                )? > 0;
            }
            PendingDecision::Allow { max_duration_s } => {
                let capped = crate::util::ts(
                    &(now + jiff::SignedDuration::from_secs(crate::util::sat_i64(max_duration_s))),
                );
                if row.expires_at > capped {
                    changed |= tx.execute(
                        "UPDATE edge_grants SET expires_at = ?3
                         WHERE edge_id = ?1 AND grant_id = ?2 AND state = 'requested' AND expires_at > ?3",
                        params![row.edge_id, row.grant_id, capped],
                    )? > 0;
                }
            }
        }
    }
    Ok(changed)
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
                return Ok::<_, anyhow::Error>(Changes::default());
            }
            let mut ch = Changes::default();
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
                }
            }
            tx.commit()?;
            alerts.committed(&ch);
            Ok(ch)
        })
        .await;
    match res {
        Ok(ch) => state.alerts.announce(ch),
        Err(e) => tracing::warn!(error = %e, "linking temporary_allow_refused alerts failed"),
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
         LEFT JOIN alerts a ON a.id = g.alert_id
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
        out.push((r.get(15)?, g));
    }
    let next = more.then(|| out.last().map(|(k, _)| k.clone())).flatten();
    Ok((out.into_iter().map(|(_, g)| g).collect(), next))
}
