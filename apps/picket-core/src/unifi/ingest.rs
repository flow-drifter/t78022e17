//! `POST /v1/unifi/inventory`: an edge's read of its own controller (module docs of
//! [`crate::unifi`]). Gzip JSON (`Content-Encoding: gzip`) or plain JSON, at most
//! [`MAX_INVENTORY_BYTES`] decoded.
//!
//! Answers: `200` [`InventoryAck`]; `400` `bad_body` (unreadable, not an inventory); `403`
//! `no_controller` (the edge has no controller); `409`
//! `stale_generation` (read under a controller since replaced: the edge reads again under the new
//! one); `413` `too_large` (its bytes, or its JSON values, counted before any is parsed: [`picket_api::unifi::inventory_fits`],
//! which the edge checks too); `422` `invalid` (past a bound, a malformed id or MAC, a duplicate, a
//! membership its two sides disagree on) or `future` (dated ahead of core's clock); `503`
//! `clock_unsynced` (core can't date the read: the edge sends it again), `busy` (the edge's last
//! upload is still being stored: [`one_upload`]) or `unavailable`.
//!
//! While core's clock isn't synchronised, it takes only a read whose edge has a synchronised clock
//! that agrees with core's to within [`super::MAX_SKEW_S`], and dates it by that clock. Refusing every read could last for
//! ever: core may need this edge's DNS to find its time servers, and the edge refuses DNS until a
//! new read renews its assignment (docs/clocks-and-lan-ca.md).
//!
//! The controller and its generation are checked in the transaction that stores the read, so a
//! read made before the controller changed never lands in the new one's snapshot. A read is
//! stored once by its id. A complete read replaces the edge's snapshot only when its last read
//! is older (or dated ahead of core, after its clock was set back), and only when it kept every
//! capability that snapshot's read had (`capability_lost` otherwise): a read sent again, late or
//! from a clock ahead can't renew a lease, and losing client groups, device tags or adoption
//! never widens what the snapshot grants. A complete read of another console than the
//! snapshot's ([`super::store::console`]) starts a new controller generation (`stale_generation`):
//! what was proven of the old one never carries over. After a change of only the address, the first read
//! there that shows the same console lets the edge write again.

use axum::Extension;
use axum::Json;
use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use picket_api::edge_limits::Shape;
use picket_api::unifi::{CLOCK_UNSYNCED, INVENTORY_SHAPE, Inventory, InventoryAck, MAX_INVENTORY_BYTES};
use rusqlite::OptionalExtension;
use serde_json::json;

use super::store::Console;

use crate::alerts::{RaiseSpec, Severity};
use crate::edge_api::EdgePeer;
use crate::edge_api::api::{BODY_DEADLINE, BodyError, error, read_capped, refused_since};
use crate::error::CoreError;
use crate::state::SharedState;

/// The alert a read core refuses to store raises, per edge; a stored complete read newer than
/// every other complete read resolves it.
pub const READ_FAILED: &str = "unifi_read_failed";

pub(super) const NO_CONTROLLER: &str = "no_controller";
const STALE_GENERATION: &str = "stale_generation";
/// The code a complete read that lost a capability its edge's snapshot had raises.
pub const CAPABILITY_LOST: &str = "capability_lost";

pub(super) fn no_controller() -> Response {
    error(
        StatusCode::FORBIDDEN,
        NO_CONTROLLER,
        "this edge has no UniFi controller",
    )
}

pub(super) fn retry(mut r: Response) -> Response {
    r.headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from_static("10"));
    r
}

/// The answer to an upload core's own clock can't date.
pub(super) fn clock_unsynced(what: &str) -> Response {
    retry(error(
        StatusCode::SERVICE_UNAVAILABLE,
        CLOCK_UNSYNCED,
        format!("core's clock isn't synchronised, so it can't date the {what}"),
    ))
}

/// Runs `upload`, which reads and stores one of `peer`'s UniFi uploads, once the one before it has
/// ended (`503` `busy` when that takes too long). It then runs to its end even when the edge hangs
/// up: what it has read stays in memory until it is stored, so only then may the next one start.
/// Uploads of another `kind` have a turn of their own.
pub(super) async fn one_upload(
    state: &SharedState,
    kind: &str,
    peer: &EdgePeer,
    upload: impl Future<Output = Response> + Send + 'static,
) -> Response {
    // An edge's log batches have a turn of their own: a backlog of them never delays a read.
    let Ok(turn) = state.logs.admit(&format!("{kind}/{}", peer.edge_id)).await else {
        return retry(error(
            StatusCode::SERVICE_UNAVAILABLE,
            "busy",
            "core is still storing this edge's last UniFi upload",
        ));
    };
    let done = tokio::spawn(async move {
        let _turn = turn;
        upload.await
    });
    done.await
        .unwrap_or_else(|_| retry(error(StatusCode::SERVICE_UNAVAILABLE, "unavailable", "try again")))
}

/// A kind of UniFi upload, for [`decode_upload`].
pub(super) struct Kind {
    /// What a refusal calls it.
    pub what: &'static str,
    /// And what the body should have been.
    pub of: &'static str,
    pub shape: Shape,
}

/// Shared preamble of the UniFi uploads: verifies the edge has a controller, reads the bounded
/// (optionally gzip) body, checks `refused_since`, counts the JSON's values before it decodes them
/// as `T`, and runs `finish` on a blocking thread.
pub(super) async fn decode_upload<T, F, O>(
    state: &SharedState,
    peer: &EdgePeer,
    headers: &HeaderMap,
    body: Body,
    Kind { what, of, shape }: Kind,
    finish: F,
) -> Result<O, Response>
where
    T: serde::de::DeserializeOwned,
    F: FnOnce(T) -> Result<O, (StatusCode, &'static str, String)> + Send + 'static,
    O: Send + 'static,
{
    let edge = peer.edge_id.clone();
    let controller = state
        .db
        .read(move |c| super::store::controller(c, &edge).map_err(CoreError::from))
        .await
        .map_err(|e| {
            tracing::warn!(error = %e, "reading the UniFi controller failed");
            retry(error(StatusCode::SERVICE_UNAVAILABLE, "unavailable", "try again"))
        })?;
    // Checked again when the payload is stored.
    if controller.is_none() {
        return Err(no_controller());
    }
    let gzip = headers
        .get(header::CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("gzip"));
    let bytes = match tokio::time::timeout(BODY_DEADLINE, read_capped(body, MAX_INVENTORY_BYTES)).await {
        Err(_) => {
            return Err(error(
                StatusCode::REQUEST_TIMEOUT,
                "timeout",
                format!("the {what} arrived too slowly"),
            ));
        }
        Ok(Err(BodyError::TooLarge)) => {
            return Err(error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "too_large",
                format!("the {what} is too large"),
            ));
        }
        Ok(Err(BodyError::Unreadable)) => {
            return Err(error(
                StatusCode::BAD_REQUEST,
                "bad_body",
                "the body couldn't be read",
            ));
        }
        Ok(Ok(b)) => b,
    };
    if let Some(r) = refused_since(state, peer).await {
        return Err(r);
    }
    let parsed = tokio::task::spawn_blocking(move || -> Result<O, (StatusCode, &'static str, String)> {
        let raw = if gzip {
            crate::logs::decode::gunzip(&bytes, MAX_INVENTORY_BYTES).map_err(|e| match e {
                crate::logs::decode::BatchError::TooLarge => (
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "too_large",
                    format!("the {what} is too large"),
                ),
                other => (
                    StatusCode::BAD_REQUEST,
                    "bad_body",
                    format!("the body isn't gzip within bounds: {other}"),
                ),
            })?
        } else {
            bytes.to_vec()
        };
        shape.check(&raw).map_err(|e| {
            (
                StatusCode::PAYLOAD_TOO_LARGE,
                "too_large",
                format!("the {what} is too large: {e}"),
            )
        })?;
        let val: T = serde_json::from_slice(&raw)
            .map_err(|e| (StatusCode::BAD_REQUEST, "bad_body", format!("not {of}: {e}")))?;
        finish(val)
    })
    .await;
    match parsed {
        Ok(Ok(out)) => Ok(out),
        Ok(Err((status, code, message))) => Err(error(status, code, message)),
        Err(_) => Err(retry(error(
            StatusCode::SERVICE_UNAVAILABLE,
            "unavailable",
            "try again",
        ))),
    }
}

pub async fn inventory(
    State(state): State<SharedState>,
    Extension(peer): Extension<EdgePeer>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let take = take_inventory(state.clone(), peer.clone(), headers, body);
    one_upload(&state, "unifi", &peer, take).await
}

async fn take_inventory(state: SharedState, peer: EdgePeer, headers: HeaderMap, body: Body) -> Response {
    let (dir, edge) = (super::pictures::dir(&state), peer.edge_id.clone());
    let (inv, needs) = match decode_upload(
        &state,
        &peer,
        &headers,
        body,
        Kind {
            what: "read",
            of: "an inventory",
            shape: INVENTORY_SHAPE,
        },
        move |mut inv: Inventory| {
            inv.check()
                .map_err(|e| (StatusCode::UNPROCESSABLE_ENTITY, "invalid", e))?;
            let needs = super::pictures::resolve(&dir, &edge, &mut inv);
            Ok((inv, needs))
        },
    )
    .await
    {
        Ok(v) => v,
        Err(r) => return r,
    };
    // One reading of the clock dates the whole read, so a step meanwhile can't separate the check
    // from what is stored.
    let (synced, now) = (state.clock.synced(), state.clock.now());
    if !synced {
        let off = inv.observed_at.as_second().abs_diff(now.as_second());
        if !inv.clock_synced || off > super::MAX_SKEW_S.unsigned_abs() {
            state.unifi.note_clock_refusal(&peer.edge_id, true);
            return clock_unsynced("read");
        }
    }
    if inv.clock_synced {
        let ahead = now.as_second().saturating_add(super::MAX_SKEW_S);
        if inv.observed_at.as_second() > ahead || inv.started_at.as_second() > ahead {
            return error(
                StatusCode::UNPROCESSABLE_ENTITY,
                "future",
                "the read is dated ahead of core's clock",
            );
        }
    }
    let complete = inv.complete;
    let is_multi_site = inv
        .error
        .as_ref()
        .is_some_and(|e| e.code == picket_api::unifi::MULTI_SITE);
    match store(&state, &peer.edge_id, &peer.fingerprint, inv, now, synced).await {
        Ok(Some(mut ack)) => {
            state.unifi.note_clock_refusal(&peer.edge_id, false);
            // One that isn't stored may still have proven the console.
            if complete || is_multi_site {
                state.edges.publisher.trigger(Some(&peer.edge_id));
            }
            if ack.stored {
                let (dir, edge) = (super::pictures::dir(&state), peer.edge_id.clone());
                let pictures = std::sync::Arc::clone(&state.unifi.pictures);
                match tokio::task::spawn_blocking(move || pictures.wanted(&dir, &edge, &needs, now)).await {
                    Ok(Ok(wanted)) => ack.pictures = wanted,
                    Ok(Err(e)) => {
                        tracing::info!(error = %format!("{e:#}"), "asking for no pictures of UniFi devices");
                    }
                    Err(_) => {}
                }
            }
            (StatusCode::OK, Json(ack)).into_response()
        }
        Ok(None) => crate::edge_api::api::key_gone(),
        Err(CoreError::ConflictCode(NO_CONTROLLER, _)) => no_controller(),
        Err(CoreError::ConflictCode(CLOCK_UNSYNCED, _)) => {
            state.unifi.note_clock_refusal(&peer.edge_id, true);
            clock_unsynced("read")
        }
        Err(CoreError::ConflictCode(STALE_GENERATION, m)) => {
            // The edge gets the generation in force.
            state.edges.publisher.trigger(Some(&peer.edge_id));
            error(StatusCode::CONFLICT, STALE_GENERATION, m)
        }
        Err(e) => {
            tracing::warn!(edge = %peer.edge_id, error = %e, "a UniFi read wasn't stored; the edge sends it again");
            retry(error(
                StatusCode::SERVICE_UNAVAILABLE,
                "unavailable",
                e.to_string(),
            ))
        }
    }
}

fn lost_capability(had: &picket_api::unifi::Capabilities, now: &picket_api::unifi::Capabilities) -> bool {
    (had.groups && !now.groups) || (had.tags && !now.tags) || (had.adoption && !now.adoption)
}

/// Stores a read checked at `now` on a clock that was `synced` or not (module docs), returning
/// `Ok(None)` when `key` no longer belongs to `edge`.
async fn store(
    state: &SharedState,
    edge: &str,
    key: &str,
    mut inv: Inventory,
    now: jiff::Timestamp,
    synced: bool,
) -> Result<Option<InventoryAck>, CoreError> {
    let edge_name = state.edges.hub.name_of(edge).unwrap_or_else(|| edge.to_owned());
    let edge_id = edge.to_owned();
    let edge = edge.to_owned();
    let key = key.to_owned();
    let alerts = state.alerts.clone();
    let Some((ack, ch, generation, candidate_deleted, grant_edges, console_changed)) = state
        .db
        .write(move |c| {
            let tx = c.transaction()?;
            if !crate::edges::status::key_holds(&tx, &edge, &key)? {
                return Ok::<_, CoreError>(None);
            }
            let mut ack = InventoryAck {
                read_id: inv.read_id.clone(),
                stored: false,
                unclear: None,
                pictures: Vec::new(),
            };
            // The controller as this transaction sees it: one replaced since the read was made
            // never takes it.
            let Some(mut controller) = super::store::controller(&tx, &edge)? else {
                return Err(CoreError::ConflictCode(NO_CONTROLLER, String::new()));
            };
            if controller.generation != inv.generation || controller.url != inv.url {
                return Err(CoreError::ConflictCode(
                    STALE_GENERATION,
                    "the read was made under a controller or an address since replaced".into(),
                ));
            }
            // A snapshot dated ahead of core's clock gives way to any read, since that clock was
            // set back. Unsynchronised, it may as well be wrong now and the snapshot the newer.
            if !synced && snapshot_time(&tx, &edge)?.is_some_and(|o| ahead_of(o, now)) {
                return Err(CoreError::ConflictCode(CLOCK_UNSYNCED, String::new()));
            }
            // Another console is another controller: its generation starts anew, so nothing proven of
            // the old one (snapshot, writes, topology, NAT rules) carries over, and the edge reads
            // again under the new one.
            let whole = inv.complete;
            let same = judge_console(&tx, &mut controller, &mut inv)?;
            ack.unclear = inv.error.clone().filter(|_| whole);
            if !same {
                let ch = start_anew(&tx, &alerts, now, &edge, &edge_name)?;
                let grant_edges = crate::edges::grants::recheck_pending_for_stored_model_in(&tx, now)?;
                tx.commit()?;
                alerts.committed(&ch);
                return Ok(Some((
                    ack,
                    ch,
                    controller.generation,
                    std::collections::BTreeSet::new(),
                    grant_edges,
                    true,
                )));
            }
            if super::store::read_known(&tx, &inv.read_id)? {
                return Ok(Some((
                    ack,
                    crate::alerts::Changes::default(),
                    controller.generation,
                    std::collections::BTreeSet::new(),
                    Vec::new(),
                    false,
                )));
            }
            let observed = if !synced {
                // The edge's clock is the synchronised one: clamped to core's, which may be behind,
                // this read would lose its place to an older one that arrives later.
                inv.observed_at
            } else if inv.clock_synced {
                picket_api::time::clamp_to_now(inv.observed_at, now)
            } else {
                now
            };
            let started = if inv.clock_synced {
                picket_api::time::clamp_to_now(inv.started_at, observed)
            } else {
                observed
            };
            let (started_s, observed_s, now_s) = (
                crate::util::ts(&started),
                crate::util::ts(&observed),
                crate::util::ts(&now),
            );
            super::store::insert_read(&tx, &edge, &inv, &started_s, &observed_s, &now_s)?;
            let mut ch = crate::alerts::Changes::default();
            let ctx = IngestCtx {
                alerts: &alerts,
                controller: &controller,
                edge: &edge,
                edge_name: &edge_name,
                observed,
                observed_s: &observed_s,
                now,
            };
            let (stored, reject, enriched, candidate_deleted) =
                store_complete_site(&tx, &ctx, &inv, &mut ch)?;
            ack.stored = stored;
            if inv
                .error
                .as_ref()
                .is_some_and(|e| e.code == picket_api::unifi::MULTI_SITE)
            {
                // Without proof it may be another console's.
                if controller.proven() {
                    super::store::set_multi_site_refused(&tx, &edge, true)?;
                }
            } else if stored {
                super::store::set_multi_site_refused(&tx, &edge, false)?;
            }
            let grant_edges = if stored {
                crate::edges::grants::recheck_pending_for_stored_model_in(&tx, now)?
            } else {
                Vec::new()
            };
            super::store::prune_reads(&tx, &edge)?;
            record_read_alert(&tx, &ctx, &inv, stored, reject, &mut ch)?;
            tx.commit()?;
            alerts.committed(&ch);
            alerts.evidence_changed(c, &enriched);
            Ok(Some((
                ack,
                ch,
                controller.generation,
                candidate_deleted,
                grant_edges,
                false,
            )))
        })
        .await?
    else {
        return Ok(None);
    };
    crate::edges::grants::notify_rechecked(state, &grant_edges).await;
    state.alerts.announce(ch);
    if console_changed {
        return Err(CoreError::ConflictCode(
            STALE_GENERATION,
            "another console answers: it is read again under a new generation".into(),
        ));
    }
    if !candidate_deleted.is_empty() {
        retire_deleted_networks(state, &edge_id, &generation, &candidate_deleted).await;
    }
    Ok(Some(ack))
}

/// Starts a new controller generation for `edge`, and says at once which networks lose their settings with it.
fn start_anew(
    tx: &rusqlite::Transaction<'_>,
    alerts: &crate::alerts::Alerts,
    now: jiff::Timestamp,
    edge: &str,
    edge_name: &str,
) -> Result<crate::alerts::Changes, CoreError> {
    super::store::console_changed(tx, now, edge)?;
    let mut ch = crate::alerts::Changes::default();
    if let Some(c) = super::store::controller(tx, edge)?
        && let Some(spec) = super::lost::alert(tx, &c, edge_name)?
    {
        alerts.raise_or_refresh_in(tx, &spec, &mut ch)?;
    }
    Ok(ch)
}

/// Whether `inv` may be of the console `controller`'s generation is of. A complete read that shows it at a
/// new address proves that address. One that can't tell counts as incomplete: it says nothing of the
/// console in force, whose last snapshot stays.
fn judge_console(
    tx: &rusqlite::Transaction<'_>,
    controller: &mut super::Controller,
    inv: &mut Inventory,
) -> Result<bool, CoreError> {
    let Some(site) = inv.site.as_ref().filter(|_| inv.complete) else {
        return Ok(true);
    };
    match super::store::console(tx, controller, site)? {
        Console::Other => return Ok(false),
        Console::Same if controller.proven() => {}
        Console::Same => {
            super::store::set_proven(tx, &controller.edge)?;
            controller.proven_url.clone_from(&controller.url);
        }
        Console::Unclear => {
            inv.complete = false;
            inv.site = None;
            inv.error = Some(picket_api::unifi::ControllerError::new(
                "console_unproven",
                "UniFi shows no connected gateway, which would tell whether it is the same console",
            ));
        }
    }
    Ok(true)
}

fn snapshot_time(tx: &rusqlite::Transaction<'_>, edge: &str) -> rusqlite::Result<Option<jiff::Timestamp>> {
    Ok(super::store::snapshot_observed(tx, edge)?.and_then(|o| crate::util::parse_ts(&o)))
}

/// Whether `at` is further ahead of `now` than clocks may differ.
fn ahead_of(at: jiff::Timestamp, now: jiff::Timestamp) -> bool {
    at.as_second() > now.as_second().saturating_add(super::MAX_SKEW_S)
}

/// How long no network counts as deleted after UniFi called the site by another id.
const NEW_IDS_SETTLE_S: i64 = 86_400;

struct IngestCtx<'a> {
    alerts: &'a crate::alerts::Alerts,
    controller: &'a super::Controller,
    edge: &'a str,
    edge_name: &'a str,
    observed: jiff::Timestamp,
    observed_s: &'a str,
    now: jiff::Timestamp,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RejectReason {
    None,
    CapabilityLost,
    EmptyNetworks,
}

fn store_complete_site(
    tx: &rusqlite::Transaction<'_>,
    ctx: &IngestCtx<'_>,
    inv: &Inventory,
    ch: &mut crate::alerts::Changes,
) -> Result<
    (
        bool,
        RejectReason,
        crate::logs::evidence::Touched,
        std::collections::BTreeSet<String>,
    ),
    CoreError,
> {
    let Some(s) = inv.site.as_ref().filter(|_| inv.complete) else {
        return Ok((false, RejectReason::None, Default::default(), Default::default()));
    };
    let ahead = ctx.now.as_second().saturating_add(super::MAX_SKEW_S);
    let prev_observed = snapshot_time(tx, ctx.edge)?;
    let recovered_future = prev_observed.is_some_and(|o| ahead_of(o, ctx.now));
    let newer = prev_observed.is_none_or(|o| o < ctx.observed || recovered_future);
    let lost = newer
        && super::store::site_capabilities(tx, ctx.edge)?
            .is_some_and(|had| lost_capability(&had, &inv.capabilities));
    if !newer || lost {
        let reason = if lost {
            RejectReason::CapabilityLost
        } else {
            RejectReason::None
        };
        return Ok((false, reason, Default::default(), Default::default()));
    }
    // Read previous snapshot's network IDs for this same controller & site before overwriting it
    // (`unifi_sites` is cleared whenever the controller or site changes, so `prev_observed.is_some()`
    // guarantees the previous row belongs to the current generation).
    let prev_snapshot_networks = if prev_observed.is_some() {
        previous_site_network_ids(tx, ctx.edge, &s.id)?
    } else {
        std::collections::BTreeSet::new()
    };
    // Never overwrite a non-empty snapshot with an empty network list (permission-limited or
    // partial controller response), so bindings, assignments and NAT redirects cannot be mass-retired.
    if prev_observed.is_some() && !prev_snapshot_networks.is_empty() && s.networks.is_empty() {
        return Ok((
            false,
            RejectReason::EmptyNetworks,
            Default::default(),
            Default::default(),
        ));
    }
    // A read that found no client groups on the controller says nothing of them.
    if inv.capabilities.groups {
        super::orphans::follow(tx, ctx.alerts, ctx.controller, s, ch)?;
    }
    super::store::put_site(
        tx,
        ctx.edge,
        s,
        &inv.read_id,
        ctx.observed_s,
        ctx.controller.max_age_s,
    )?;
    // For a while after UniFi gave everything new ids, a network may lack its old one and look like another.
    let new_ids = super::store::renamed_at(tx, ctx.edge)?
        .is_some_and(|t| ctx.observed.as_second() < t.as_second().saturating_add(NEW_IDS_SETTLE_S));
    let expires_at = ctx
        .observed
        .as_second()
        .saturating_add(crate::util::sat_i64(ctx.controller.max_age_s));
    let fresh = ctx.observed.as_second() <= ahead && expires_at > ctx.now.as_second();
    // Identify candidate deletions only from a fresh, error-free, non-empty authoritative read.
    // Rows are retired atomically with edge config pruning in `retire_deleted_networks` so a crash
    // cannot lose deletion evidence and concurrent controller/inventory changes abort safely.
    let candidate_deleted = if inv.error.is_none()
        && !ctx.controller.multi_site_refused
        && fresh
        && !new_ids
        && !s.networks.is_empty()
    {
        let live: std::collections::BTreeSet<&str> = s.networks.iter().map(|n| n.id.as_str()).collect();
        let mut deleted = find_missing_same_gen(tx, ctx.edge, &ctx.controller.generation, &live)?;
        for id in prev_snapshot_networks {
            if !live.contains(id.as_str()) {
                deleted.insert(id);
            }
        }
        deleted
    } else {
        std::collections::BTreeSet::new()
    };
    if recovered_future {
        super::topology::prune_future_membership(
            tx,
            &ctx.controller.generation,
            &s.id,
            ctx.observed.as_millisecond(),
        )?;
    }
    let membership_changed = super::topology::store_membership(
        tx,
        &ctx.controller.generation,
        s,
        &inv.read_id,
        ctx.observed.as_millisecond(),
    )?;
    let enriched = if recovered_future || membership_changed > 0 {
        super::topology::enrich_in(tx, &ctx.controller.generation, &s.id, ctx.now.as_millisecond())?
    } else {
        Default::default()
    };
    // Never verify controller writes from an unsynced read: its timestamps are not
    // in the same clock domain as the edge's `WriteResult.at`.
    if inv.clock_synced {
        super::store::verify_writes(
            tx,
            ctx.edge,
            s,
            &ctx.controller.generation,
            &inv.read_id,
            ctx.observed_s,
            inv.started_at,
        )?;
    }
    Ok((true, RejectReason::None, enriched, candidate_deleted))
}

fn previous_site_network_ids(
    tx: &rusqlite::Transaction<'_>,
    edge: &str,
    site_id: &str,
) -> Result<std::collections::BTreeSet<String>, CoreError> {
    let body: Option<String> = tx
        .query_row(
            "SELECT body_json FROM unifi_sites WHERE edge_id = ?1 AND site_id = ?2",
            rusqlite::params![edge, site_id],
            |r| r.get(0),
        )
        .optional()?;
    let Some(body) = body else {
        return Ok(std::collections::BTreeSet::new());
    };
    let Ok(inv) = serde_json::from_str::<picket_api::unifi::SiteInventory>(&body) else {
        return Ok(std::collections::BTreeSet::new());
    };
    Ok(inv.networks.into_iter().map(|n| n.id).collect())
}

/// Network IDs recorded in `unifi_bindings` or `unifi_network_approvals` for `(edge, generation)`
/// that are no longer present in `live`.
fn find_missing_same_gen(
    tx: &rusqlite::Transaction<'_>,
    edge: &str,
    generation: &str,
    live: &std::collections::BTreeSet<&str>,
) -> Result<std::collections::BTreeSet<String>, CoreError> {
    let mut missing = std::collections::BTreeSet::new();
    for sql in [
        "SELECT DISTINCT object_id FROM unifi_bindings WHERE edge_id = ?1 AND generation = ?2",
        "SELECT network_id FROM unifi_network_approvals WHERE edge_id = ?1 AND generation = ?2",
    ] {
        let mut st = tx.prepare(sql)?;
        let rows = st.query_map(rusqlite::params![edge, generation], |r| r.get::<_, String>(0))?;
        for id in rows {
            let id = id?;
            if !live.contains(id.as_str()) {
                missing.insert(id);
            }
        }
    }
    Ok(missing)
}

/// Revalidates inside the committing transaction that `expected_generation` is still the edge's
/// active controller without multi-site refusal and its stored snapshot is still fresh and
/// non-empty, returning the network IDs still absent from that live snapshot.
fn revalidate_deleted_in(
    tx: &rusqlite::Transaction<'_>,
    edge: &str,
    expected_generation: &str,
    candidate: &std::collections::BTreeSet<String>,
    now: jiff::Timestamp,
) -> Result<Option<std::collections::BTreeSet<String>>, CoreError> {
    let Some(c) = super::store::controller(tx, edge)? else {
        return Ok(None);
    };
    if c.generation != expected_generation || c.multi_site_refused {
        return Ok(None);
    }
    let row: Option<(String, i64, String)> = tx
        .query_row(
            "SELECT observed_at, max_age_s, body_json FROM unifi_sites WHERE edge_id = ?1",
            [edge],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let Some((observed_s, max_age_i, body)) = row else {
        return Ok(None);
    };
    let Some(observed) = crate::util::parse_ts(&observed_s) else {
        return Ok(None);
    };
    let max_age_s: u64 = max_age_i.try_into().unwrap_or(0);
    let ahead = now.as_second().saturating_add(super::MAX_SKEW_S);
    let expires_at = observed
        .as_second()
        .saturating_add(crate::util::sat_i64(max_age_s.min(c.max_age_s)));
    if observed.as_second() > ahead || expires_at <= now.as_second() {
        return Ok(None);
    }
    let Ok(site) = serde_json::from_str::<picket_api::unifi::SiteInventory>(&body) else {
        return Ok(None);
    };
    if site.networks.is_empty() {
        return Ok(None);
    }
    let live: std::collections::BTreeSet<&str> = site.networks.iter().map(|n| n.id.as_str()).collect();
    let mut confirmed = find_missing_same_gen(tx, edge, expected_generation, &live)?;
    for id in candidate {
        if !live.contains(id.as_str()) {
            confirmed.insert(id.clone());
        }
    }
    Ok(Some(confirmed))
}

fn delete_network_rows_in(
    tx: &rusqlite::Transaction<'_>,
    edge: &str,
    generation: &str,
    deleted: &std::collections::BTreeSet<String>,
) -> Result<(), CoreError> {
    for net_id in deleted {
        tx.execute(
            "DELETE FROM unifi_bindings
             WHERE edge_id = ?1 AND generation = ?2 AND object_id = ?3",
            rusqlite::params![edge, generation, net_id],
        )?;
        tx.execute(
            "DELETE FROM unifi_network_approvals
             WHERE edge_id = ?1 AND generation = ?2 AND network_id = ?3",
            rusqlite::params![edge, generation, net_id],
        )?;
        tx.execute(
            "DELETE FROM unifi_nat_targets
             WHERE edge_id = ?1 AND network_id = ?2",
            rusqlite::params![edge, net_id],
        )?;
    }
    Ok(())
}

/// Atomically retires confirmed-deleted networks: prunes saved edge policies through `ConfigStore`
/// and deletes their bindings, approvals and sticky NAT targets in the same committing transaction,
/// revalidating the controller generation and fresh non-empty snapshot before committing.
async fn retire_deleted_networks(
    state: &SharedState,
    edge: &str,
    generation: &str,
    candidate: &std::collections::BTreeSet<String>,
) {
    let has_deleted_policy = state
        .config
        .model()
        .await
        .ok()
        .and_then(|m| m.edges.get(edge).cloned())
        .is_some_and(|e| {
            e.settings
                .unifi
                .networks
                .iter()
                .any(|p| candidate.contains(&p.network))
        });

    if has_deleted_policy {
        let edge_id = edge.to_owned();
        let edge_id_side = edge.to_owned();
        let gen_side = generation.to_owned();
        let cand_edit = candidate.clone();
        let cand_side = candidate.clone();
        let clock = state.clock.clone();
        let removed_policies = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let removed_side = std::sync::Arc::clone(&removed_policies);
        let rechecked_edges = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let rechecked_side = std::sync::Arc::clone(&rechecked_edges);
        let actor = crate::config::Actor {
            source: "system".into(),
            ip: None,
        };
        let res = state
            .config
            .apply_reading(
                crate::config::EntityKind::Edge,
                actor,
                crate::config::SaveOpts::default(),
                move |m| {
                    let def = m
                        .edges
                        .get(&edge_id)
                        .ok_or_else(|| CoreError::NotFound(format!("no edge {edge_id:?}")))?;
                    let mut body = def.stored.clone().unwrap_or_else(|| serde_json::json!({}));
                    if let (Some(b), serde_json::Value::Object(managed)) =
                        (body.as_object_mut(), crate::config::edge_live::managed_of(def))
                    {
                        b.extend(managed);
                    }
                    let mut list = def.settings.unifi.networks.clone();
                    let mut removed = Vec::new();
                    list.retain(|p| {
                        if cand_edit.contains(&p.network) {
                            removed.push(p.network.clone());
                            false
                        } else {
                            true
                        }
                    });
                    if let Ok(mut guard) = removed_policies.lock() {
                        *guard = removed;
                    }
                    if !body.get("unifi").is_some_and(serde_json::Value::is_object) {
                        body["unifi"] = serde_json::json!({});
                    }
                    body["unifi"]["networks"] = serde_json::to_value(&list).unwrap_or_default();
                    Ok(crate::config::Op::Update(edge_id.clone(), body))
                },
                move |tx, _| {
                    let Some(confirmed) =
                        revalidate_deleted_in(tx, &edge_id_side, &gen_side, &cand_side, clock.now())?
                    else {
                        return Err(CoreError::Conflict("unifi_inventory_changed".into()));
                    };
                    let removed = removed_side
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if removed.iter().any(|id| !confirmed.contains(id)) {
                        return Err(CoreError::Conflict("unifi_inventory_changed".into()));
                    }
                    delete_network_rows_in(tx, &edge_id_side, &gen_side, &confirmed)?;
                    let grant_edges =
                        crate::edges::grants::recheck_pending_for_stored_model_in(tx, clock.now())?;
                    if let Ok(mut guard) = rechecked_side.lock() {
                        *guard = grant_edges;
                    }
                    Ok(())
                },
            )
            .await;
        match res {
            Ok(_) => {
                let grant_edges = rechecked_edges.lock().map(|g| g.clone()).unwrap_or_default();
                crate::edges::grants::notify_rechecked(state, &grant_edges).await;
                state.edges.publisher.trigger(Some(edge));
            }
            Err(e) => {
                tracing::warn!(edge, error = %e, "retiring deleted UniFi networks failed")
            }
        }
        return;
    }

    let edge_id = edge.to_owned();
    let gen_id = generation.to_owned();
    let cand = candidate.clone();
    let clock = state.clock.clone();
    let res = state
        .db
        .write(move |c| {
            let tx = c.transaction()?;
            let Some(confirmed) = revalidate_deleted_in(&tx, &edge_id, &gen_id, &cand, clock.now())? else {
                return Ok::<_, CoreError>(None);
            };
            if confirmed.is_empty() {
                return Ok(None);
            }
            delete_network_rows_in(&tx, &edge_id, &gen_id, &confirmed)?;
            let grant_edges = crate::edges::grants::recheck_pending_for_stored_model_in(&tx, clock.now())?;
            tx.commit()?;
            Ok(Some(grant_edges))
        })
        .await;
    match res {
        Ok(Some(grant_edges)) => {
            crate::edges::grants::notify_rechecked(state, &grant_edges).await;
            state.edges.publisher.trigger(Some(edge));
        }
        Ok(None) => {}
        Err(e) => {
            tracing::warn!(edge, error = %e, "retiring deleted UniFi network rows failed")
        }
    }
}

fn record_read_alert(
    tx: &rusqlite::Transaction<'_>,
    ctx: &IngestCtx<'_>,
    inv: &Inventory,
    stored: bool,
    reject: RejectReason,
    ch: &mut crate::alerts::Changes,
) -> Result<(), CoreError> {
    let key = format!("{READ_FAILED}:{}", ctx.edge);
    // A read carrying the controller's error leaves the alert as it is: the edge holds that
    // error as its `unifi_controller` condition, whose delay lets a controller still starting
    // up retry without an alert. That covers the lasting errors too (`multi_site_unsupported`,
    // `truncated`): one alert per cause, raised after that delay. Nor does such a read resolve
    // an open alert: only a complete read Core stores shows the reads work again. (An incomplete read
    // always names its error: `Inventory::check` refuses one that doesn't.)
    if inv.error.is_some() || !inv.complete {
        return Ok(());
    }
    let error = match reject {
        RejectReason::None => None,
        RejectReason::CapabilityLost => Some((
            CAPABILITY_LOST,
            "the read lacks client groups, device tags or adoption state that the last snapshot had; that snapshot stays in force",
        )),
        RejectReason::EmptyNetworks => Some((
            "empty_networks",
            "the read returned no UniFi networks while the previous snapshot had networks; that snapshot stays in force",
        )),
    };
    match error {
        None => {
            // Only a read that takes the snapshot shows the reads work again, and only when no
            // complete read observed at or after it is held: a late read older than the
            // rejection that raised the alert says nothing of the controller now. Reads dated
            // past the skew `store_complete_site` allows are left out, as they are there.
            let ahead = ctx.now.as_second().saturating_add(super::MAX_SKEW_S);
            let future =
                jiff::Timestamp::from_second(ahead.saturating_add(1)).unwrap_or(jiff::Timestamp::MAX);
            if !stored
                || super::store::later_complete_read(
                    tx,
                    ctx.edge,
                    &inv.read_id,
                    ctx.observed_s,
                    &crate::util::ts(&future),
                )?
            {
                return Ok(());
            }
            ctx.alerts.resolve_in(
                tx,
                &key,
                Some(&json!({"by": "complete_read", "read_id": inv.read_id})),
                ch,
            )?;
        }
        Some((code, detail)) => {
            let spec = RaiseSpec::new(
                READ_FAILED,
                Severity::Warning,
                key,
                format!(
                    "Edge {}: the UniFi controller read failed ({code}); the last complete snapshot stays in force",
                    ctx.edge_name
                ),
                json!({"read_id": inv.read_id, "code": code, "detail": detail, "edge": ctx.edge}),
            )
            .edge(ctx.edge);
            ctx.alerts.raise_in(tx, &spec, ch)?;
        }
    }
    Ok(())
}
