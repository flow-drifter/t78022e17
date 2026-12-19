//! `POST /v1/unifi/inventory`: an edge's read of its own controller (module docs of
//! [`crate::unifi`]). Gzip JSON (`Content-Encoding: gzip`) or plain JSON, at most
//! [`MAX_INVENTORY_BYTES`] decoded.
//!
//! Answers: `200` [`InventoryAck`]; `400` `bad_body` (unreadable, not an inventory); `403`
//! `no_controller` (the edge has no controller); `409`
//! `stale_generation` (read under a controller since replaced: the edge reads again under the new
//! one); `413` `too_large`; `422` `invalid` (past a bound, a malformed id or MAC, a duplicate, a
//! membership its two sides disagree on) or `future` (dated ahead of core's clock); `503`
//! `clock_unsynced` (core can't date the read: the edge sends it again) or `unavailable`.
//!
//! The controller and its generation are checked in the transaction that stores the read, so a
//! read made before the controller changed never lands in the new one's snapshot. A read is
//! stored once by its id. A complete read replaces the edge's snapshot only when its last read
//! is older (or dated ahead of core, after its clock was set back), and only when it kept every
//! capability that snapshot's read had (`capability_lost` otherwise): a read sent again, late or
//! from a clock ahead can't renew a lease, and losing client groups, device tags or adoption
//! never widens what the snapshot grants. A complete read of another site than the snapshot's
//! starts a new controller generation (`stale_generation`): what was proven of the old site
//! never carries over.

use axum::Extension;
use axum::Json;
use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use picket_api::unifi::{Inventory, InventoryAck, MAX_INVENTORY_BYTES};
use serde_json::json;

use crate::alerts::{RaiseSpec, Severity};
use crate::edge_api::EdgePeer;
use crate::edge_api::api::{BODY_DEADLINE, BodyError, error, read_capped, refused_since};
use crate::error::CoreError;
use crate::state::SharedState;

/// The alert a failed or incomplete read raises, per edge; a complete read resolves it.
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

/// Shared preamble for `POST /v1/unifi/inventory` and `POST /v1/unifi/topology`: verifies the edge
/// has a controller and core's clock is synchronised, reads the bounded (optionally gzip) body,
/// checks `refused_since`, decodes JSON as `T`, and runs `finish` on a blocking thread.
pub(super) async fn decode_upload<T, F, O>(
    state: &SharedState,
    peer: &EdgePeer,
    headers: &HeaderMap,
    body: Body,
    what: &'static str,
    kind: &'static str,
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
    if !state.clock.synced() {
        return Err(retry(error(
            StatusCode::SERVICE_UNAVAILABLE,
            "clock_unsynced",
            format!("core's clock isn't synchronised, so it can't date the {what}"),
        )));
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
        let val: T = serde_json::from_slice(&raw)
            .map_err(|e| (StatusCode::BAD_REQUEST, "bad_body", format!("not {kind}: {e}")))?;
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
    let dir = state.data_dir.join("unifi-icons");
    let (inv, uploads) = match decode_upload(
        &state,
        &peer,
        &headers,
        body,
        "read",
        "an inventory",
        move |mut inv: Inventory| {
            inv.check()
                .map_err(|e| (StatusCode::UNPROCESSABLE_ENTITY, "invalid", e))?;
            let uploads = super::icons::resolve(&dir, &mut inv);
            Ok((inv, uploads))
        },
    )
    .await
    {
        Ok(v) => v,
        Err(r) => return r,
    };
    if inv.clock_synced {
        let ahead = state.clock.now().as_second().saturating_add(super::MAX_SKEW_S);
        if inv.observed_at.as_second() > ahead || inv.started_at.as_second() > ahead {
            return error(
                StatusCode::UNPROCESSABLE_ENTITY,
                "future",
                "the read is dated ahead of core's clock",
            );
        }
    }
    let is_multi_site = inv
        .error
        .as_ref()
        .is_some_and(|e| e.code == picket_api::unifi::MULTI_SITE);
    match store(&state, &peer.edge_id, &peer.fingerprint, inv).await {
        Ok(Some(ack)) => {
            if ack.stored || is_multi_site {
                state.edges.publisher.trigger(Some(&peer.edge_id));
            }
            if ack.stored {
                let (dir, edge) = (state.data_dir.join("unifi-icons"), peer.edge_id.clone());
                let listed =
                    tokio::task::spawn_blocking(move || super::icons::list_uploads(&dir, &edge, &uploads))
                        .await;
                if let Ok(Err(e)) = listed {
                    tracing::warn!(error = %e, "the uploaded UniFi icons weren't listed for the importer");
                }
            }
            (StatusCode::OK, Json(ack)).into_response()
        }
        Ok(None) => crate::edge_api::api::key_gone(),
        Err(CoreError::ConflictCode(NO_CONTROLLER, _)) => no_controller(),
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

/// Stores a checked read (module docs), returning `Ok(None)` when `key` no longer belongs to `edge`.
pub async fn store(
    state: &SharedState,
    edge: &str,
    key: &str,
    inv: Inventory,
) -> Result<Option<InventoryAck>, CoreError> {
    let now = state.clock.now();
    let edge_name = state.edges.hub.name_of(edge).unwrap_or_else(|| edge.to_owned());
    let edge = edge.to_owned();
    let key = key.to_owned();
    let alerts = state.alerts.clone();
    let Some((ack, ch)) = state
        .db
        .write(move |c| {
            let tx = c.transaction()?;
            if !crate::edges::status::key_holds(&tx, &edge, &key)? {
                return Ok::<_, CoreError>(None);
            }
            let mut ack = InventoryAck {
                read_id: inv.read_id.clone(),
                stored: false,
            };
            // The controller as this transaction sees it: one replaced since the read was made
            // never takes it.
            let Some(controller) = super::store::controller(&tx, &edge)? else {
                return Err(CoreError::ConflictCode(NO_CONTROLLER, String::new()));
            };
            if controller.generation != inv.generation {
                return Err(CoreError::ConflictCode(
                    STALE_GENERATION,
                    "the read was made under a controller since replaced".into(),
                ));
            }
            // Another site under the same settings is another controller: its generation starts
            // anew, so nothing proven of the old site (snapshot, writes, topology, NAT rules)
            // carries over, and the edge reads again under the new one.
            if inv.complete
                && let Some(s) = &inv.site
                && super::store::snapshot_site(&tx, &edge)?.is_some_and(|old| old != s.id)
            {
                super::store::site_changed(&tx, &edge)?;
                tx.commit()?;
                return Err(CoreError::ConflictCode(
                    STALE_GENERATION,
                    "the controller reports another site: it is read again under a new generation".into(),
                ));
            }
            if super::store::read_known(&tx, &inv.read_id)? {
                return Ok(Some((ack, crate::alerts::Changes::default())));
            }
            let observed = if inv.clock_synced {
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
            let (stored, lost, enriched) = store_complete_site(&tx, &ctx, &inv, &mut ch)?;
            ack.stored = stored;
            if inv
                .error
                .as_ref()
                .is_some_and(|e| e.code == picket_api::unifi::MULTI_SITE)
            {
                super::store::set_multi_site_refused(&tx, &edge, true)?;
            } else if stored {
                super::store::set_multi_site_refused(&tx, &edge, false)?;
            }
            super::store::prune_reads(&tx, &edge)?;
            record_read_alert(&tx, &ctx, &inv, lost, &mut ch)?;
            tx.commit()?;
            alerts.committed(&ch);
            alerts.evidence_changed(c, &enriched);
            Ok(Some((ack, ch)))
        })
        .await?
    else {
        return Ok(None);
    };
    state.alerts.announce(ch);
    Ok(Some(ack))
}

struct IngestCtx<'a> {
    alerts: &'a crate::alerts::Alerts,
    controller: &'a super::Controller,
    edge: &'a str,
    edge_name: &'a str,
    observed: jiff::Timestamp,
    observed_s: &'a str,
    now: jiff::Timestamp,
}

fn store_complete_site(
    tx: &rusqlite::Transaction<'_>,
    ctx: &IngestCtx<'_>,
    inv: &Inventory,
    ch: &mut crate::alerts::Changes,
) -> Result<(bool, bool, crate::logs::evidence::Touched), CoreError> {
    let Some(s) = inv.site.as_ref().filter(|_| inv.complete) else {
        return Ok((false, false, Default::default()));
    };
    let ahead = ctx.now.as_second().saturating_add(super::MAX_SKEW_S);
    let prev_observed =
        super::store::snapshot_observed(tx, ctx.edge)?.and_then(|o| crate::util::parse_ts(&o));
    let recovered_future = prev_observed.is_some_and(|o| o.as_second() > ahead);
    let newer = prev_observed.is_none_or(|o| o < ctx.observed || recovered_future);
    let lost = newer
        && super::store::site_capabilities(tx, ctx.edge)?
            .is_some_and(|had| lost_capability(&had, &inv.capabilities));
    if !newer || lost {
        return Ok((false, lost, Default::default()));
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
    Ok((true, false, enriched))
}

fn record_read_alert(
    tx: &rusqlite::Transaction<'_>,
    ctx: &IngestCtx<'_>,
    inv: &Inventory,
    lost: bool,
    ch: &mut crate::alerts::Changes,
) -> Result<(), CoreError> {
    let key = format!("{READ_FAILED}:{}", ctx.edge);
    let error = match (&inv.error, inv.complete) {
        (None, true) if !lost => None,
        (None, true) => Some((
            CAPABILITY_LOST,
            "the read lacks client groups, device tags or adoption state that the last snapshot had; that snapshot stays in force".to_owned(),
        )),
        (e, _) => Some(e.as_ref().map_or(("incomplete", String::new()), |e| {
            (e.code.as_str(), e.detail.clone())
        })),
    };
    match error {
        None => {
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
