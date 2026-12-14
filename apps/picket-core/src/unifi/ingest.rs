//! `POST /v1/unifi/inventory`: a controller read from the designated edge (module docs of
//! [`crate::unifi`]). Gzip JSON (`Content-Encoding: gzip`) or plain JSON, at most
//! [`MAX_INVENTORY_BYTES`] decoded.
//!
//! Answers: `200` [`InventoryAck`]; `400` `bad_body` (unreadable, not an inventory); `403`
//! `not_designated` (no controller is set, or another edge is designated); `409`
//! `stale_generation` (read under a controller since replaced: the edge reads again under the new
//! one); `413` `too_large`; `422` `invalid` (past a bound, a malformed id or MAC, a duplicate, a
//! membership its two sides disagree on) or `future` (dated ahead of core's clock); `503`
//! `clock_unsynced` (core can't date the read: the edge sends it again) or `unavailable`.
//!
//! The controller and its generation are checked in the transaction that stores the read, so a
//! read made before the controller changed never lands in the new one's snapshots. A read is
//! stored once by its id. A complete read replaces only the snapshot of a site whose last read is
//! older (or dated ahead of core, after its clock was set back), and only when it kept every
//! capability that snapshot's read had (`capability_lost` otherwise): a read sent again, late or
//! from a clock ahead can't renew a lease, and losing client groups, device tags or adoption
//! never widens what the snapshot grants.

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

/// The alert a failed or incomplete read raises; a complete read resolves it.
pub const READ_FAILED: &str = "unifi_read_failed";

const NOT_DESIGNATED: &str = "not_designated";
const STALE_GENERATION: &str = "stale_generation";
/// The code a complete read that lost a capability its site's snapshot had raises.
pub const CAPABILITY_LOST: &str = "capability_lost";

fn not_designated() -> Response {
    error(
        StatusCode::FORBIDDEN,
        NOT_DESIGNATED,
        "this edge isn't the UniFi controller's designated edge",
    )
}

fn retry(mut r: Response) -> Response {
    r.headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from_static("10"));
    r
}

pub async fn inventory(
    State(state): State<SharedState>,
    Extension(peer): Extension<EdgePeer>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let controller = match state
        .db
        .read(|c| super::store::controller(c).map_err(CoreError::from))
        .await
    {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!(error = %e, "reading the UniFi controller failed");
            return retry(error(StatusCode::SERVICE_UNAVAILABLE, "unavailable", "try again"));
        }
    };
    // Checked again when the read is stored.
    if controller.as_ref().is_none_or(|c| c.edge != peer.edge_id) {
        return not_designated();
    }
    if !state.clock.synced() {
        return retry(error(
            StatusCode::SERVICE_UNAVAILABLE,
            "clock_unsynced",
            "core's clock isn't synchronised, so it can't date the read",
        ));
    }
    let gzip = headers
        .get(header::CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("gzip"));
    let bytes = match tokio::time::timeout(BODY_DEADLINE, read_capped(body, MAX_INVENTORY_BYTES)).await {
        Err(_) => {
            return error(
                StatusCode::REQUEST_TIMEOUT,
                "timeout",
                "the read arrived too slowly",
            );
        }
        Ok(Err(BodyError::TooLarge)) => {
            return error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "too_large",
                "the read is too large",
            );
        }
        Ok(Err(BodyError::Unreadable)) => {
            return error(StatusCode::BAD_REQUEST, "bad_body", "the body couldn't be read");
        }
        Ok(Ok(b)) => b,
    };
    if let Some(r) = refused_since(&state, &peer).await {
        return r;
    }
    let dir = state.data_dir.join("unifi-icons");
    let parsed = tokio::task::spawn_blocking(move || -> Result<_, (StatusCode, &'static str, String)> {
        let raw = if gzip {
            crate::logs::decode::gunzip(&bytes, MAX_INVENTORY_BYTES).map_err(|e| {
                (
                    StatusCode::BAD_REQUEST,
                    "bad_body",
                    format!("the body isn't gzip within bounds: {e}"),
                )
            })?
        } else {
            bytes.to_vec()
        };
        let mut inv: Inventory = serde_json::from_slice(&raw).map_err(|e| {
            (
                StatusCode::BAD_REQUEST,
                "bad_body",
                format!("not an inventory: {e}"),
            )
        })?;
        inv.check()
            .map_err(|e| (StatusCode::UNPROCESSABLE_ENTITY, "invalid", e))?;
        let uploads = super::icons::resolve(&dir, &mut inv);
        Ok((inv, uploads))
    })
    .await;
    let (inv, uploads) = match parsed {
        Ok(Ok(i)) => i,
        Ok(Err((status, code, message))) => return error(status, code, message),
        Err(_) => return retry(error(StatusCode::SERVICE_UNAVAILABLE, "unavailable", "try again")),
    };
    let ahead = state.clock.now().as_second().saturating_add(super::MAX_SKEW_S);
    if inv.observed_at.as_second() > ahead || inv.started_at.as_second() > ahead {
        return error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "future",
            "the read is dated ahead of core's clock",
        );
    }
    match store(&state, &peer.edge_id, inv).await {
        Ok(ack) => {
            if !ack.stored.is_empty() {
                state.edges.publisher.trigger(None);
                let dir = state.data_dir.join("unifi-icons");
                let listed =
                    tokio::task::spawn_blocking(move || super::icons::list_uploads(&dir, &uploads)).await;
                if let Ok(Err(e)) = listed {
                    tracing::warn!(error = %e, "the uploaded UniFi icons weren't listed for the importer");
                }
            }
            (StatusCode::OK, Json(ack)).into_response()
        }
        Err(CoreError::ConflictCode(NOT_DESIGNATED, _)) => not_designated(),
        Err(CoreError::ConflictCode(STALE_GENERATION, m)) => error(StatusCode::CONFLICT, STALE_GENERATION, m),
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

/// Stores a checked read (module docs).
pub async fn store(state: &SharedState, edge: &str, inv: Inventory) -> Result<InventoryAck, CoreError> {
    let model = state.config.model_of(crate::config::EntityKind::Edge).await?;
    let wanted = super::controller_sites(&model);
    let now = state.clock.now();
    let edge = edge.to_owned();
    let alerts = state.alerts.clone();
    let (ack, ch) = state
        .db
        .write(move |c| {
            let tx = c.transaction()?;
            let mut ack = InventoryAck {
                read_id: inv.read_id.clone(),
                stored: Vec::new(),
            };
            // The controller as this transaction sees it: one replaced since the read was made
            // never takes it.
            let Some(controller) = super::store::controller(&tx)?.filter(|c| c.edge == edge) else {
                return Err(CoreError::ConflictCode(NOT_DESIGNATED, String::new()));
            };
            if controller.generation != inv.generation {
                return Err(CoreError::ConflictCode(
                    STALE_GENERATION,
                    "the read was made under a controller since replaced".into(),
                ));
            }
            if super::store::read_known(&tx, &inv.read_id)? {
                return Ok::<_, CoreError>((ack, crate::alerts::Changes::default()));
            }
            let observed = picket_api::time::clamp_to_now(inv.observed_at, now);
            let (observed_s, now_s) = (crate::util::ts(&observed), crate::util::ts(&now));
            super::store::insert_read(&tx, &edge, &inv, &observed_s, &now_s)?;
            let ahead = now.as_second().saturating_add(super::MAX_SKEW_S);
            let mut lost = Vec::new();
            if inv.complete {
                for s in inv.sites.iter().filter(|s| wanted.contains(&s.id)) {
                    let newer = super::store::site_observed(&tx, &s.id)?
                        .and_then(|o| crate::util::parse_ts(&o))
                        .is_none_or(|o| o < observed || o.as_second() > ahead);
                    if !newer {
                        continue;
                    }
                    if super::store::site_capabilities(&tx, &s.id)?.is_some_and(|had| lost_capability(&had, &inv.capabilities)) {
                        lost.push(s.id.clone());
                        continue;
                    }
                    super::store::put_site(&tx, s, &inv.read_id, &observed_s, controller.max_age_s)?;
                    super::topology::store_membership(
                        &tx,
                        &controller.generation,
                        s,
                        &inv.read_id,
                        observed.as_millisecond(),
                    )?;
                    super::store::verify_writes(
                        &tx,
                        s,
                        &controller.generation,
                        &inv.read_id,
                        &observed_s,
                        inv.started_at,
                    )?;
                    ack.stored.push(s.id.clone());
                }
            }
            super::store::prune_reads(&tx)?;
            let mut ch = crate::alerts::Changes::default();
            let error = match (&inv.error, inv.complete) {
                (None, true) if lost.is_empty() => None,
                (None, true) => Some((
                    CAPABILITY_LOST,
                    format!(
                        "the read lacks client groups, device tags or adoption state that site {} had; its last complete snapshot stays in force",
                        lost.join(", ")
                    ),
                )),
                (e, _) => Some(e.as_ref().map_or(("incomplete", String::new()), |e| (e.code.as_str(), e.detail.clone()))),
            };
            match error {
                None => {
                    alerts.resolve_in(&tx, READ_FAILED, Some(&json!({"by": "complete_read", "read_id": inv.read_id})), &mut ch)?;
                }
                Some((code, detail)) => {
                    let spec = RaiseSpec::new(
                        READ_FAILED,
                        Severity::Warning,
                        READ_FAILED,
                        format!("The UniFi controller read failed ({code}); the last complete snapshot stays in force"),
                        json!({"read_id": inv.read_id, "code": code, "detail": detail, "edge": edge}),
                    )
                    .edge(&edge);
                    alerts.raise_in(&tx, &spec, &mut ch)?;
                }
            }
            tx.commit()?;
            alerts.committed(&ch);
            Ok((ack, ch))
        })
        .await?;
    state.alerts.announce(ch);
    Ok(ack)
}
