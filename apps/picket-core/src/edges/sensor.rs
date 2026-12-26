//! A network sensor's access to an edge, the state of the gateway's own reader of names, and the
//! alert for a blocked name one of them saw a device reach
//! (`docs/decisions/0330-names-seen-by-a-sensor.md`).
//!
//! An edge takes names from one sensor, off while it has no token. Core makes the token, shows it
//! once and keeps its hash, which the edge's config carries.

use base64::Engine as _;
use picket_api::logs::EventRecord;
use picket_api::session::{Heartbeat, NameReaderStatus, SensorStats};
use rusqlite::{Connection, OptionalExtension as _, Transaction, params};
use schemars::JsonSchema;
use serde::Serialize;
use serde_json::json;

use crate::alerts::{Alerts, Changes, MAX_PER_EDGE_KIND, RaiseSpec, Severity, open_by_dedupe_keys};
use crate::error::{CoreError, CoreResult};
use crate::logs::decode::event_str;
use crate::state::AppState;

/// The alert's kind, and the event's that raises it.
pub const KIND: &str = picket_api::logs::event_kind::BLOCKED_NAME_REACHED;

/// The kind of the alert for names that weren't checked.
const SKIPPED: &str = "edge_names_skipped";

/// A new token, shown this once.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct SensorToken {
    /// What the sensor presents as a bearer token.
    pub token: String,
}

/// An edge's sensor (`EdgeStatusView.sensor`).
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct SensorView {
    /// When its token was made.
    pub since: String,
    /// What became of the names it sent, as the edge's last heartbeat says; null before one that
    /// says.
    pub names: Option<SensorStats>,
    /// The edge's `blocked_name_reached` alerts, resolved ones included. At `max_alerts` no name
    /// gets a new one until some are deleted.
    pub alerts: i64,
    pub max_alerts: i64,
}

/// The reader of connection names on an edge's gateway (`EdgeStatusView.name_reader`).
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct NameReaderView {
    /// How it is, as the edge's last heartbeat says; null before one that says.
    pub status: Option<NameReaderStatus>,
    /// What became of the names, those of a network sensor included if there is one; null before a
    /// heartbeat that says.
    pub names: Option<SensorStats>,
    /// The edge's `blocked_name_reached` alerts, resolved ones included. At `max_alerts` no name
    /// gets a new one until some are deleted.
    pub alerts: i64,
    pub max_alerts: i64,
}

/// Makes a token for `edge`'s sensor. One made before stops working once the edge runs the config
/// this publishes.
pub async fn create(state: &AppState, edge: &str) -> CoreResult<SensorToken> {
    let raw = crate::util::random_bytes::<32>();
    let token = format!(
        "pks_{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw)
    );
    let hash = blake3::hash(token.as_bytes()).to_hex().to_string();
    set(state, edge, Some(hash)).await?;
    Ok(SensorToken { token })
}

/// Takes `edge`'s sensor its access, as soon as the edge runs the config this publishes.
pub async fn remove(state: &AppState, edge: &str) -> CoreResult<()> {
    set(state, edge, None).await
}

async fn set(state: &AppState, edge: &str, hash: Option<String>) -> CoreResult<()> {
    let id = edge.to_owned();
    let made = hash.is_some();
    let at = made.then(|| state.clock.now_ts());
    let known = state
        .db
        .write(move |c| {
            Ok::<_, CoreError>(c.execute(
                "UPDATE edges SET sensor_token_blake3 = ?2, sensor_token_at = ?3 WHERE id = ?1",
                params![id, hash, at],
            )?)
        })
        .await?;
    if known == 0 {
        return Err(CoreError::NotFound(format!("no edge {edge:?}")));
    }
    tracing::info!(
        edge,
        "a network sensor's token was {}",
        if made { "made" } else { "removed" }
    );
    state.edges.publisher.trigger(Some(edge));
    Ok(())
}

/// The hash of the token of `edge`'s sensor, for its config.
pub async fn token_hash(state: &AppState, edge: &str) -> CoreResult<Option<String>> {
    let edge = edge.to_owned();
    state
        .db
        .read(move |c| {
            let hash = c
                .prepare_cached("SELECT sensor_token_blake3 FROM edges WHERE id = ?1")?
                .query_row([edge], |r| r.get(0))
                .optional()?;
            Ok::<_, CoreError>(hash.flatten())
        })
        .await
}

/// `edge`'s sensor with the totals `names`; `None` while it has none.
pub fn view(c: &Connection, edge: &str, names: Option<SensorStats>) -> rusqlite::Result<Option<SensorView>> {
    let since: Option<String> = c
        .query_row("SELECT sensor_token_at FROM edges WHERE id = ?1", [edge], |r| {
            r.get(0)
        })
        .optional()?
        .flatten();
    let Some(since) = since else { return Ok(None) };
    Ok(Some(SensorView {
        since,
        names,
        alerts: alerts(c, edge)?,
        max_alerts: MAX_PER_EDGE_KIND,
    }))
}

/// The state of `edge`'s own reader, which is switched on.
pub fn reader_view(
    c: &Connection,
    edge: &str,
    status: Option<NameReaderStatus>,
    names: Option<SensorStats>,
) -> rusqlite::Result<NameReaderView> {
    Ok(NameReaderView {
        status,
        names,
        alerts: alerts(c, edge)?,
        max_alerts: MAX_PER_EDGE_KIND,
    })
}

fn alerts(c: &Connection, edge: &str) -> rusqlite::Result<i64> {
    c.query_row(
        "SELECT count(*) FROM alerts WHERE kind = ?1 AND edge_id = ?2",
        [KIND, edge],
        |r| r.get(0),
    )
}

/// The alert a `blocked_name_reached` event raises: one per edge, device and name, its count going
/// up by the connections the event stands for. Another bundle may block the name later, so only the
/// details name one. `None` for an event without a device or name. The
/// fields come from the edge, so each is checked for type and size.
pub fn alert(tx: &Transaction<'_>, edge: &str, e: &EventRecord) -> rusqlite::Result<Option<RaiseSpec>> {
    let text = |k: &str| event_str(e, k).filter(|s| !s.is_empty());
    let address = |k: &str| {
        let ip = event_str(e, k)?.parse::<std::net::IpAddr>().ok()?;
        Some(ip.to_canonical().to_string())
    };
    let number = |k: &str| e.fields.get(k).and_then(serde_json::Value::as_u64);
    let mac = event_str(e, "mac").filter(|m| picket_api::unifi::is_mac(m));
    let (Some(mac), Some(name)) = (mac, text("name").filter(|n| n.len() <= 253)) else {
        return Ok(None);
    };
    let source_addr = address("source_addr");
    let at = crate::util::ts(&e.h.ts);
    let device = crate::unifi::topology::device_display_name(
        tx,
        &crate::logs::record::Rec {
            edge: edge.into(),
            ts: at.clone(),
            client_ip: source_addr.clone().unwrap_or_default(),
            mac: Some(mac.into()),
            ..Default::default()
        },
    )?;
    let device = crate::util::sanitize_for_message(device.as_deref().unwrap_or(mac), 128);
    let reached = crate::util::sanitize_for_message(name, 256);
    let title = if text("source") == Some("gateway") {
        format!("{device} reached {reached}, which Picket blocks for it")
    } else {
        format!("A sensor saw {device} reach {reached}, which Picket blocks for it")
    };
    let connections = number("connections").map_or(1, |n| u32::try_from(n).unwrap_or(u32::MAX));
    let spec = RaiseSpec::new(
        KIND,
        Severity::Warning,
        format!("{KIND}:{edge}:{mac}:{name}"),
        title,
        json!({
            "edge": edge, "device": mac, "mac": mac, "device_key": format!("mac:{mac}"),
            "source_addr": source_addr, "name": name,
            "domain": crate::psl::grouping_key(name), "server": address("server"),
            "port": number("port"), "seen_in": text("seen_in"), "source": text("source"),
            "answered_at": at, "last": text("last"), "profile": text("profile"),
            "bundle": text("bundle"), "head": text("head"), "key": text("key"),
        }),
    )
    .edge(edge)
    .occurrences(connections);
    Ok(Some(spec))
}

/// Raises the alert if the gateway's reader skipped names since the last stored heartbeat, as too many
/// came at once. Called before `hb` is stored in the same transaction, so each name counts once, also across
/// a restart of core. Without an earlier heartbeat there is nothing to compare with.
pub fn raise_skipped_in(
    alerts: &Alerts,
    tx: &Transaction<'_>,
    edge: &str,
    edge_name: &str,
    hb: &Heartbeat,
    ch: &mut Changes,
) -> rusqlite::Result<()> {
    let Some(total) = hb.name_reader.as_ref().map(|r| r.dropped).filter(|n| *n > 0) else {
        return Ok(());
    };
    let before: Option<String> = tx
        .prepare_cached("SELECT heartbeat_json FROM edge_status WHERE edge_id = ?1")?
        .query_row([edge], |r| r.get(0))
        .optional()?
        .flatten();
    let Some(before) = before.and_then(|j| serde_json::from_str::<Heartbeat>(&j).ok()) else {
        return Ok(());
    };
    // The edge counts from 0 after its start, and after the reader was off.
    let told = before
        .name_reader
        .filter(|_| before.boot == hb.boot)
        .map_or(0, |r| r.dropped);
    let new = total.checked_sub(told).unwrap_or(total);
    if new == 0 {
        return Ok(());
    }
    let key = format!("{SKIPPED}:{edge}");
    let open = open_by_dedupe_keys(tx, std::slice::from_ref(&key))?
        .pop()
        .map(|a| a.details);
    let had = |k: &str| open.as_ref().and_then(|d| d.get(k));
    let skipped = had("skipped")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0)
        .saturating_add(new);
    let since = had("since")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);
    let since = since.unwrap_or_else(|| alerts.now_ts());
    let spec = RaiseSpec::new(
        SKIPPED,
        Severity::Warning,
        key,
        format!("Edge {edge_name}: too many new connections at once to check every name"),
        json!({ "edge": edge, "skipped": skipped, "since": since }),
    )
    .edge(edge);
    alerts.raise_in(tx, &spec, ch)?;
    Ok(())
}
