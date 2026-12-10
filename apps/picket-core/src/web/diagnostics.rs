//! System → Diagnostics (#369): core's own diagnostic lines from its buffer ([`crate::diag`]),
//! and the edges with their connectivity. A connected edge's lines are read from it a page at a
//! time over its session (#418, [`crate::edges::hub::Hub::diag_page`]); core keeps no copy.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};

use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::{Json, extract::State};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::api::limit_param;
use super::error::{ApiError, ApiQuery, ApiResult};
use crate::diag::{BUFFER, Cursor, DiagPage, EXPORT_BYTES, Filter, PAGE_RECORDS, Severity};
use crate::state::SharedState;

/// Where diagnostic lines come from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum SourceKind {
    Core,
    Edge,
}

/// A source of diagnostic lines.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct DiagSource {
    pub kind: SourceKind,
    /// `core`, or the edge's id.
    pub id: String,
    pub name: String,
    /// Whether its lines can be read now: core's always; an edge's while it has a session.
    pub available: bool,
    /// Whether it is connected: core always is; an edge while its session is.
    pub online: bool,
    /// An edge's last heartbeat or hello (RFC 3339); null for core and an edge never seen.
    pub last_seen: Option<String>,
    /// Where an edge's lines go, why not its SSD, and how many were lost, as its last heartbeat
    /// says (#248); null for core and before a heartbeat that says.
    pub diag_log: Option<picket_api::session::DiagLog>,
}

/// `GET diagnostics/sources`: core, then each edge.
pub async fn sources(State(s): State<SharedState>) -> ApiResult<Json<Vec<DiagSource>>> {
    let m = s.config.model().await?;
    let statuses: BTreeMap<_, _> = crate::edges::statuses(&s.db, s.clock.now())
        .await?
        .into_iter()
        .map(|st| (st.edge.clone(), st))
        .collect();
    let core = DiagSource {
        kind: SourceKind::Core,
        id: "core".into(),
        name: "picket-core".into(),
        available: true,
        online: true,
        last_seen: None,
        diag_log: None,
    };
    let edges = m.edges.values().map(|e| {
        let st = statuses.get(&e.id);
        DiagSource {
            kind: SourceKind::Edge,
            id: e.id.clone(),
            name: e.name.clone(),
            // Its lines are read over its session: there while it is.
            available: s.edges.hub.connected(&e.id),
            online: st.is_some_and(|st| st.online),
            last_seen: st.and_then(|st| st.last_seen.clone()),
            diag_log: s.edges.hub.live(&e.id).heartbeat.and_then(|h| h.diag_log.clone()),
        }
    });
    Ok(Json(std::iter::once(core).chain(edges).collect()))
}

/// `?severity=…&from=…&to=…&q=…&cursor=…&limit=…`
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
pub struct DiagQuery {
    /// Lines of this severity or a worse one.
    pub severity: Option<Severity>,
    /// Oldest line time (RFC 3339).
    pub from: Option<String>,
    /// End of the range, exclusive (RFC 3339).
    pub to: Option<String>,
    /// Text the line or its module holds, ignoring case.
    #[schemars(length(min = 1, max = 256))]
    pub q: Option<String>,
    /// The `next_cursor` of the previous page: older lines.
    #[schemars(length(min = 1))]
    pub cursor: Option<String>,
    /// Lines per page (default and most 200; else 400).
    #[schemars(range(min = 1, max = PAGE_RECORDS))]
    pub limit: Option<usize>,
}

// `DiagQuery::limit`'s description states it.
const _: () = assert!(PAGE_RECORDS == 200);

fn time_param(name: &str, v: Option<&str>) -> ApiResult<Option<jiff::Timestamp>> {
    v.map(|t| {
        crate::util::parse_ts(t).ok_or_else(|| ApiError::bad_request(format!("{name}: an RFC 3339 time")))
    })
    .transpose()
}

/// The filter of a page or an export, checked.
fn filter(
    severity: Option<Severity>,
    from: Option<&str>,
    to: Option<&str>,
    q: Option<String>,
) -> ApiResult<Filter> {
    let text = q.filter(|t| !t.is_empty());
    // Characters, as the schema's `maxLength` counts them.
    if text.as_ref().is_some_and(|t| t.chars().count() > 256) {
        return Err(ApiError::bad_request("q: at most 256 characters"));
    }
    Ok(Filter {
        severity,
        from: time_param("from", from)?,
        to: time_param("to", to)?,
        text,
    })
}

/// `GET diagnostics/core`: core's lines, newest first.
pub async fn core(ApiQuery(q): ApiQuery<DiagQuery>) -> ApiResult<Json<DiagPage>> {
    let limit = limit_param(q.limit, PAGE_RECORDS, PAGE_RECORDS)?;
    let cursor = q
        .cursor
        .as_deref()
        .map(|c| Cursor::decode(c).ok_or_else(|| ApiError::bad_request("bad cursor")))
        .transpose()?;
    let filter = filter(q.severity, q.from.as_deref(), q.to.as_deref(), q.q)?;
    Ok(Json(BUFFER.page(&filter, cursor, limit)))
}

/// Which of an edge's processes wrote a line.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum EdgeProcess {
    /// picket-edge, the service.
    #[default]
    Edge,
    /// picket-edge-helper.
    Helper,
    /// picket-edge-update.
    Updater,
}

impl From<EdgeProcess> for picket_api::diag::Source {
    fn from(p: EdgeProcess) -> Self {
        match p {
            EdgeProcess::Edge => Self::Edge,
            EdgeProcess::Helper => Self::Helper,
            EdgeProcess::Updater => Self::Updater,
        }
    }
}

/// `?process=…&severity=…&from=…&to=…&q=…&cursor=…&limit=…`
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
pub struct EdgeDiagQuery {
    /// The process whose lines to give (default `edge`).
    pub process: Option<EdgeProcess>,
    /// Lines of this severity or a worse one.
    pub severity: Option<Severity>,
    /// Oldest line time (RFC 3339).
    pub from: Option<String>,
    /// End of the range, exclusive (RFC 3339).
    pub to: Option<String>,
    /// Text the line holds, ignoring case.
    #[schemars(length(min = 1, max = 256))]
    pub q: Option<String>,
    /// The `next_cursor` of the previous page: older lines.
    #[schemars(length(min = 1, max = 256))]
    pub cursor: Option<String>,
    /// Lines per page (default and most 200).
    #[schemars(range(min = 1, max = 200))]
    pub limit: Option<usize>,
}

// `EdgeDiagQuery::limit`'s description states it.
const _: () = assert!(picket_api::diag::PAGE_RECORDS == 200);

/// One of an edge's lines.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct EdgeDiagRecord {
    /// Opaque, unique among the edge's lines.
    pub id: String,
    /// When the edge wrote it (RFC 3339).
    pub at: String,
    pub severity: Severity,
    /// The line, redacted where the edge wrote it.
    pub text: String,
}

/// Why some of an edge's lines older than the cursor (or the newest, without one) are missing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum EdgeDiagGap {
    /// The edge's in-memory buffer of lines written while its SSD wasn't taking them was full and
    /// dropped older ones.
    Dropped,
    /// The edge restarted since the cursor was given: the lines its buffer held are gone.
    Restarted,
    /// Retention deleted the log file the cursor was in, and the older ones.
    Removed,
}

/// A page of an edge's lines, newest first.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct EdgeDiagPage {
    pub items: Vec<EdgeDiagRecord>,
    /// Pass as `cursor` for older lines; null when the page reaches the oldest line held.
    pub next_cursor: Option<String>,
    /// Lines are missing, and why; null when none are known to be.
    pub gap: Option<EdgeDiagGap>,
}

impl From<picket_api::diag::Page> for EdgeDiagPage {
    fn from(p: picket_api::diag::Page) -> Self {
        use picket_api::diag::Gap;
        Self {
            items: p
                .items
                .into_iter()
                .map(|l| EdgeDiagRecord {
                    id: l.id,
                    at: crate::util::ts(&l.at),
                    severity: l.severity.into(),
                    text: l.text,
                })
                .collect(),
            next_cursor: p.next_cursor,
            gap: p.gap.map(|g| match g {
                Gap::Dropped => EdgeDiagGap::Dropped,
                Gap::Restarted => EdgeDiagGap::Restarted,
                Gap::Removed => EdgeDiagGap::Removed,
            }),
        }
    }
}

/// `GET diagnostics/edges/{edge}`: one page of a connected edge's lines, newest first, read from
/// the edge over its session.
pub async fn edge(
    State(s): State<SharedState>,
    axum::extract::Path(edge): axum::extract::Path<String>,
    ApiQuery(q): ApiQuery<EdgeDiagQuery>,
) -> ApiResult<Json<EdgeDiagPage>> {
    use crate::edges::hub::DiagFailure;
    let limit = limit_param(q.limit, PAGE_RECORDS, PAGE_RECORDS)?;
    let f = filter(q.severity, q.from.as_deref(), q.to.as_deref(), q.q)?;
    if q.cursor.as_ref().is_some_and(|c| c.is_empty() || c.len() > 256) {
        return Err(ApiError::bad_request("bad cursor"));
    }
    if !s.config.model().await?.edges.contains_key(&edge) {
        return Err(ApiError::not_found("no such edge"));
    }
    let query = picket_api::diag::Query {
        source: q.process.unwrap_or_default().into(),
        severity: f.severity.map(Into::into),
        from: f.from,
        to: f.to,
        text: f.text,
        cursor: q.cursor,
        limit,
    };
    let unavailable = |code, m: &str| ApiError::new(StatusCode::SERVICE_UNAVAILABLE, code, m.to_owned());
    match s.edges.hub.diag_page(&edge, query).await {
        Ok(page) => Ok(Json(page.into())),
        Err(DiagFailure::Offline) => Err(unavailable("offline", "the edge isn't connected")),
        Err(DiagFailure::Ended) => Err(unavailable(
            "offline",
            "the edge's session ended before it answered; try again",
        )),
        Err(DiagFailure::Busy) => Err(unavailable(
            "busy",
            "diagnostics are being read from this edge or others already; try again in a moment",
        )),
        Err(DiagFailure::TimedOut) => Err(ApiError::new(
            StatusCode::GATEWAY_TIMEOUT,
            "timed_out",
            "the edge didn't answer in time",
        )),
        Err(DiagFailure::BadCursor) => Err(ApiError::bad_request("bad cursor")),
    }
}

/// `?severity=…&from=…&to=…&q=…`
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
pub struct DiagExportQuery {
    /// Lines of this severity or a worse one.
    pub severity: Option<Severity>,
    /// Oldest line time (RFC 3339); at most 72 hours back, which is also the default.
    pub from: Option<String>,
    /// End of the range, exclusive (RFC 3339).
    pub to: Option<String>,
    /// Text the line or its module holds, ignoring case.
    #[schemars(length(min = 1, max = 256))]
    pub q: Option<String>,
}

/// Whether an export of core's lines is being made: one at a time.
static EXPORTING: AtomicBool = AtomicBool::new(false);

/// Holds [`EXPORTING`] until dropped.
struct Exporting;

impl Exporting {
    fn start() -> Option<Self> {
        // Built only once acquired: a guard made and dropped on refusal would clear the flag the
        // running export holds.
        if EXPORTING.swap(true, Ordering::AcqRel) {
            None
        } else {
            Some(Self)
        }
    }
}

impl Drop for Exporting {
    fn drop(&mut self) {
        EXPORTING.store(false, Ordering::Release);
    }
}

/// An export's text with the slot it holds ([`Exporting`]).
struct ExportBody {
    text: String,
    _slot: Exporting,
}

impl AsRef<[u8]> for ExportBody {
    fn as_ref(&self) -> &[u8] {
        self.text.as_bytes()
    }
}

/// `GET diagnostics/core/export`: the lines a filter matches from the last 72 hours, oldest
/// first, as a text file of at most 10 MiB (the newest lines, after a line saying older ones
/// were left out).
pub async fn core_export(ApiQuery(q): ApiQuery<DiagExportQuery>) -> ApiResult<Response> {
    let filter = filter(q.severity, q.from.as_deref(), q.to.as_deref(), q.q)?;
    let exporting = Exporting::start().ok_or_else(|| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "busy",
            "another export of core's diagnostics is being made; try again in a moment",
        )
    })?;
    let now = crate::util::now();
    let text = BUFFER.export(&filter, now, EXPORT_BYTES);
    // The bytes hold the slot until the transport frees them, once sent or the connection gone:
    // an export is in progress while its bytes are still held.
    let body = axum::body::Body::from(bytes::Bytes::from_owner(ExportBody {
        text,
        _slot: exporting,
    }));
    let name = format!("picket-core-diagnostics-{}.txt", now.strftime("%Y%m%dT%H%M%SZ"));
    Ok((
        [
            (header::CONTENT_TYPE, "text/plain; charset=utf-8".to_owned()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{name}\""),
            ),
        ],
        body,
    )
        .into_response())
}

/// The export's body, for the document.
pub fn export_schema(_: &mut super::openapi::Components) -> serde_json::Value {
    serde_json::json!({
        "type": "string",
        "description": "Core's lines, oldest first, one per line: time, severity, module and text."
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refused_export_leaves_the_running_one_holding_the_slot() {
        let running = Exporting::start().expect("free");
        assert!(Exporting::start().is_none());
        // A second refusal: the first one didn't free the slot.
        assert!(Exporting::start().is_none());
        drop(running);
        assert!(Exporting::start().is_some());
    }
}
