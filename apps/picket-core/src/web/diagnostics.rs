//! System → Diagnostics (#369): core's own diagnostic lines from its buffer ([`crate::diag`]),
//! and the edges with their connectivity. A connected edge's lines are read from it a page at a
//! time over its session (#418, [`crate::edges::hub::Hub::diag_page`]); core keeps no copy.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};

use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::{Json, extract::State};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::api::limit_param;
use super::error::{ApiError, ApiPath, ApiQuery, ApiResult};
use crate::diag::{BUFFER, Component, Cursor, DiagPage, EXPORT_BYTES, Filter, PAGE_RECORDS, Severity};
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
    let statuses: BTreeMap<_, _> = crate::edges::statuses(&s)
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

/// The longest text a filter takes, in characters.
const MAX_TEXT: usize = 256;
/// The longest cursor passed on to an edge.
const MAX_EDGE_CURSOR: usize = 256;

/// `?severity=…&from=…&to=…&q=…&cursor=…&limit=…`
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
pub struct DiagQuery {
    /// Lines of these, separated by commas: areas (`DiagArea`), and plugins as `plugin:` and their module.
    pub component: Option<String>,
    /// Lines of this severity or a worse one.
    pub severity: Option<Severity>,
    /// Oldest line time (RFC 3339).
    #[schemars(extend("format" = "date-time"))]
    pub from: Option<String>,
    /// End of the range, exclusive (RFC 3339).
    #[schemars(extend("format" = "date-time"))]
    pub to: Option<String>,
    /// Text the line or its module holds, ignoring case.
    #[schemars(length(max = MAX_TEXT))]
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
    if text.as_ref().is_some_and(|t| t.chars().count() > MAX_TEXT) {
        return Err(ApiError::bad_request(format!("q: at most {MAX_TEXT} characters")));
    }
    Ok(Filter {
        severity,
        from: time_param("from", from)?,
        to: time_param("to", to)?,
        text,
        ..Filter::default()
    })
}

/// The most components that a filter names: Core's areas and every plugin of an installation.
const MAX_COMPONENTS: usize = 100;

/// The components that a query names, checked.
fn components(names: Option<&str>) -> ApiResult<Vec<Component>> {
    let names: Vec<_> = names
        .into_iter()
        .flat_map(|n| n.split(','))
        .filter(|n| !n.is_empty())
        .collect();
    if names.len() > MAX_COMPONENTS {
        return Err(ApiError::bad_request(format!(
            "component: at most {MAX_COMPONENTS}"
        )));
    }
    let known = |c| {
        Component::parse(c)
            .ok_or_else(|| ApiError::bad_request("component: an area, or `plugin:` and a module"))
    };
    names.into_iter().map(known).collect()
}

/// `GET diagnostics/core`: core's lines, newest first.
pub async fn core(ApiQuery(q): ApiQuery<DiagQuery>) -> ApiResult<Json<DiagPage>> {
    let limit = limit_param(q.limit, PAGE_RECORDS, PAGE_RECORDS)?;
    let cursor = q
        .cursor
        .as_deref()
        .map(|c| Cursor::decode(c).ok_or_else(|| ApiError::bad_request("bad cursor")))
        .transpose()?;
    let filter = Filter {
        components: components(q.component.as_deref())?,
        ..filter(q.severity, q.from.as_deref(), q.to.as_deref(), q.q)?
    };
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
    #[schemars(extend("format" = "date-time"))]
    pub from: Option<String>,
    /// End of the range, exclusive (RFC 3339).
    #[schemars(extend("format" = "date-time"))]
    pub to: Option<String>,
    /// Text the line holds, ignoring case.
    #[schemars(length(max = MAX_TEXT))]
    pub q: Option<String>,
    /// The `next_cursor` of the previous page: older lines.
    #[schemars(length(min = 1, max = MAX_EDGE_CURSOR))]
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
    /// Retention deleted the log file the cursor was in, or older rotated files before the oldest
    /// file still kept in the requested range.
    Removed,
    /// The edge could not read a log file or its retention metadata.
    Unreadable,
}

/// A page of an edge's lines, newest first.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct EdgeDiagPage {
    pub items: Vec<EdgeDiagRecord>,
    /// Pass as `cursor` for older lines; null when the page reaches the oldest line held.
    pub next_cursor: Option<String>,
    /// Lines are missing, and why; empty when none are known to be.
    pub gaps: Vec<EdgeDiagGap>,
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
            gaps: p
                .gaps
                .into_iter()
                .map(|g| match g {
                    Gap::Dropped => EdgeDiagGap::Dropped,
                    Gap::Restarted => EdgeDiagGap::Restarted,
                    Gap::Removed => EdgeDiagGap::Removed,
                    Gap::Unreadable => EdgeDiagGap::Unreadable,
                })
                .collect(),
        }
    }
}

/// `GET diagnostics/edges/{edge}`: one page of a connected edge's lines, newest first, read from
/// the edge over its session.
pub async fn edge(
    State(s): State<SharedState>,
    ApiPath(edge): ApiPath<String>,
    ApiQuery(q): ApiQuery<EdgeDiagQuery>,
) -> ApiResult<Json<EdgeDiagPage>> {
    use crate::edges::hub::DiagFailure;
    let limit = limit_param(q.limit, PAGE_RECORDS, PAGE_RECORDS)?;
    let f = filter(q.severity, q.from.as_deref(), q.to.as_deref(), q.q)?;
    if q.cursor
        .as_ref()
        .is_some_and(|c| c.is_empty() || c.len() > MAX_EDGE_CURSOR)
    {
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

/// `?process=…&severity=…&from=…&to=…&q=…`
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
pub struct EdgeDiagExportQuery {
    /// The process whose lines to export (default `edge`).
    pub process: Option<EdgeProcess>,
    /// Lines of this severity or a worse one.
    pub severity: Option<Severity>,
    /// Oldest line time (RFC 3339); at most 72 hours back, which is also the default.
    #[schemars(extend("format" = "date-time"))]
    pub from: Option<String>,
    /// End of the range, exclusive (RFC 3339).
    #[schemars(extend("format" = "date-time"))]
    pub to: Option<String>,
    /// Text the line holds, ignoring case.
    #[schemars(length(max = MAX_TEXT))]
    pub q: Option<String>,
}

/// The edges an export is being made of: one at a time per edge.
static EXPORTING_EDGES: std::sync::Mutex<BTreeSet<String>> = std::sync::Mutex::new(BTreeSet::new());

/// Holds an edge's place in [`EXPORTING_EDGES`] until dropped.
struct ExportingEdge(String);

impl ExportingEdge {
    fn start(edge: &str) -> Option<Self> {
        let mut set = EXPORTING_EDGES
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        set.insert(edge.to_owned()).then(|| Self(edge.to_owned()))
    }
}

impl Drop for ExportingEdge {
    fn drop(&mut self) {
        EXPORTING_EDGES
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.0);
    }
}

/// Bytes an edge export keeps free for its truncation line.
const TRUNCATED_ROOM: usize = 128;

/// How long an edge export may take in all: what it read by then is exported, marked.
const EDGE_EXPORT_TIME: std::time::Duration = std::time::Duration::from_secs(120);
/// How long an edge export waits for the edge's slot (a viewer's read in flight) before a page.
const EDGE_EXPORT_BUSY_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

fn edge_diag_failure_error(e: crate::edges::hub::DiagFailure) -> ApiError {
    use crate::edges::hub::DiagFailure;
    match e {
        DiagFailure::Offline | DiagFailure::Ended => ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "offline",
            "the edge isn't connected",
        ),
        DiagFailure::Busy => ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "busy",
            "diagnostics are being read from this edge or others already; try again in a moment",
        ),
        DiagFailure::TimedOut => ApiError::new(
            StatusCode::GATEWAY_TIMEOUT,
            "timed_out",
            "the edge didn't answer in time",
        ),
        DiagFailure::BadCursor => ApiError::new(
            StatusCode::BAD_GATEWAY,
            "edge_error",
            "the edge refused its own cursor",
        ),
    }
}

fn format_edge_export_page(
    name: &str,
    cursor_present: bool,
    page: picket_api::diag::Page,
) -> (Vec<String>, Option<String>) {
    // Lines the edge says are missing: between the last page and this one (restarted, or the
    // cursor's file vanished while older buffered lines remain), or older than this page's
    // lines (retention-pruned older rotated files or a dropped in-memory buffer).
    let cursor_file_removed =
        cursor_present && !page.items.is_empty() && page.items.iter().all(|l| l.id.starts_with('m'));
    let mut before_marks = Vec::new();
    let mut after_marks = Vec::new();
    for g in &page.gaps {
        let (before, why) = match g {
            picket_api::diag::Gap::Restarted => {
                (true, "the edge restarted: lines it kept in memory are gone")
            }
            picket_api::diag::Gap::Removed => (
                cursor_file_removed,
                "a log file was deleted by the edge's retention",
            ),
            picket_api::diag::Gap::Unreadable => {
                (cursor_file_removed, "the edge could not read a diagnostic file")
            }
            picket_api::diag::Gap::Dropped => (false, "the edge's in-memory buffer dropped older lines"),
        };
        let mark = format!("[gap: lines are missing here: {why}]\n");
        if before {
            before_marks.push(mark);
        } else {
            after_marks.push(mark);
        }
    }
    let page_lines = page.items.into_iter().map(|l| {
        format!(
            "{} {:<5} {name}: {}\n",
            crate::util::ts(&l.at),
            format!("{:?}", crate::diag::Severity::from(l.severity)).to_uppercase(),
            l.text
        )
    });
    let combined = before_marks
        .into_iter()
        .chain(page_lines)
        .chain(after_marks)
        .collect();
    (combined, page.next_cursor)
}

/// `GET diagnostics/edges/{edge}/export`: the lines a filter matches from the last 72 hours of a
/// connected edge's, oldest first, as a text file of at most 10 MiB (the newest lines, after a
/// line saying older ones were left out). Read from the edge a page at a time, as the viewer does.
pub async fn edge_export(
    State(s): State<SharedState>,
    ApiPath(edge): ApiPath<String>,
    ApiQuery(q): ApiQuery<EdgeDiagExportQuery>,
) -> ApiResult<Response> {
    use crate::edges::hub::DiagFailure;
    let f = filter(q.severity, q.from.as_deref(), q.to.as_deref(), q.q)?;
    if !s.config.model().await?.edges.contains_key(&edge) {
        return Err(ApiError::not_found("no such edge"));
    }
    let exporting = ExportingEdge::start(&edge).ok_or_else(|| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "busy",
            "another export of this edge's diagnostics is being made; try again in a moment",
        )
    })?;
    let now = s.clock.now();
    let floor = now - crate::diag::EXPORT_SPAN;
    let process = q.process.unwrap_or_default();
    let mut query = picket_api::diag::Query {
        source: process.into(),
        severity: f.severity.map(Into::into),
        from: Some(f.from.map_or(floor, |t| t.max(floor))),
        to: f.to,
        text: f.text,
        cursor: None,
        limit: picket_api::diag::PAGE_RECORDS,
    };
    let name = match process {
        EdgeProcess::Edge => "picket-edge",
        EdgeProcess::Helper => "picket-edge-helper",
        EdgeProcess::Updater => "picket-edge-update",
    };
    let deadline = tokio::time::Instant::now() + EDGE_EXPORT_TIME;
    // Newest first, as the pages come.
    let mut lines = Vec::new();
    let (mut bytes, mut cut) = (0usize, None);
    'pages: loop {
        if tokio::time::Instant::now() >= deadline {
            cut = Some("the edge took too long to read them all");
            break;
        }
        let busy_until = (tokio::time::Instant::now() + EDGE_EXPORT_BUSY_WAIT).min(deadline);
        let page = loop {
            // The whole export's deadline bounds each page read too.
            let Ok(read) =
                tokio::time::timeout_at(deadline, s.edges.hub.diag_page(&edge, query.clone())).await
            else {
                cut = Some("the edge took too long to read them all");
                break 'pages;
            };
            match read {
                Err(DiagFailure::Busy) if tokio::time::Instant::now() < busy_until => {
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                }
                Ok(p) => break p,
                // Nothing read yet: say why, as a page read would.
                Err(e) if lines.is_empty() => return Err(edge_diag_failure_error(e)),
                Err(_) => {
                    cut = Some("the edge stopped answering");
                    break 'pages;
                }
            }
        };
        let (batch, next_cursor) = format_edge_export_page(name, query.cursor.is_some(), page);
        for line in batch {
            // Room is kept for the truncation line.
            if bytes + line.len() > EXPORT_BYTES - TRUNCATED_ROOM {
                cut = Some("to keep this export within 10 MiB");
                break 'pages;
            }
            bytes += line.len();
            lines.push(line);
        }
        match next_cursor {
            Some(c) => query.cursor = Some(c),
            None => break,
        }
    }
    let mut text = String::with_capacity(bytes + 128);
    if let Some(why) = cut {
        text.push_str(&format!("[truncated: older lines were left out: {why}]\n"));
    }
    for line in lines.iter().rev() {
        text.push_str(line);
    }
    let file = format!("{name}-diagnostics-{edge}-{}.txt", now.strftime("%Y%m%dT%H%M%SZ"));
    let body = export_body(text, exporting, s.recovery.stream_idle());
    Ok((
        [
            (header::CONTENT_TYPE, "text/plain; charset=utf-8".to_owned()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{file}\""),
            ),
        ],
        body,
    )
        .into_response())
}

/// `?severity=…&from=…&to=…&q=…`
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
pub struct DiagExportQuery {
    /// Lines of these, separated by commas: areas (`DiagArea`), and plugins as `plugin:` and their module.
    pub component: Option<String>,
    /// Lines of this severity or a worse one.
    pub severity: Option<Severity>,
    /// Oldest line time (RFC 3339); at most 72 hours back, which is also the default.
    #[schemars(extend("format" = "date-time"))]
    pub from: Option<String>,
    /// End of the range, exclusive (RFC 3339).
    #[schemars(extend("format" = "date-time"))]
    pub to: Option<String>,
    /// Text the line or its module holds, ignoring case.
    #[schemars(length(max = MAX_TEXT))]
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

/// Bytes an export sends at a time: each a copy, so a stalled response holds no more of the
/// text than these once [`export_body`] has dropped it.
const EXPORT_CHUNK: usize = 64 << 10;

/// An export's text as a response body, sent a chunk at a time while `slot` is held. When the
/// client goes, or takes the chunks too slowly ([`super::download::BodyWriter::send`]), the text and
/// the slot are dropped, and the response then fails rather than ending as if the file were whole.
fn export_body<S: Send + 'static>(text: String, slot: S, idle: std::time::Duration) -> axum::body::Body {
    let (mut writer, body) = super::download::body(1);
    tokio::spawn(async move {
        // Bound after the slot, so the text drops first: the slot frees only once it's gone.
        let slot = slot;
        let text = text;
        for chunk in text.as_bytes().chunks(EXPORT_CHUNK) {
            let chunk = bytes::Bytes::copy_from_slice(chunk);
            if writer.send(chunk, idle).await.is_err() {
                return;
            }
        }
        // Before the response ends: its client may ask for another export at once.
        drop(text);
        drop(slot);
        writer.finish();
    });
    body
}

/// `GET diagnostics/core/export`: the lines a filter matches from the last 72 hours, oldest
/// first, as a text file of at most 10 MiB (the newest lines, after a line saying older ones
/// were left out).
pub async fn core_export(
    State(s): State<SharedState>,
    ApiQuery(q): ApiQuery<DiagExportQuery>,
) -> ApiResult<Response> {
    let filter = Filter {
        components: components(q.component.as_deref())?,
        ..filter(q.severity, q.from.as_deref(), q.to.as_deref(), q.q)?
    };
    let exporting = Exporting::start().ok_or_else(|| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "busy",
            "another export of core's diagnostics is being made; try again in a moment",
        )
    })?;
    // The buffer dates its lines by the host clock, so the window does too.
    let now = crate::clock::host_now();
    let text = BUFFER.export(&filter, now, EXPORT_BYTES);
    let body = export_body(text, exporting, s.recovery.stream_idle());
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

/// An edge export's body, for the document.
pub fn edge_export_schema(_: &mut super::openapi::Components) -> serde_json::Value {
    serde_json::json!({
        "type": "string",
        "description": "The edge's lines, oldest first, one per line: time, severity, process and text."
    })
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

    /// A client that takes a chunk just before each idle limit still can't keep the slot.
    #[tokio::test(start_paused = true)]
    async fn a_trickled_export_gives_up_its_slot_and_fails() {
        use futures_util::StreamExt as _;
        let slot = std::sync::Arc::new(());
        let idle = std::time::Duration::from_secs(60);
        let text = "x".repeat(20 * EXPORT_CHUNK);
        let mut chunks = export_body(text, slot.clone(), idle).into_data_stream();
        let mut taken = 0;
        let end = loop {
            match chunks.next().await {
                Some(Ok(_)) => taken += 1,
                end => break end,
            }
            tokio::time::sleep(idle * 9 / 10).await; // flaky-ok: paused clock
        };
        assert!(matches!(end, Some(Err(_))) && taken < 20, "cut off: {taken}");
        assert_eq!(std::sync::Arc::strong_count(&slot), 1, "the slot is free");
    }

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
