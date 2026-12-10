//! System → Diagnostics (#369): core's own diagnostic lines from its buffer ([`crate::diag`]),
//! and the edges with their connectivity. Edges' own lines are not available yet (#418).

use std::collections::BTreeMap;

use axum::{Json, extract::State};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::api::limit_param;
use super::error::{ApiError, ApiQuery, ApiResult};
use crate::diag::{BUFFER, Cursor, DiagPage, Filter, PAGE_RECORDS, Severity};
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
    /// Whether its lines can be read now. Edges' lines can't yet.
    pub available: bool,
    /// Whether it is connected: core always is; an edge while its session is.
    pub online: bool,
    /// An edge's last heartbeat or hello (RFC 3339); null for core and an edge never seen.
    pub last_seen: Option<String>,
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
    };
    let edges = m.edges.values().map(|e| {
        let st = statuses.get(&e.id);
        DiagSource {
            kind: SourceKind::Edge,
            id: e.id.clone(),
            name: e.name.clone(),
            available: false,
            online: st.is_some_and(|st| st.online),
            last_seen: st.and_then(|st| st.last_seen.clone()),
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

/// `GET diagnostics/core`: core's lines, newest first.
pub async fn core(ApiQuery(q): ApiQuery<DiagQuery>) -> ApiResult<Json<DiagPage>> {
    let limit = limit_param(q.limit, PAGE_RECORDS, PAGE_RECORDS)?;
    let cursor = q
        .cursor
        .as_deref()
        .map(|c| Cursor::decode(c).ok_or_else(|| ApiError::bad_request("bad cursor")))
        .transpose()?;
    let text = q.q.filter(|t| !t.is_empty());
    // Characters, as the schema's `maxLength` counts them.
    if text.as_ref().is_some_and(|t| t.chars().count() > 256) {
        return Err(ApiError::bad_request("q: at most 256 characters"));
    }
    let filter = Filter {
        severity: q.severity,
        from: time_param("from", q.from.as_deref())?,
        to: time_param("to", q.to.as_deref())?,
        text,
    };
    Ok(Json(BUFFER.page(&filter, cursor, limit)))
}
