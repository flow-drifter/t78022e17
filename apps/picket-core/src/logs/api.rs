//! The UI API routes over the query log (core.md §12; api.md §7):
//!
//! | Route | |
//! |---|---|
//! | `GET logs` | search: time range, edge, client, device, qname (exact, suffix, substring), decision, profile, bundle; newest partition first, cursor pagination |
//! | `GET logs/export` | every record the search finds, as one JSON file, streamed |
//! | `GET logs/{id}` | one record: the reply the client got, the upstream answer, attribution with roles, lookups, would-blocks, versions |
//! | `GET top?kind=blocked\|allowed\|clients&window&edge&limit` | the dashboard's top panels (api.md §7) |
//! | `GET devices` | the devices in the logged records (Clients page) |
//! | `GET devices/{id}` | one device, by its controller's ID |
//! | `GET query-summary?device=…\|profile=…&window&edge` | the device and per-profile views |
//! | `GET trial-results?profile&bundle&window&edge` | a trial bundle's would-blocks |
//! | `GET alerts/{id}/evidence` | an alert's evidence copies, counts, answers and `wire_mismatch` examples |
//!
//! A window longer than the query-log retention is refused (`422`, api.md §7).

use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use schemars::JsonSchema;
use serde::Deserialize;

use super::query::{self, BadQuery, Scope, Subject};
use crate::state::SharedState;
use crate::web::error::{ApiError, ApiPath, ApiQuery, ApiResult};
use crate::web::openapi::{Op, Routes};
use crate::web::range::{RangeQuery, RangeUsed};

fn map_err(e: anyhow::Error) -> ApiError {
    if let Some(b) = e.downcast_ref::<BadQuery>() {
        return ApiError::bad_request(b.0.clone());
    }
    match e.downcast_ref::<query::RangeNotRetained>() {
        Some(r) => crate::web::range::not_retained(r.0),
        None => ApiError::from(e),
    }
}

/// [`map_err`] of a read of the partitions. One that is damaged fails every read over its hour: the
/// analysis checks them all and sets it aside, and the next request goes without it.
fn read_err(s: &SharedState, e: anyhow::Error) -> ApiError {
    if super::partition::is_damage(&e) {
        let hours = s.logs.writer().store().list().unwrap_or_default();
        s.analysis.suspect(hours.into_iter().map(|(hour, _)| hour));
    }
    map_err(e)
}

/// Why an ID names no device. Another gateway than `edge` may list one with it.
fn unlisted(edge: Option<&str>) -> &'static str {
    match edge {
        Some(_) => "no device Picket lists on this gateway has this ID",
        None => "no device Picket lists has this ID",
    }
}

/// The MAC of the device a filter names by its controller's ID; the log names devices by MAC.
async fn filter_mac(s: &SharedState, field: &str, edge: Option<&str>, id: &str) -> ApiResult<String> {
    mac_among(crate::unifi::known_devices(s).await?.as_ref(), field, edge, id)
}

/// [`filter_mac`] among the devices `known`.
fn mac_among(
    known: &crate::unifi::KnownDevices,
    field: &str,
    edge: Option<&str>,
    id: &str,
) -> ApiResult<String> {
    let edge = edge.filter(|e| !e.is_empty() && *e != "all");
    match known.mac_for(edge, id) {
        Ok(Some(mac)) => Ok(mac.to_owned()),
        Ok(None) => Err(ApiError::bad_request(format!("{field}: {}", unlisted(edge)))),
        Err(crate::unifi::AmbiguousDevice) => Err(ApiError::bad_request(format!(
            "{field}: multiple gateways list a device with this ID; specify edge"
        ))),
    }
}

/// [`filter_mac`] of an optional filter.
pub(crate) async fn device_filter(
    s: &SharedState,
    edge: Option<&str>,
    id: Option<String>,
) -> ApiResult<Option<String>> {
    device_filter_named(s, "device", edge, id).await
}

async fn device_filter_named(
    s: &SharedState,
    field: &str,
    edge: Option<&str>,
    id: Option<String>,
) -> ApiResult<Option<String>> {
    match id.filter(|id| !id.is_empty()) {
        Some(id) => Ok(Some(filter_mac(s, field, edge, &id).await?)),
        None => Ok(None),
    }
}

/// The MAC of the device a path names by its controller's ID.
async fn device_at(s: &SharedState, edge: Option<&str>, id: &str) -> ApiResult<String> {
    let edge = edge.filter(|e| !e.is_empty() && *e != "all");
    match crate::unifi::known_devices(s).await?.mac_for(edge, id) {
        Ok(Some(mac)) => Ok(mac.to_owned()),
        Ok(None) => Err(ApiError::not_found(unlisted(edge))),
        Err(crate::unifi::AmbiguousDevice) => Err(ApiError::bad_request(
            "device: multiple gateways list a device with this ID; specify edge",
        )),
    }
}

/// The window or range and the edge of a chart-like call (A-1), with the range it reads: a
/// window longer than the query-log retention is `422`; a range is clipped to what the log keeps
/// (`422 range_not_retained` wholly before it).
fn scope(
    s: &SharedState,
    window: Option<&str>,
    range: &RangeQuery,
    edge: Option<&str>,
) -> ApiResult<(Scope, RangeUsed)> {
    let now = s.clock.now();
    let retention = crate::util::sat_i64(s.settings().retention.short_term.as_secs());
    let retained = now - jiff::SignedDuration::from_secs(retention);
    if let Some(r) = range.parse(window.is_some(), now)? {
        let (r, clipped) = r.retained(retained)?;
        let step = crate::web::range::step_for(r.secs(), 30);
        let mut sc = Scope::parse(None, edge, now).ok_or_else(|| ApiError::bad_request("bad scope"))?;
        (sc.from, sc.to, sc.step_s) = (r.from, r.to, step);
        return Ok((sc, RangeUsed::new(r, Some(retained), clipped).step(step)));
    }
    let sc = Scope::parse(window, edge, now)
        .ok_or_else(|| ApiError::bad_request("window is 1h, 6h, 24h or 72h"))?;
    if sc.secs() > retention {
        return Err(ApiError::unprocessable(format!(
            "the window is longer than the query-log retention ({retention} s)"
        )));
    }
    let used = RangeUsed::new(
        crate::web::range::Range {
            from: sc.from,
            to: sc.to,
        },
        Some(retained),
        false,
    )
    .step(sc.step_s);
    Ok((sc, used))
}

async fn resolve_device_filters(s: &SharedState, q: &mut query::LogFilters) -> ApiResult<()> {
    let has_device = q.device.as_deref().is_some_and(|id| !id.is_empty());
    let has_exclude = q.exclude_device.as_deref().is_some_and(|id| !id.is_empty());
    if has_device && has_exclude {
        return Err(ApiError::bad_request(
            "send either device or exclude_device, not both",
        ));
    }
    let edge = q.edge.clone();
    let ids = q.devices().map_err(map_err)?;
    q.device = if !has_device {
        None
    } else if ids.is_empty() {
        // Only spaces: no device's ID, as any other that isn't listed.
        return Err(ApiError::bad_request(format!("device: {}", unlisted(None))));
    } else {
        let known = crate::unifi::known_devices(s).await?;
        let macs = ids
            .iter()
            .map(|id| mac_among(&known, "device", edge.as_deref(), id));
        Some(macs.collect::<ApiResult<Vec<_>>>()?.join(","))
    };
    q.exclude_device =
        device_filter_named(s, "exclude_device", edge.as_deref(), q.exclude_device.take()).await?;
    Ok(())
}

/// One reading of the log: its filters, with the devices they name, and the instant that sets what the log
/// keeps. Every page of an export shares one.
struct Reading {
    filters: query::LogFilters,
    providers: Vec<String>,
    retention: std::time::Duration,
    now: jiff::Timestamp,
    bg: Option<Arc<query::BgTraceIndex>>,
}

impl Reading {
    async fn start(s: &SharedState, mut filters: query::LogFilters) -> ApiResult<Self> {
        resolve_device_filters(s, &mut filters).await?;
        let retention = s.settings().retention.short_term.as_duration();
        let now = s.clock.now();
        let bg = if filters.lookup_provider.is_some() {
            let f = filters.clone();
            s.db.read(move |c| query::load_bg_traces(c, &f, retention, now))
                .await
                .map_err(map_err)?
                .map(Arc::new)
        } else {
            None
        };
        Ok(Self {
            providers: filters.lookup_providers().map_err(map_err)?,
            filters,
            retention,
            now,
            bg,
        })
    }

    async fn page(
        &self,
        s: &SharedState,
        cursor: Option<String>,
        limit: Option<usize>,
    ) -> ApiResult<query::LogPage> {
        let store = s.logs.writer().store().clone();
        let q = query::LogQuery {
            filters: self.filters.clone(),
            cursor,
            limit,
        };
        let (retention, now, bg) = (self.retention, self.now, self.bg.clone());
        let mut page = tokio::task::spawn_blocking(move || {
            query::search_with_bg(&store, &q, retention, now, bg.as_deref())
        })
        .await
        .map_err(|e| ApiError::from(anyhow::anyhow!("search task: {e}")))?
        .map_err(|e| read_err(s, e))?;
        if page.items.iter().any(|r| r.has_trace) {
            let mut items = std::mem::take(&mut page.items);
            let providers = self.providers.clone();
            page.items =
                s.db.read(move |c| {
                    query::enrich_page_async_lookups(c, &mut items, &providers)?;
                    Ok::<_, anyhow::Error>(items)
                })
                .await
                .map_err(map_err)?;
        }
        Ok(page)
    }

    async fn totals(&self, s: &SharedState, most: bool) -> ApiResult<query::LogTotals> {
        let store = s.logs.writer().store().clone();
        let (q, retention, now, bg) = (self.filters.clone(), self.retention, self.now, self.bg.clone());
        tokio::task::spawn_blocking(move || {
            query::totals_with_bg(&store, &q, most, retention, now, bg.as_deref())
        })
        .await
        .map_err(|e| ApiError::from(anyhow::anyhow!("totals task: {e}")))?
        .map_err(|e| read_err(s, e))
    }

    /// The hours of the range that the log holds now.
    async fn hours(&self, s: &SharedState) -> ApiResult<Vec<jiff::Timestamp>> {
        let store = s.logs.writer().store().clone();
        let (q, retention, now) = (self.filters.clone(), self.retention, self.now);
        tokio::task::spawn_blocking(move || query::hours(&store, &q, retention, now))
            .await
            .map_err(|e| ApiError::from(anyhow::anyhow!("hours task: {e}")))?
            .map_err(map_err)
    }
}

async fn search(
    State(s): State<SharedState>,
    ApiQuery(q): ApiQuery<query::LogQuery>,
) -> ApiResult<Json<query::LogPage>> {
    let reading = Reading::start(&s, q.filters).await?;
    Ok(Json(reading.page(&s, q.cursor, q.limit).await?))
}

async fn totals(
    State(s): State<SharedState>,
    ApiQuery(q): ApiQuery<query::LogTotalsQuery>,
) -> ApiResult<Json<query::LogTotals>> {
    let edge = q.filters.edge.clone();
    let reading = Reading::start(&s, q.filters).await?;
    let mut t = reading.totals(&s, q.most.unwrap_or(false)).await?;
    if let Some(m) = &mut t.most {
        set_device_ids(&s, edge.as_deref(), &mut m.devices).await?;
    }
    Ok(Json(t))
}

/// `GET logs/export`: all records that the filters match, in one file sent while it is read. Each page is a
/// read of its own, as in [`search`], and waits until the client has taken the ones before it. A file that
/// can't be finished, also because records of its range expired meanwhile, ends as a failed download.
async fn export(
    State(s): State<SharedState>,
    ApiQuery(filters): ApiQuery<query::LogFilters>,
) -> ApiResult<Response> {
    let slot = s.logs.try_query_export_slot().ok_or_else(|| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "busy",
            "two exports of queries are running; try again when one has ended",
        )
    })?;
    let reading = Reading::start(&s, filters.clone()).await?;
    let hours = reading.hours(&s).await?;
    let file = query::LogExport {
        exported_at: s.clock.now_ts(),
        filter: filters,
        totals: reading.totals(&s, false).await?,
        truncated: false,
        items: Vec::new(),
        late: None,
    };
    // Over a range that is too long the totals count the newest records only.
    let counted_from = picket_api::time::parse(&file.totals.from).map_err(anyhow::Error::from)?;
    let counted = file.totals.total;
    let first = reading.page(&s, None, Some(query::MAX_LIMIT)).await?;
    let (mut out, body) = crate::web::download::body(2);
    let idle = s.recovery.stream_idle();
    tokio::spawn(async move {
        let _slot = slot;
        let sent = async {
            let file = serde_json::to_string_pretty(&file)?;
            let (head, end) = file.split_at(file.len() - "]\n}".len());
            out.send(head.to_owned(), idle).await?;
            let (mut page, mut separator, mut sent) = (first, "\n    ", 0_u64);
            loop {
                let mut chunk = String::new();
                for record in &page.items {
                    chunk.push_str(separator);
                    chunk.push_str(&serde_json::to_string_pretty(record)?.replace('\n', "\n    "));
                    separator = ",\n    ";
                    sent += u64::from(picket_api::time::parse(&record.ts).is_ok_and(|ts| ts >= counted_from));
                }
                out.send(chunk, idle).await?;
                let Some(cursor) = page.next_cursor else { break };
                page = tokio::select! {
                    page = reading.page(&s, Some(cursor), Some(query::MAX_LIMIT)) => {
                        page.map_err(|e| anyhow::anyhow!(e.message))?
                    }
                    // A filter that matches little can read for a while before there is something to send.
                    () = out.gone() => return Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe).into()),
                };
            }
            let left = reading.hours(&s).await.map_err(|e| anyhow::anyhow!(e.message))?;
            anyhow::ensure!(
                hours.iter().all(|h| left.contains(h)),
                "records expired meanwhile"
            );
            if separator.starts_with(',') {
                out.send("\n  ", idle).await?;
            }
            let end = match sent.saturating_sub(counted) {
                0 => end.to_owned(),
                late => format!("],\n  \"late\": {late}\n}}"),
            };
            out.send(end, idle).await?;
            anyhow::Ok(())
        }
        .await;
        match sent {
            Ok(()) => out.finish(),
            // The client went away or stalled.
            Err(e) if e.is::<std::io::Error>() => {}
            Err(e) => tracing::warn!(error = %format!("{e:#}"), "an export of queries ended early"),
        }
    });
    Ok((
        [
            (header::CONTENT_TYPE, "application/json"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"picket-queries.json\"",
            ),
        ],
        body,
    )
        .into_response())
}

async fn detail(
    State(s): State<SharedState>,
    ApiPath(id): ApiPath<String>,
) -> ApiResult<Json<query::LogDetail>> {
    let store = s.logs.writer().store().clone();
    let now = s.clock.now();
    let state = Arc::clone(&s);
    let block_page = s.config.refs().block_page_ips.clone();
    let held = move |edge: &str| crate::edges::grants::HeldPolicy::of(&state.edges.publisher, edge);
    let mut d =
        s.db.read(move |c| query::detail(&store, c, &id, now, &block_page, held))
            .await
            .map_err(|e| read_err(&s, e))?
            .ok_or_else(|| ApiError::not_found("no such record (it may have aged out of the log)"))?;
    d.device_id = crate::unifi::known_devices(&s)
        .await?
        .id(Some(&d.record.edge), d.record.device.as_deref());
    Ok(Json(d))
}

#[derive(Clone, Debug, Deserialize, JsonSchema)]
pub struct TopQuery {
    /// blocked, allowed or clients.
    #[schemars(extend("enum" = ["blocked", "allowed", "clients"]))]
    pub kind: String,
    /// 1h, 6h, 24h (default) or 72h, ending now; 422 past the query-log retention. Not with
    /// from and to.
    #[schemars(extend("enum" = crate::metrics::query::WINDOWS))]
    pub window: Option<String>,
    /// all (default) or an edge id.
    pub edge: Option<String>,
    /// Default 10, 1 to 100 (else 400).
    #[schemars(range(min = 1, max = query::TOP_MAX))]
    pub limit: Option<usize>,
    #[serde(flatten)]
    pub range: RangeQuery,
}

// `TopQuery::limit`'s description states them.
const _: () = assert!(query::TOP_DEFAULT == 10 && query::TOP_MAX == 100);

/// Gives each device of `items` its controller's ID.
async fn set_device_ids(s: &SharedState, edge: Option<&str>, items: &mut [query::TopItem]) -> ApiResult<()> {
    let known = crate::unifi::known_devices(s).await?;
    for i in items {
        i.id = known.id(edge, Some(&i.key));
    }
    Ok(())
}

async fn top(
    State(s): State<SharedState>,
    ApiQuery(q): ApiQuery<TopQuery>,
) -> ApiResult<Json<query::TopList>> {
    let (sc, used) = scope(&s, q.window.as_deref(), &q.range, q.edge.as_deref())?;
    let store = s.logs.writer().store().clone();
    let limit = crate::web::api::limit_param(q.limit, query::TOP_DEFAULT, query::TOP_MAX)?;
    let kind = q.kind.clone();
    let mut t = tokio::task::spawn_blocking(move || query::top(&store, &kind, &sc, limit))
        .await
        .map_err(|e| ApiError::from(anyhow::anyhow!("top task: {e}")))?
        .map_err(|e| read_err(&s, e))?;
    if q.kind == "clients" {
        set_device_ids(&s, q.edge.as_deref(), &mut t.items).await?;
    }
    t.range = Some(used);
    Ok(Json(t))
}

/// `GET devices` (UI need A-28).
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
pub struct DeviceQuery {
    /// Part of the key, an address or a MAC (case-insensitive).
    pub q: Option<String>,
    /// Devices whose records in the range name this profile.
    pub profile: Option<String>,
    /// Records of this edge only.
    pub edge: Option<String>,
    /// Split MAC-identified devices into one row per gateway instead of combining counts across gateways.
    pub per_edge: Option<bool>,
    /// Client devices only: leave out the records of the gateways, switches and access points
    /// the edges' UniFi controllers list, each on the edge whose controller lists it, before
    /// counting, paging and combining across gateways. A device known only by its address is
    /// always kept. `inventory_complete` says whether every inventory needed was read.
    pub clients_only: Option<bool>,
    /// Also each device's queries over the range, in at most about 24 steps. Only with a range (else 400).
    pub activity: Option<bool>,
    #[schemars(length(min = 1))]
    pub cursor: Option<String>,
    /// Items per page (default 1000, 1 to 1000; else 400).
    #[schemars(range(min = 1, max = DEVICES_MAX))]
    pub limit: Option<usize>,
    #[serde(flatten)]
    pub range: RangeQuery,
}

/// The largest (and default) `GET devices` page; its `limit` description states it.
pub const DEVICES_MAX: usize = 1000;

async fn devices(
    State(s): State<SharedState>,
    ApiQuery(q): ApiQuery<DeviceQuery>,
) -> ApiResult<Json<query::DeviceList>> {
    let store = s.logs.writer().store().clone();
    let limit = crate::web::api::limit_param(q.limit, DEVICES_MAX, DEVICES_MAX)?;
    let offset = match q.cursor.as_deref() {
        None => 0,
        Some(c) => crate::web::api::decode_cursor(c)
            .and_then(|c| c.strip_prefix('o').and_then(|n| n.parse::<usize>().ok()))
            .ok_or_else(|| ApiError::bad_request("cursor: not one this list gave"))?,
    };
    let (range, used) = match q.range.parse(false, s.clock.now())? {
        Some(r) => {
            let now = s.clock.now();
            let retention = crate::util::sat_i64(s.settings().retention.short_term.as_secs());
            let retained = now - jiff::SignedDuration::from_secs(retention);
            let (r, clipped) = r.retained(retained)?;
            (Some(r), Some(RangeUsed::new(r, Some(retained), clipped)))
        }
        None => (None, None),
    };
    let activity = match (q.activity.unwrap_or(false), &range) {
        (false, _) => None,
        (true, Some(r)) => Some(query::ActivitySteps::over(r.from, r.to)),
        (true, None) => return Err(ApiError::bad_request("activity: only with from")),
    };
    let clients_only = q.clients_only.unwrap_or(false);
    let equipment = if clients_only {
        let state = s.clone();
        let equipment =
            s.db.read(move |c| {
                let known = crate::unifi::known_devices_in(&state, c)?;
                let controllers = crate::unifi::store::controllers(c)?;
                Ok::<_, crate::error::CoreError>(query::Equipment {
                    macs: known.equipment().cloned().collect(),
                    unread: controllers
                        .into_iter()
                        .map(|c| c.edge)
                        .filter(|e| !known.has_inventory(e))
                        .collect(),
                })
            })
            .await?;
        Some(equipment)
    } else {
        None
    };
    let f = query::DeviceFilter {
        mac: None,
        q: q.q.clone(),
        profile: q.profile.clone(),
        edge: q.edge.clone().filter(|e| e != "all"),
        per_edge: q.per_edge.unwrap_or(false),
        equipment,
        from: range.map(|r| r.from),
        to: range.map(|r| r.to),
        activity,
    };
    let query::DeviceScan {
        items,
        complete,
        inventory_complete,
    } = tokio::task::spawn_blocking(move || query::devices(&store, &f))
        .await
        .map_err(|e| ApiError::from(anyhow::anyhow!("devices task: {e}")))?
        .map_err(|e| read_err(&s, e))?;
    let total = items.len() as u64;
    let page: Vec<query::Device> = items.into_iter().skip(offset).take(limit + 1).collect();
    let more = page.len() > limit;
    let mut page: Vec<query::Device> = page.into_iter().take(limit).collect();
    let known = crate::unifi::known_devices(&s).await?;
    for d in &mut page {
        d.id = known.id(d.edge.as_deref(), d.mac.as_deref());
    }
    let mut used = used;
    if let (Some(u), false) = (used.as_mut(), complete) {
        u.cut("device_cap");
    }
    Ok(Json(query::DeviceList {
        next_cursor: more.then(|| crate::web::api::encode_cursor(&format!("o{}", offset + limit))),
        items: page,
        total,
        complete,
        inventory_complete: clients_only.then_some(inventory_complete),
        range: used,
        activity,
    }))
}

/// Which of a device's records count.
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
pub struct OneDeviceQuery {
    /// all (default) or an edge id.
    pub edge: Option<String>,
}

/// One device as `GET devices` lists it without filters, or with the edge's alone: from every record the log keeps. One the
/// controller lists and no record names has no counts, addresses or last time.
async fn device(
    State(s): State<SharedState>,
    ApiPath(id): ApiPath<String>,
    ApiQuery(q): ApiQuery<OneDeviceQuery>,
) -> ApiResult<Json<query::Device>> {
    let mac = device_at(&s, q.edge.as_deref(), &id).await?;
    let store = s.logs.writer().store().clone();
    let mut device =
        tokio::task::spawn_blocking(move || query::device(&store, &mac, q.edge.filter(|e| e != "all")))
            .await
            .map_err(|e| ApiError::from(anyhow::anyhow!("device task: {e}")))?
            .map_err(|e| read_err(&s, e))?;
    device.id = Some(id);
    Ok(Json(device))
}

/// The range of a device's or a profile's view (UI need A-4): `window` or `from`/`to`, else
/// the last 24 hours.
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
pub struct ProtectionQuery {
    /// 1h, 6h, 24h (default) or 72h, ending now. Not with from and to.
    #[schemars(extend("enum" = crate::metrics::query::WINDOWS))]
    pub window: Option<String>,
    /// all (default) or an edge id.
    pub edge: Option<String>,
    #[serde(flatten)]
    pub range: RangeQuery,
}

async fn device_protection(
    State(s): State<SharedState>,
    ApiPath(id): ApiPath<String>,
    ApiQuery(q): ApiQuery<ProtectionQuery>,
) -> ApiResult<Json<super::protection::Protection>> {
    let mac = device_at(&s, q.edge.as_deref(), &id).await?;
    let (sc, used) = scope(&s, q.window.as_deref(), &q.range, q.edge.as_deref())?;
    let store = s.logs.writer().store().clone();
    let m = mac.clone();
    let sc2 = sc.clone();
    let seen = tokio::task::spawn_blocking(move || super::protection::observed(&store, &m, &sc2))
        .await
        .map_err(|e| ApiError::from(anyhow::anyhow!("protection task: {e}")))?
        .map_err(|e| read_err(&s, e))?;
    let mut used = used;
    if !seen.complete {
        used.cut("row_cap");
    }
    Ok(Json(super::protection::Protection {
        device: mac,
        observed: seen.observed,
        complete: seen.complete,
        range: used,
    }))
}

async fn profile_reach(
    State(s): State<SharedState>,
    ApiPath(id): ApiPath<String>,
    ApiQuery(q): ApiQuery<ProtectionQuery>,
) -> ApiResult<Json<super::protection::Reach>> {
    let (sc, used) = scope(&s, q.window.as_deref(), &q.range, q.edge.as_deref())?;
    let model = s.config.model().await?;
    if !model.profiles.contains_key(&id) {
        return Err(ApiError::not_found(format!("no profile {id:?}")));
    }
    let store = s.logs.writer().store().clone();
    let p = id.clone();
    let (devices, complete) = tokio::task::spawn_blocking(move || super::protection::reach(&store, &p, &sc))
        .await
        .map_err(|e| ApiError::from(anyhow::anyhow!("reach task: {e}")))?
        .map_err(|e| read_err(&s, e))?;
    let (by_reason, devices_total) = super::protection::by_reason(&devices);
    let mut used = used;
    if !complete {
        used.cut("row_cap");
    }
    Ok(Json(super::protection::Reach {
        profile: id,
        devices,
        by_reason,
        devices_total,
        complete,
        range: used,
    }))
}

#[derive(Clone, Debug, Deserialize, JsonSchema)]
pub struct SummaryQuery {
    /// The controller's ID of a client or UniFi device (400 when no edge's controller lists it
    /// now).
    pub device: Option<String>,
    /// A profile id (instead of device).
    #[schemars(length(max = query::MAX_ID))]
    pub profile: Option<String>,
    /// 1h, 6h, 24h (default) or 72h, ending now; 422 past the query-log retention. Not with
    /// from and to.
    #[schemars(extend("enum" = crate::metrics::query::WINDOWS))]
    pub window: Option<String>,
    /// all (default) or an edge id.
    pub edge: Option<String>,
    #[serde(flatten)]
    pub range: RangeQuery,
}

async fn summary(
    State(s): State<SharedState>,
    ApiQuery(q): ApiQuery<SummaryQuery>,
) -> ApiResult<Json<query::Summary>> {
    let subject = match (
        q.device.filter(|d| !d.is_empty()),
        q.profile.filter(|p| !p.is_empty()),
    ) {
        (Some(d), None) => Subject::Device(filter_mac(&s, "device", q.edge.as_deref(), &d).await?),
        (None, Some(p)) if p.len() <= query::MAX_ID => Subject::Profile(p),
        _ => return Err(ApiError::bad_request("name one device or one profile")),
    };
    let (sc, mut used) = scope(&s, q.window.as_deref(), &q.range, q.edge.as_deref())?;
    // core.db first, its reader released before the partitions are read (README §2 Bounded: the
    // read pool is small and shared).
    let allows = {
        let (subject, sc, clock) = (subject.clone(), sc.clone(), s.clock.clone());
        s.db.read(move |c| query::summary_allows(c, &subject, &sc, &clock.now_ts()))
            .await
            .map_err(map_err)?
    };
    let store = s.logs.writer().store().clone();
    let (sub, sc2) = (subject.clone(), sc.clone());
    let (mut out, devices, complete) =
        tokio::task::spawn_blocking(move || query::summary(&store, &sub, &sc2, allows))
            .await
            .map_err(|e| ApiError::from(anyhow::anyhow!("summary task: {e}")))?
            .map_err(|e| read_err(&s, e))?;
    if !complete {
        used.cut(format!(
            "a summary reads at most {} hourly partitions: the oldest hours are left out",
            query::SUMMARY_MAX_PARTITIONS
        ));
    }
    // A profile's devices are known once the partitions are read: their allows come after, in a
    // read of their own (core.md §12 per-profile view).
    if matches!(subject, Subject::Profile(_)) {
        let clock = s.clock.clone();
        out.temporary_allows =
            s.db.read(move |c| query::profile_allows(c, &devices, &sc, &clock.now_ts()))
                .await
                .map_err(map_err)?;
        let known = crate::unifi::known_devices(&s).await?;
        for d in &mut out.devices {
            d.id = known.id(q.edge.as_deref(), Some(&d.key));
        }
    }
    out.range = Some(used);
    Ok(Json(out))
}

#[derive(Clone, Debug, Deserialize, JsonSchema)]
pub struct TrialQuery {
    /// The profile id.
    #[schemars(length(max = query::MAX_ID))]
    pub profile: String,
    /// The trial bundle id.
    #[schemars(length(max = query::MAX_ID))]
    pub bundle: String,
    /// 1h, 6h, 24h (default) or 72h, ending now; 422 past the query-log retention. Not with
    /// from and to.
    #[schemars(extend("enum" = crate::metrics::query::WINDOWS))]
    pub window: Option<String>,
    /// all (default) or an edge id.
    pub edge: Option<String>,
    /// Only this device's would-blocks: the controller's ID of a client or UniFi device (400 when
    /// no edge's controller lists it now).
    pub device: Option<String>,
    #[serde(flatten)]
    pub range: RangeQuery,
}

struct EdgeTrialAdmission {
    omitted_edges: Vec<String>,
    pending_edges: Vec<String>,
}

fn collect_edge_trial_admission(
    s: &SharedState,
    model: &crate::config::Model,
    profile: &str,
    bundle: &str,
    edge_filter: Option<&str>,
    is_active_trial: bool,
) -> EdgeTrialAdmission {
    let mut adm = EdgeTrialAdmission {
        omitted_edges: Vec::new(),
        pending_edges: Vec::new(),
    };
    if !is_active_trial {
        return adm;
    }
    for (eid, edef) in &model.edges {
        if edge_filter.is_some_and(|f| eid != f) {
            continue;
        }
        match s.edges.publisher.current(eid) {
            Some(p) if p.omitted_trials.iter().any(|b| b == bundle) => {
                adm.omitted_edges.push(edef.name.clone());
            }
            Some(p)
                if p.config
                    .trials
                    .get(profile)
                    .is_some_and(|v| v.iter().any(|b| b == bundle)) => {}
            _ => adm.pending_edges.push(edef.name.clone()),
        }
    }
    adm
}

fn apply_trial_coverage_and_limits(
    out: &mut query::TrialResults,
    log: Option<picket_api::edge_config::QueryLog>,
    is_active_trial: bool,
    has_build: bool,
    has_cold_keys: bool,
    adm: &EdgeTrialAdmission,
) {
    if !has_build && is_active_trial {
        out.limits.push(
            "This trial bundle has not finished its first build yet; results will appear once the first build completes."
                .into(),
        );
    }
    let restricted = log != Some(picket_api::edge_config::QueryLog::All);
    if restricted && has_cold_keys {
        out.limits.push(
            "Cold-tier entries in this trial bundle are not evaluated inline during DNS resolution; enable full query logging to match cold-only entries."
                .into(),
        );
    }
    if !adm.omitted_edges.is_empty() {
        let plural = if adm.omitted_edges.len() == 1 { "" } else { "s" };
        out.limits.push(format!(
            "Edge{plural} {} omitted this trial bundle because it exceeded the bundle memory or overlay budget; queries there are not collected for this trial.",
            adm.omitted_edges.join(", ")
        ));
    }
    if has_build && !adm.pending_edges.is_empty() {
        let plural = if adm.pending_edges.len() == 1 { "" } else { "s" };
        out.limits.push(format!(
            "Edge{plural} {} have not yet published this trial configuration.",
            adm.pending_edges.join(", ")
        ));
    }
    out.coverage.state = trial_coverage_state(
        log,
        is_active_trial,
        has_build,
        has_cold_keys,
        out.coverage.records_pending,
        adm,
    )
    .into();
}

fn trial_coverage_state(
    log: Option<picket_api::edge_config::QueryLog>,
    is_active_trial: bool,
    has_build: bool,
    has_cold_keys: bool,
    records_pending: i64,
    adm: &EdgeTrialAdmission,
) -> &'static str {
    if !has_build {
        return if is_active_trial { "pending" } else { "unavailable" };
    }
    let restricted = log != Some(picket_api::edge_config::QueryLog::All);
    if records_pending > 0 || (restricted && !adm.pending_edges.is_empty()) {
        return "pending";
    }
    if !adm.omitted_edges.is_empty() || (restricted && has_cold_keys) {
        return "partial";
    }
    "complete"
}

async fn trial_results(
    State(s): State<SharedState>,
    ApiQuery(q): ApiQuery<TrialQuery>,
) -> ApiResult<Json<query::TrialResults>> {
    if q.profile.is_empty()
        || q.profile.len() > query::MAX_ID
        || q.bundle.is_empty()
        || q.bundle.len() > query::MAX_ID
    {
        return Err(ApiError::bad_request("profile and bundle: ids"));
    }
    let device = device_filter(&s, q.edge.as_deref(), q.device.clone()).await?;
    let (sc, used) = scope(&s, q.window.as_deref(), &q.range, q.edge.as_deref())?;
    let model = s.config.model().await?;
    let profile_def = model.profiles.get(&q.profile);
    let log = profile_def.map(|p| p.edge.query_log);
    let is_active_trial = profile_def.is_some_and(|p| p.trial_bundles.contains(&q.bundle));
    let adm = collect_edge_trial_admission(
        &s,
        &model,
        &q.profile,
        &q.bundle,
        sc.edge.as_deref(),
        is_active_trial,
    );
    // A-19: what core.db says of the coverage, read and released before the partitions.
    let rows = {
        let (p, b, from, to) = (q.profile.clone(), q.bundle.clone(), sc.from, sc.to);
        s.db.read(move |c| Ok::<_, anyhow::Error>(super::trial::coverage_rows(c, &p, &b, from, to)?))
            .await
            .map_err(map_err)?
    };
    let store = s.logs.writer().store().clone();
    let edge = q.edge.clone();
    let mut out = tokio::task::spawn_blocking(move || {
        // Constrain results to the active (or most recent ended) observation period so stopping
        // and restarting a trial never leaks pre-restart matches into the new trial window.
        let obs_from = rows
            .observing_since
            .as_deref()
            .and_then(|s| s.parse::<jiff::Timestamp>().ok())
            .map_or(sc.from, |s| sc.from.max(s));
        let obs_to = rows
            .observing_until
            .as_deref()
            .and_then(|s| s.parse::<jiff::Timestamp>().ok())
            .map_or(sc.to, |u| sc.to.min(u));
        let mut out = if obs_from >= obs_to {
            query::empty_trial_results(log)
        } else {
            let obs_scope = query::Scope {
                from: obs_from,
                to: obs_to,
                ..sc
            };
            let mut res =
                query::trial_results(&store, &q.profile, &q.bundle, &obs_scope, device.as_deref(), log)?;
            // Pending counts take the same gateway as the matches, so another gateway's backlog
            // never changes this one's coverage.
            let edge_filter = obs_scope.edge.as_deref();
            let behind =
                super::trial::unanalysed(&store, &q.profile, edge_filter, &rows.progress, obs_from, obs_to)?;
            let waiting = super::trial::waiting_for_build_in_window(
                &store,
                &q.profile,
                edge_filter,
                &rows.pending_rows,
                obs_from,
                obs_to,
            )?;
            res.coverage.records_pending = behind + waiting;
            res
        };
        apply_trial_coverage_and_limits(
            &mut out,
            log,
            is_active_trial,
            rows.has_build,
            rows.has_cold_keys,
            &adm,
        );
        out.observing_since = rows.observing_since;
        Ok::<_, anyhow::Error>(out)
    })
    .await
    .map_err(|e| ApiError::from(anyhow::anyhow!("trial task: {e}")))?
    .map_err(|e| read_err(&s, e))?;
    set_device_ids(&s, edge.as_deref(), &mut out.devices).await?;
    out.range = Some(used);
    Ok(Json(out))
}

/// `GET alerts/{id}/evidence` paging (api.md §7 cursor pagination).
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
pub struct EvidenceQuery {
    /// The `next_cursor` of the previous page (absent: the first page, the newest copies).
    #[schemars(length(min = 1))]
    pub cursor: Option<String>,
    /// Copies per page (default 100, 1 to 500; else 400).
    #[schemars(range(min = 1, max = query::EVIDENCE_PAGE_MAX))]
    pub limit: Option<usize>,
}

// `EvidenceQuery::limit`'s description states them.
const _: () = assert!(query::EVIDENCE_PAGE == 100 && query::EVIDENCE_PAGE_MAX == 500);

async fn evidence(
    State(s): State<SharedState>,
    ApiPath(id): ApiPath<i64>,
    ApiQuery(q): ApiQuery<EvidenceQuery>,
) -> ApiResult<Json<query::EvidenceView>> {
    let limit = crate::web::api::limit_param(q.limit, query::EVIDENCE_PAGE, query::EVIDENCE_PAGE_MAX)?;
    let mut v =
        s.db.read(move |c| query::evidence(c, id, q.cursor.as_deref(), limit))
            .await
            .map_err(map_err)?
            .ok_or_else(|| ApiError::not_found(format!("no alert {id}")))?;
    let known = crate::unifi::known_devices(&s).await?;
    for item in &mut v.items {
        query::set_copy_device_id(&known, item);
    }
    Ok(Json(v))
}

async fn evidence_copy(
    State(s): State<SharedState>,
    ApiPath((id, record)): ApiPath<(i64, String)>,
) -> ApiResult<Json<query::EvidenceCopy>> {
    let mut v =
        s.db.read(move |c| query::evidence_copy(c, id, &record))
            .await
            .map_err(map_err)?
            .ok_or_else(|| {
                ApiError::not_found(format!(
                    "alert {id} keeps no such copy (it may never have been copied, or the alert was deleted)"
                ))
            })?;
    let known = crate::unifi::known_devices(&s).await?;
    query::set_copy_device_id(&known, &mut v.item);
    Ok(Json(v))
}

const EVIDENCE_EXPORT_CHUNK: usize = 64 * 1024;
/// Upper bound on how long one streaming evidence export may hold a SQLite WAL read snapshot,
/// independent of client download speed, so slow active readers cannot pin WAL checkpoints.
const EVIDENCE_EXPORT_MAX_DURATION: std::time::Duration = std::time::Duration::from_secs(120);

struct ExportChannelWriter {
    tx: tokio::sync::mpsc::Sender<std::io::Result<bytes::Bytes>>,
    handle: tokio::runtime::Handle,
    idle: std::time::Duration,
    deadline: std::time::Instant,
    buf: Vec<u8>,
}

impl std::io::Write for ExportChannelWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.buf.extend_from_slice(buf);
        if self.buf.len() >= EVIDENCE_EXPORT_CHUNK {
            self.flush()?;
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let remaining = self.deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return Err(std::io::Error::other(format!(
                "the evidence export exceeded the {} s snapshot limit",
                EVIDENCE_EXPORT_MAX_DURATION.as_secs()
            )));
        }
        let wait = self.idle.min(remaining);
        let chunk = bytes::Bytes::from(std::mem::replace(
            &mut self.buf,
            Vec::with_capacity(EVIDENCE_EXPORT_CHUNK),
        ));
        match self
            .handle
            .block_on(tokio::time::timeout(wait, self.tx.send(Ok(chunk))))
        {
            Ok(Ok(())) => Ok(()),
            Ok(Err(_)) => Err(std::io::Error::other("the evidence export client went away")),
            Err(_) if wait == remaining => Err(std::io::Error::other(format!(
                "the evidence export exceeded the {} s snapshot limit",
                EVIDENCE_EXPORT_MAX_DURATION.as_secs()
            ))),
            Err(_) => Err(std::io::Error::other(format!(
                "the evidence export took no data for {} s",
                self.idle.as_secs()
            ))),
        }
    }
}

async fn evidence_export(State(s): State<SharedState>, ApiPath(id): ApiPath<i64>) -> ApiResult<Response> {
    let slot = s.logs.try_evidence_export_slot().ok_or_else(|| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "busy",
            "too many evidence exports are running; try again in a moment",
        )
    })?;
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<anyhow::Result<bool>>();
    let (tx, rx) = tokio::sync::mpsc::channel::<std::io::Result<bytes::Bytes>>(4);
    let failed: Arc<std::sync::Mutex<Option<String>>> = Arc::default();
    let failed_w = failed.clone();
    let handle = tokio::runtime::Handle::current();
    let idle = s.recovery.stream_idle();
    let state = s.clone();
    tokio::task::spawn_blocking(move || {
        let _slot = slot;
        let mut ready_tx = Some(ready_tx);
        let send_ready = |slot: &mut Option<tokio::sync::oneshot::Sender<anyhow::Result<bool>>>,
                          val: anyhow::Result<bool>| {
            if let Some(r) = slot.take() {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "caller may have dropped the response before ready fired"
                )]
                let _ = r.send(val);
            }
        };
        let conn = match crate::db::open_reader(state.db.options()) {
            Ok(c) => c,
            Err(e) => {
                send_ready(&mut ready_tx, Err(e));
                return;
            }
        };
        let mut out = ExportChannelWriter {
            tx,
            handle,
            idle,
            deadline: std::time::Instant::now() + EVIDENCE_EXPORT_MAX_DURATION,
            buf: Vec::with_capacity(EVIDENCE_EXPORT_CHUNK),
        };
        let res = query::write_evidence_export(
            &conn,
            id,
            || state.clock.now_ts(),
            |c| crate::unifi::known_devices_in(&state, c).map_err(anyhow::Error::from),
            || send_ready(&mut ready_tx, Ok(true)),
            &mut out,
        );
        if ready_tx.is_some() {
            match res {
                Ok(Some(())) => send_ready(&mut ready_tx, Ok(true)),
                Ok(None) => send_ready(&mut ready_tx, Ok(false)),
                Err(e) => send_ready(&mut ready_tx, Err(e)),
            }
        } else if let Err(e) = res {
            tracing::warn!(alert_id = id, error = %format!("{e:#}"), "an evidence export stream ended early");
            *failed_w.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(format!("{e:#}"));
        }
        drop(out);
        drop(conn);
    });
    let found = ready_rx
        .await
        .map_err(|_| ApiError::from(anyhow::anyhow!("evidence export task ended unexpectedly")))?
        .map_err(map_err)?;
    if !found {
        return Err(ApiError::not_found(format!("no alert {id}")));
    }
    let chunks = futures_util::stream::unfold(Some(rx), move |rx| {
        let failed = failed.clone();
        async move {
            let mut rx = rx?;
            match rx.recv().await {
                Some(c) => Some((c, Some(rx))),
                None => failed
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take()
                    .map(|e| (Err(std::io::Error::other(e)), None)),
            }
        }
    });
    Ok((
        [
            (header::CONTENT_TYPE, "application/json".to_owned()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"picket-alert-{id}.json\""),
            ),
        ],
        axum::body::Body::from_stream(chunks),
    )
        .into_response())
}

/// The routes with their operations (`web::openapi`), merged into `/api/ui/v1`.
pub fn routes() -> Routes {
    Routes::new()
        .route(
            Op::get(
                "/logs",
                "searchLogs",
                "Search the query log, newest partition first (cursor pagination)",
                "logs",
            )
            .query::<query::LogQuery>()
            .ok::<query::LogPage>()
            .uses(crate::web::openapi::schema::<query::LogDecision>),
            search,
        )
        .route(
            Op::get(
                "/logs/export",
                "exportLogs",
                "Every record the filters match, newest first, as one JSON file, streamed while it is read. It fails when records of the range expire meanwhile, so a complete file holds all of them; 503 busy while two others run",
                "logs",
            )
            .query::<query::LogFilters>()
            .ok::<query::LogExport>(),
            export,
        )
        .route(
            Op::get(
                "/logs/totals",
                "getLogTotals",
                "How many records the query log's filters match in the range, by decision, counted in full (A-31)",
                "logs",
            )
            .query::<query::LogTotalsQuery>()
            .ok::<query::LogTotals>(),
            totals,
        )
        .route(
            Op::get(
                "/logs/{id}",
                "getLogRecord",
                "One record: the reply the client got, the upstream answer, attribution with roles, lookups, trial would-blocks, versions",
                "logs",
            )
            .ok::<query::LogDetail>(),
            detail,
        )
        .route(
            Op::get(
                "/top",
                "getTop",
                "Top blocked names, allowed names or devices from the query log over a window",
                "logs",
            )
            .query::<TopQuery>()
            .ok::<query::TopList>(),
            top,
        )
        .route(
            Op::get(
                "/devices",
                "listDevices",
                "The devices in the logged records of the range (else the retention window), filtered by q, profile and edge, paged; each with its blocked count",
                "logs",
            )
            .query::<DeviceQuery>()
            .ok::<query::DeviceList>(),
            devices,
        )
        .route(
            Op::get(
                "/devices/{id}",
                "getDevice",
                "One client or UniFi device by its controller's ID, as /devices lists it, from all its retained records (zero counts when none is retained); 404 when no edge's controller lists it now",
                "logs",
            )
            .query::<OneDeviceQuery>()
            .ok::<query::Device>(),
            device,
        )
        .route(
            Op::get(
                "/devices/{id}/protection",
                "getDeviceProtection",
                "A device's effective protection (A-4): the profile the configuration gives it now and why, and the profiles its records name in the range with how the edge chose each",
                "logs",
            )
            .query::<ProtectionQuery>()
            .ok::<super::protection::Protection>(),
            device_protection,
        )
        .route(
            Op::get(
                "/profiles/{id}/reach",
                "getProfileReach",
                "The devices whose records name the profile in the range, by how the edge chose it (A-4)",
                "logs",
            )
            .query::<ProtectionQuery>()
            .ok::<super::protection::Reach>(),
            profile_reach,
        )
        .route(
            Op::get(
                "/query-summary",
                "getQuerySummary",
                "A device's or a profile's view over a window: queries, block rate, decisions over time, top names, temporary allows",
                "logs",
            )
            .query::<SummaryQuery>()
            .ok::<query::Summary>(),
            summary,
        )
        .route(
            Op::get(
                "/trial-results",
                "getTrialResults",
                "A trial bundle's would-blocks in one profile over a window",
                "logs",
            )
            .query::<TrialQuery>()
            .ok::<query::TrialResults>(),
            trial_results,
        )
        .route(
            Op::get(
                "/alerts/{id}/evidence",
                "getAlertEvidence",
                "An alert's evidence, a page of copied records at a time, newest stored first (the order core stored them, not their event times; next_cursor leads to the copies stored before, and copies stored meanwhile come on a fresh first page), with the answers they reference and the exact total as the page was read; the first page also holds the counts per client and name, the wire_mismatch examples (each wire is a fuzz case) and the answers no copy references",
                "alerts",
            )
            .int_param("id")
            .query::<EvidenceQuery>()
            .ok::<query::EvidenceView>(),
            evidence,
        )
        .route(
            Op::get(
                "/alerts/{id}/evidence/export",
                "exportAlertEvidence",
                "Point-in-time snapshot export of an alert and all its retained evidence copies, answers, counts and wire examples, with UTC exported_at and exact captured base64 responses",
                "alerts",
            )
            .int_param("id")
            .ok::<query::AlertEvidenceExport>(),
            evidence_export,
        )
        .route(
            Op::get(
                "/alerts/{id}/evidence/{record}",
                "getAlertEvidenceCopy",
                "One evidence copy of an alert, by the copy's record id, with the upstream answer it references",
                "alerts",
            )
            .int_param("id")
            .ok::<query::EvidenceCopy>(),
            evidence_copy,
        )
}
