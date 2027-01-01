//! The lines worth drawing on a chart (UI need A-2): the level an alert is raised at, from the
//! alert-kind catalogue (`alerts::kinds`, the same definitions that evaluate the conditions), and
//! limits, from what an edge last reported or the disk core runs on.
//!
//! A boundary is today's configuration (`as_of: current`), never a history of it. No boundary
//! for a series means it has no meaningful line. A crossing on the chart is not an alert: the UI
//! links `alert_kind` to the alerts actually open.

use schemars::JsonSchema;
use serde::Serialize;

use super::query::{EdgeSel, SeriesReq};
use crate::alerts::kinds;
use crate::state::AppState;

/// What a boundary is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum BoundaryKind {
    /// The level an alert kind is raised at.
    AlertBoundary,
    /// A configured or physical capacity (a firewall set's size, a disk's size, a memory
    /// limit).
    Limit,
}

/// The level a condition clears at, when it differs from the one it is raised at.
#[derive(Clone, Debug, PartialEq, Serialize, JsonSchema)]
pub struct Recovers {
    /// The healthy side: `above` or `below`.
    pub direction: String,
    pub value: f64,
}

/// One line on a chart.
#[derive(Clone, Debug, PartialEq, Serialize, JsonSchema)]
pub struct Boundary {
    /// The requested series it is drawn on (as the request named it).
    pub series: String,
    pub kind: BoundaryKind,
    /// What the line is, in words.
    pub label: String,
    /// The unhealthy side: `above` or `below`.
    pub direction: String,
    /// In `unit`.
    pub value: f64,
    /// `bytes`, `ratio` or `entries`.
    pub unit: String,
    /// The edge it applies to; null when it is the same for every edge shown.
    pub edge: Option<String>,
    /// `alert_boundary` only: the kind raised past it.
    pub alert_kind: Option<String>,
    /// `alert_boundary` only: how long the value must stay past it before the alert is raised
    /// (the kind's effective delay; 0 at once); null for a kind that takes no delay.
    pub delay_s: Option<u64>,
    /// The level the value must pass back over to clear, when it differs (hysteresis).
    pub recovers: Option<Recovers>,
    /// Where the value comes from: `fixed`, `disk_size`, `settings.alerts.evidence_total_mib`,
    /// `edge_report` (the edge's last heartbeat), `cgroup` or `host` (what core reads of its own
    /// cgroup or host now).
    pub source: String,
    /// Always `current`: today's configuration, not the one at each point of the chart.
    pub as_of: String,
}

fn other_side(direction: &str) -> String {
    if direction == "below" { "above" } else { "below" }.to_string()
}

/// The edges a chart's per-edge limits are drawn for: one edge's, each edge's, or none for a
/// line summed across edges (a capacity of one edge doesn't bound a sum).
fn edges_of(sel: &EdgeSel, known: &[String]) -> Vec<String> {
    match sel {
        EdgeSel::All => vec![],
        EdgeSel::Each => known.to_vec(),
        EdgeSel::One(e) => known.iter().filter(|k| *k == e).cloned().collect(),
    }
}

/// The boundaries of the requested series: `reqs` as parsed, `edges` as the chart asks for them,
/// `known` the registered edges and `disk_total` the size of core's data disk when it could be
/// read.
pub fn for_chart(
    state: &AppState,
    reqs: &[SeriesReq],
    sel: &EdgeSel,
    known: &[String],
    disk_total: Option<u64>,
) -> Vec<Boundary> {
    let settings = state.settings();
    let views = kinds::views(&settings, disk_total);
    let mut out = Vec::new();
    for req in reqs.iter().filter(|r| r.of_hist.is_none()) {
        for v in &views {
            let Some(b) = &v.boundary else { continue };
            if b.series.as_deref() != Some(req.name.as_str()) {
                continue;
            }
            let Some(value) = b.value else { continue };
            out.push(Boundary {
                series: req.requested.clone(),
                kind: BoundaryKind::AlertBoundary,
                label: format!("{} alert", v.title),
                direction: b.direction.clone(),
                value,
                unit: b.unit.clone(),
                edge: None,
                alert_kind: Some(v.kind.clone()),
                delay_s: v.delay.effective_s,
                recovers: b.recovers_at.map(|value| Recovers {
                    direction: other_side(&b.direction),
                    value,
                }),
                source: b.source.clone(),
                as_of: "current".into(),
            });
        }
        let limit = |label: &str, value: f64, unit: &str, edge: Option<String>, source: &str| Boundary {
            series: req.requested.clone(),
            kind: BoundaryKind::Limit,
            label: label.into(),
            direction: "above".into(),
            value,
            unit: unit.into(),
            edge,
            alert_kind: None,
            delay_s: None,
            recovers: None,
            source: source.into(),
            as_of: "current".into(),
        };
        #[allow(clippy::cast_precision_loss, reason = "a capacity drawn as a line")]
        let bytes = |v: u64| v as f64;
        match req.name.as_str() {
            "core_disk_used" => {
                if let Some(t) = disk_total {
                    out.push(limit("Disk size", bytes(t), "bytes", None, "disk_size"));
                }
            }
            "core_rss" => {
                if let Some(t) = picket_api::host::this_host().cgroup_mem_limit {
                    out.push(limit("Memory limit", bytes(t), "bytes", None, "cgroup"));
                }
            }
            "plugin_mem" => {
                let most = picket_download::process::MEMORY;
                out.push(limit("Memory limit", bytes(most), "bytes", None, "plugin"));
            }
            "core_host_mem_available" => {
                if let Some(t) = picket_api::host::this_host().mem_total {
                    out.push(limit("Host memory", bytes(t), "bytes", None, "host"));
                }
            }
            "core_host_swap_used" => {
                let s = picket_api::host::this_swap();
                if let Some(t) = s.disk_size.filter(|&v| v > 0) {
                    out.push(limit("Disk swap size", bytes(t), "bytes", None, "host"));
                }
                if let Some(t) = s.zram_size.filter(|&v| v > 0) {
                    out.push(limit("Zram swap size", bytes(t), "bytes", None, "host"));
                }
            }
            "host_swap_used" => {
                for edge in edges_of(sel, known) {
                    let live = state.edges.hub.live(&edge);
                    let Some(h) = live.heartbeat.as_ref().and_then(|h| h.host) else {
                        continue;
                    };
                    if let Some(v) = h.swap_disk_size.filter(|&v| v > 0) {
                        out.push(limit(
                            "Disk swap size",
                            bytes(v),
                            "bytes",
                            Some(edge.clone()),
                            "edge_report",
                        ));
                    }
                    if let Some(v) = h.swap_zram_size.filter(|&v| v > 0) {
                        out.push(limit(
                            "Zram swap size",
                            bytes(v),
                            "bytes",
                            Some(edge.clone()),
                            "edge_report",
                        ));
                    }
                }
            }
            "fw.entries" => {
                for edge in edges_of(sel, known) {
                    let live = state.edges.hub.live(&edge);
                    let Some(fw) = live.heartbeat.as_ref().and_then(|h| h.fw.as_ref()) else {
                        continue;
                    };
                    let set_filter = req.filters.get("set").map(String::as_str);
                    let positive: Vec<(&str, u64)> = fw
                        .sets
                        .iter()
                        .filter(|(name, s)| {
                            s.max > 0 && set_filter.is_none_or(|wanted| wanted == name.as_str())
                        })
                        .map(|(name, s)| (name.as_str(), s.max))
                        .collect();
                    if positive.is_empty() {
                        continue;
                    }
                    let first = positive[0].1;
                    if positive.iter().all(|(_, max)| *max == first) {
                        out.push(limit(
                            "Firewall set size",
                            bytes(first),
                            "entries",
                            Some(edge.clone()),
                            "edge_report",
                        ));
                    } else {
                        for (name, max) in positive {
                            out.push(limit(
                                &format!("Firewall set size ({name})"),
                                bytes(max),
                                "entries",
                                Some(edge.clone()),
                                "edge_report",
                            ));
                        }
                    }
                }
            }
            name @ ("disk.data_dir.used" | "disk.ssd_dir.used" | "rss" | "cgroup_mem.unit"
            | "mem_available") => {
                for edge in edges_of(sel, known) {
                    let live = state.edges.hub.live(&edge);
                    let Some(h) = live.heartbeat.as_ref() else {
                        continue;
                    };
                    #[allow(clippy::cast_precision_loss, reason = "a capacity drawn as a line")]
                    let found = match name {
                        // The file system's size, as core's own "Disk size" is.
                        "disk.data_dir.used" => h
                            .disk
                            .data_dir
                            .and_then(|d| d.size)
                            .map(|v| ("Disk size", v as f64, "bytes")),
                        "disk.ssd_dir.used" => h
                            .disk
                            .ssd_dir
                            .and_then(|d| d.size)
                            .map(|v| ("SSD size", v as f64, "bytes")),
                        "mem_available" => h
                            .host
                            .and_then(|x| x.mem_total)
                            .map(|v| ("Host memory", v as f64, "bytes")),
                        _ => h
                            .host
                            .and_then(|x| x.cgroup_mem_limit)
                            .map(|v| ("Memory limit", v as f64, "bytes")),
                    };
                    if let Some((label, value, unit)) = found.filter(|f| f.1 > 0.0) {
                        out.push(limit(label, value, unit, Some(edge.clone()), "edge_report"));
                    }
                }
            }
            _ => {}
        }
    }
    out
}
