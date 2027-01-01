//! What edges report, and what core makes of it (api.md §3, core.md §4, §9, §10).
//!
//! - **`hello`:** the edge's release (`edge_boots`: the release each boot reported, so records
//!   name the release that logged them), architecture and firmware (the release offer, the
//!   firmware check), `have`, `applied`, `update` and its
//!   conditions. A hello counting more than 3 starts since the last session, or more than 3 new
//!   boots in 10 min, raises `edge_crash_loop`; one from another boot than an open
//!   `recovery_unavailable`'s resolves it (the restart dropped the pending revert).
//! - **An edge that can't start a session** (#69: e.g. it refuses to run with a helper speaking
//!   another protocol, exiting before its hello, and systemd restarting it) sends core nothing:
//!   no hello, so no `edge_crash_loop` during the outage; what core shows then is `edge_offline`
//!   (no heartbeat for 5 min, below). The edge's reason waits in its spool (the
//!   `helper_protocol_mismatch` event) and reaches core with the first batch a compatible start
//!   ships: after the updater rolls a failed update back (with `update_failed` at `readiness`),
//!   or a repaired install. That start's hello counts the starts since the last session, so the
//!   refused ones can raise `edge_crash_loop` then.
//! - **`heartbeat`:** `edge_status` (last seen, versions and the versions before them,
//!   conditions, the heartbeat), metrics (`metrics.db`), convergence (`edge_named`: the first
//!   heartbeat showing each named version active; `convergence_lag_s`), pins (`have`), request
//!   acknowledgements (`applied`), the update record (`update`), and alerts.
//! - Each report is stored in one writer transaction together with its alert effects (update
//!   outcome, conditions, `edge_offline`, activations, `edge_crash_loop`,
//!   `upstream_invalid_spike`, `edge_fw_ack_late`), so alerts follow the reports in commit order and a crash never
//!   separates them (core.md §9; README §2 Restarts). The edge's live copy is updated right after
//!   that commit, inside the writer. A report from a session a newer one replaced, or from a key
//!   no longer registered for the edge (checked in the transaction; api.md §1 Key change),
//!   changes nothing and ends the session.
//! - **Rates** (README §2, Bounded): a heartbeat is stored at most once per
//!   [`crate::edges::hub::HEARTBEAT_STORE_EVERY`], counted from the arrival of the last stored
//!   one (not its commit); one arriving sooner only updates the live copy, unless it names a new
//!   redirect target.
//! - **Conditions → alerts:** a condition raises its alert once it has held for the
//!   kind's threshold, counted on core's clock from how long the edge says it has held
//!   ([`rebase_conditions`]), and `edge_unifi_controller` at its default delay from no earlier
//!   than two minutes into the edge's start ([`start_allowance_end`]); every hello and stored
//!   heartbeat resolves each of the edge's open condition alerts its list doesn't carry
//!   (whatever the previous report said); while the edge
//!   is offline its conditions stay as last stored (and keep counting towards their thresholds);
//!   a lost session clears nothing.
//! - **The watcher** (every 15 s): `edge_offline` (no heartbeat for 5 min, counted from core's
//!   start at the earliest; offline after 90 s), thresholds of held conditions (decided on the
//!   writer against the stored snapshot, so a heartbeat that cleared one first wins),
//!   `edge_crash_loop` resolving after 10 min with no new boot (decided in the resolving
//!   transaction, so a hello that commits first wins),
//!   `edge_fw_repairs` (more than 10 `rules_repaired` in 1 h), `edge_firmware_unsupported`
//!   against the current minimum, and `edge_tls_version_refused` resolving after a day without a
//!   new refusal ([`TLS_REFUSED_QUIET`]; raised in `logs::ingest`).

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use jiff::Timestamp;
use picket_api::edge_config::{DNS_LISTENER, DOH_LISTENER, DOT_LISTENER};
use picket_api::logs::{BundleVersion, Versions, event_kind};
use picket_api::reason::{Reason, reason_of};
use picket_api::session::{
    ApGuardResult, Condition, ExternalHealthEntry, Have, Heartbeat, Hello, MAX_CONDITIONS, UpdateOutcome,
    condition_kind,
};
use rusqlite::{OptionalExtension, Transaction, params};
use serde::Serialize;
use serde_json::{Value, json};

use crate::alerts::{Alerts, Changes, RaiseSpec, Severity, names};
use crate::edges::hub::{EdgeLive, HelloInfo, Registered, SessionInfo, UpdateRecord};
use crate::error::{CoreError, CoreResult};
use crate::state::{AppState, SharedState};
use std::sync::PoisonError;

/// How often the watcher runs.
pub const WATCH_EVERY: Duration = Duration::from_secs(15);
/// `edge_crash_loop`: more than this many new boots (or starts in a hello) …
pub const CRASH_LOOP_BOOTS: i64 = 3;
/// … within this window; it resolves after this long with no new boot.
pub const CRASH_LOOP_WINDOW: Duration = Duration::from_secs(600);
/// `edge_fw_repairs`: more than this many `rules_repaired` events in an hour.
pub const FW_REPAIRS_PER_HOUR: i64 = 10;
/// `edge_tls_version_refused` resolves after this long without a new `tls_version_refused` event
/// for it. The edge logs a refused client at most once an hour while it keeps trying, so a day
/// without one means it stopped: updated, pointed elsewhere or gone. A day rather than a few
/// hours, so a device that tries once a day doesn't flap between open and resolved (policy
/// choice: the spec gives no number).
pub const TLS_REFUSED_QUIET: Duration = Duration::from_secs(24 * 3600);
/// `upstream_invalid_spike`: invalid upstream answers above this share of misses.
pub const INVALID_SPIKE_SHARE: f64 = 0.01;

// ---------------------------------------------------------------------------------------------
// Conditions → alerts

/// The alert a condition kind raises (core.md §9), with its severity; `None` for a kind this
/// release doesn't know (kept for display, raises nothing).
pub fn condition_alert(kind: &str) -> Option<(crate::alerts::Delayed, Severity)> {
    use crate::alerts::delayed;
    use picket_api::session::condition_kind as c;
    Some(match kind {
        c::UPSTREAM_DOWN => (delayed::EDGE_UPSTREAM_DOWN, Severity::Warning),
        c::REDIRECT_MISSING => (delayed::EDGE_REDIRECT_MISSING, Severity::Critical),
        c::HELPER_UNREACHABLE => (delayed::EDGE_HELPER_UNREACHABLE, Severity::Warning),
        c::UNIFI_CONFLICT => (delayed::EDGE_UNIFI_CONFLICT, Severity::Warning),
        c::LISTENER_FAILED => (delayed::EDGE_LISTENER_FAILED, Severity::Warning),
        c::SSD_UNAVAILABLE => (delayed::EDGE_SSD_UNAVAILABLE, Severity::Warning),
        c::MEMORY_LOW => (delayed::EDGE_MEMORY_LOW, Severity::Warning),
        c::FW_SET_FULL => (delayed::EDGE_FW_SET_FULL, Severity::Warning),
        c::SPOOL_EVICTING => (delayed::EDGE_SPOOL_EVICTING, Severity::Warning),
        c::HELPER_DISABLED => (delayed::EDGE_HELPER_DISABLED, Severity::Critical),
        c::FW_LAYOUT_UNKNOWN => (delayed::EDGE_FW_LAYOUT_UNKNOWN, Severity::Warning),
        c::FW_CATCH_ALL => (delayed::EDGE_FW_CATCH_ALL, Severity::Critical),
        c::FW_DRIFT => (delayed::EDGE_FW_DRIFT, Severity::Warning),
        c::FIRMWARE_CHECK_FAILED => (delayed::EDGE_FIRMWARE_CHECK_FAILED, Severity::Warning),
        c::COLD_UNCHECKED => (delayed::EDGE_COLD_UNCHECKED, Severity::Warning),
        c::SECRETS_UNAVAILABLE => (delayed::EDGE_SECRETS_UNAVAILABLE, Severity::Warning),
        c::OOM_KILLED => (delayed::EDGE_OOM_KILLED, Severity::Warning),
        c::START_FALLBACK => (delayed::EDGE_START_FALLBACK, Severity::Critical),
        c::DIAG_OFF_SSD => (delayed::EDGE_DIAG_OFF_SSD, Severity::Warning),
        c::SPOOL_OFF_SSD => (delayed::EDGE_SPOOL_OFF_SSD, Severity::Warning),
        c::BUNDLES_OFF_SSD => (delayed::EDGE_BUNDLES_OFF_SSD, Severity::Warning),
        c::PROXY_UNREACHABLE => (delayed::EDGE_PROXY_UNREACHABLE, Severity::Warning),
        c::UNIFI_ASSIGNMENT => (delayed::EDGE_UNIFI_ASSIGNMENT, Severity::Critical),
        c::UNIFI_CONTROLLER => (delayed::EDGE_UNIFI_CONTROLLER, Severity::Warning),
        c::UNIFI_ASSIGNMENT_CONFLICT => (delayed::EDGE_UNIFI_ASSIGNMENT_CONFLICT, Severity::Warning),
        c::UNIFI_NAT => (delayed::EDGE_UNIFI_NAT, Severity::Warning),
        c::EXTERNAL_HEALTH_FAILED => (delayed::EDGE_EXTERNAL_HEALTH_FAILED, Severity::Warning),
        c::EXTERNAL_HEALTH_REPAIRED => (delayed::EDGE_EXTERNAL_HEALTH_REPAIRED, Severity::Warning),
        c::AP_GUARD_DEPLOY_FAILED => (delayed::EDGE_AP_GUARD_DEPLOY_FAILED, Severity::Warning),
        c::AP_GUARD_LEFT_BEHIND => (delayed::EDGE_AP_GUARD_LEFT_BEHIND, Severity::Warning),
        c::NAME_READER_DOWN => (delayed::EDGE_NAME_READER_DOWN, Severity::Warning),
        c::STATE_NOT_SAVED => (delayed::EDGE_STATE_NOT_SAVED, Severity::Warning),
        c::UPDATE_RESULT_UNREAD => (delayed::EDGE_UPDATE_RESULT_UNREAD, Severity::Warning),
        _ => return None,
    })
}

/// How severe `c` is, for its alert and for the UI; `None` for a kind that raises no alert.
fn condition_severity(c: &Condition) -> Option<Severity> {
    // Every redirected network depends on it.
    if c.kind == condition_kind::LISTENER_FAILED && c.key.as_deref() == Some(DNS_LISTENER) {
        return Some(Severity::Critical);
    }
    if silent_block(c) || early_block(c) {
        return Some(Severity::Warning);
    }
    condition_alert(&c.kind).map(|(_, severity)| severity)
}

/// Whether an `enforce` network's block is complete and only sends no reply (UniFi's action *Block*).
fn silent_block(c: &Condition) -> bool {
    c.kind == condition_kind::FW_CATCH_ALL && c.detail.as_ref().and_then(Value::as_str) == Some("drop")
}

/// Whether an `enforce` network's block is complete but stands above other policies, so it holds and
/// Picket can't open anything.
fn early_block(c: &Condition) -> bool {
    c.kind == condition_kind::FW_CATCH_ALL && c.detail.as_ref().and_then(Value::as_str) == Some("early")
}

/// `c` as the edge reported it, with its [`condition_severity`].
fn condition_view(c: &Condition) -> Option<Value> {
    let mut view = serde_json::to_value(c).ok()?;
    // Only the alert's details have the IDs beside the names ([`name_reasons`]).
    if let Some(detail) = view.get_mut("detail").and_then(Value::as_object_mut) {
        detail.remove("resources");
    }
    view["severity"] = json!(condition_severity(c));
    Some(view)
}

/// The dedupe key of a condition's alert: one per edge, kind and key.
pub fn condition_key(alert_kind: &str, edge: &str, key: Option<&str>) -> String {
    match key {
        Some(k) => format!("{alert_kind}:{edge}:{k}"),
        None => format!("{alert_kind}:{edge}"),
    }
}

/// The fields of Picket's UniFi policies that it doesn't know, and what to do.
fn unknown_field_title(detail: Option<&Value>) -> String {
    let fields: Vec<String> = detail
        .and_then(|d| d["fields"].as_array())
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(|f| format!("\"{}\"", crate::util::sanitize_for_message(f, 64)))
        .collect();
    format!(
        "Picket's UniFi firewall policies have a setting it doesn't know ({}). It may let some DNS past Picket",
        fields.join(", ")
    )
}

/// Which redirected networks UniFi's firewall may cut off from Picket, why, and the policy to add.
fn redirect_blocked_title(detail: Option<&Value>) -> String {
    const MOST: usize = 8;
    let text = |v: &Value, max| {
        v.as_str()
            .map(|s| crate::util::sanitize_for_message(s, max))
            .filter(|s| !s.is_empty())
    };
    let join = |v: &Value, one: &dyn Fn(&Value) -> Option<String>| {
        let all: Vec<String> = v.as_array().into_iter().flatten().filter_map(one).collect();
        let more = all.len().saturating_sub(MOST);
        let shown = all.iter().take(MOST).cloned().collect::<Vec<_>>().join(", ");
        if more == 0 {
            shown
        } else {
            format!("{shown} and {more} more")
        }
    };
    let count = detail.and_then(|d| d["count"].as_u64()).unwrap_or(0);
    let zones: Vec<String> = detail
        .and_then(|d| d["blocked"].as_array())
        .into_iter()
        .flatten()
        .take(3)
        .map(|b| {
            let networks = join(&b["networks"], &|n| text(n, 64));
            let ports = join(&b["ports"], &|p| p.as_u64().map(|p| p.to_string()));
            let zone = text(&b["zone"], 64);
            let place = zone
                .as_ref()
                .map_or_else(String::new, |z| format!(" (zone {z}, IPv4)"));
            // Without a zone, the controller may have no zone policies at all.
            let rule = zone.map_or_else(
                || "firewall rule in UniFi".to_owned(),
                |z| format!("UniFi policy from {z} to Gateway"),
            );
            let port = if ports.is_empty() {
                "the edge's DNS port".to_owned()
            } else {
                format!("port {ports} on the gateway")
            };
            let why = text(&b["why"], 256).unwrap_or_default();
            format!(
                "{networks}{place}: {why}. They need a {rule} that allows TCP and UDP to {port}, above any that \
                 blocks it"
            )
        })
        .collect();
    let more = match count.saturating_sub(zones.len() as u64) {
        0 => String::new(),
        n => format!(" ({n} more in the alert's details)"),
    };
    format!(
        "UniFi's firewall may block DNS of networks redirected to Picket. {}{more}",
        zones.join(". ")
    )
}

/// What an edge says of its bundle files off the SSD (`bundles_off_ssd`).
fn bundles_off_ssd_title(key: &str, detail: Option<&Value>) -> String {
    let field = |name: &str| detail.and_then(|d| d[name].as_str());
    let why = match field("reason") {
        Some("no_room") => "too little space is free there",
        Some("write_limit") => "it has written as much there today as it allows itself",
        Some("fetch") => "core doesn't send a file",
        _ => "a file can't be read or written",
    };
    if key == "update" {
        format!("a new configuration waits, as its lists don't fit on the gateway's own storage ({why})")
    } else if field("state") == Some("in_use") {
        "it keeps its lists on the gateway's own storage while its SSD is down".into()
    } else if field("state") == Some("ssd_incomplete") {
        format!("its newest lists aren't all on its SSD ({why})")
    } else {
        format!("its lists aren't all on the gateway's own storage yet ({why})")
    }
}

/// What an edge's failed controller request means.
fn controller_title(c: &Condition, key: &str) -> String {
    let because = |what: &str| {
        let why = controller_detail(c).map(|d| format!(" ({d})"));
        format!("{what}{}", why.unwrap_or_default())
    };
    match key {
        "no_secret" | "unauthorized" | "forbidden" => {
            format!("its UniFi controller refuses the API key, or there is none ({key}): set a new key")
        }
        "truncated" => because("Picket can't read its whole UniFi site"),
        "core_refused" => because("core refuses its reads of the UniFi controller"),
        _ => format!("its UniFi controller request failed ({key})"),
    }
}

/// What the edge says of a failed controller request.
fn controller_detail(c: &Condition) -> Option<String> {
    let detail = c.detail.as_ref()?["detail"].as_str()?;
    Some(crate::util::sanitize_for_message(detail, 160)).filter(|d| !d.is_empty())
}

/// The key of `ap_guard_deploy_failed` when the edge can't take the guards' reports at all, instead of
/// an access point's MAC address.
const AP_GUARD_RECEIVER: &str = "receiver";

fn condition_title(c: &Condition, name: &str) -> String {
    let key = c.key.as_deref().unwrap_or("");
    let what = match c.kind.as_str() {
        "upstream_down" => format!("every upstream of group {} is down", names::upstream_group(key)),
        "redirect_missing" => {
            let d = c.detail.as_ref();
            let nets: Vec<String> = d
                .and_then(|d| d["interfaces"].as_array())
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(|i| crate::util::sanitize_for_message(i, 32))
                .collect();
            let on = if nets.is_empty() {
                String::new()
            } else {
                format!(" on {}", nets.join(", "))
            };
            let why = d
                .and_then(|d| d["reason"].as_str())
                .map(|r| format!(" ({})", crate::util::sanitize_for_message(r, 160)))
                .unwrap_or_default();
            format!(
                "Picket can't verify that every {key} DNS query{on} is intercepted{why}; clients there may use another resolver and bypass its DNS filtering"
            )
        }
        "helper_unreachable" => "picket-edge-helper is unreachable".into(),
        "unifi_conflict" => format!("a UniFi setting conflicts with Picket ({key})"),
        "unifi_assignment" => match key {
            "clock_ahead" => {
                let by = c.detail.as_ref().and_then(|d| d["ahead_s"].as_i64()).unwrap_or(0);
                let by = match by / 3600 {
                    h if h >= 48 => format!("to be about {} days ahead", h / 24),
                    h if h >= 2 => format!("to be about {h} hours ahead"),
                    _ => "to be ahead".into(),
                };
                format!("its clock seems {by}, so it refuses DNS until the time is right")
            }
            "expired" => "its UniFi assignment expired; it refuses DNS".into(),
            "unverifiable" => {
                "its clock isn't synchronised, so it can't check its UniFi assignment; it refuses DNS".into()
            }
            _ => "it has no UniFi assignment yet; it refuses DNS".into(),
        },
        "unifi_controller" => controller_title(c, key),
        "unifi_assignment_conflict" => match key.split_once(':') {
            Some(("tag", mac)) => format!("UniFi device {mac}'s tags map to several profiles; it is refused"),
            Some((_, mac)) => format!(
                "client {mac}'s UniFi groups map to several profiles, none its network's; it is refused"
            ),
            None => format!("a UniFi assignment conflicts ({key})"),
        },
        "unifi_nat" => match key {
            "conflict" => {
                "another UniFi NAT rule already handles a network's port-53 traffic, so Picket adds none of its own. If the rule's name starts with PicketEdge:, it may be left over from an earlier Core. Check it, then remove it in UniFi"
                    .into()
            }
            "cleanup_pending" => {
                "a DNS redirect rule Picket created in UniFi is still to be removed, or can't be proven gone"
                    .into()
            }
            "missing" => "a UniFi DNS redirect rule a network needs isn't created yet".into(),
            "unsupported" => "this UniFi controller has no NAT rule endpoint Picket can read".into(),
            "untracked" => {
                "untracked UniFi NAT rules carry the PicketEdge: prefix without being tracked in Picket; inspect and remove them in UniFi. Or stop picket-edge.service, run `/data/picket/bin/current/picket-edge cleanup-unifi --include-untracked --yes` and start it again: that removes Picket's current rules too, so nothing is filtered until the edge has made them again"
                    .into()
            }
            "dns_firewall_failed" => {
                "Picket's UniFi DNS/DoT/DoH block firewall policies could not be reconciled".into()
            }
            "dns_firewall_dpi_disabled" => {
                "UniFi Deep Packet Inspection (DPI) is disabled, so Picket's UniFi DoH firewall policies cannot inspect encrypted DNS; enable DPI in UniFi"
                    .into()
            }
            "dns_firewall_unsupported" => {
                "this UniFi controller does not expose zone-based firewall policies for Picket's DNS/DoT/DoH block rules"
                    .into()
            }
            "dns_firewall_unknown_field" => unknown_field_title(c.detail.as_ref()),
            "dns_firewall_redirect_blocked" => redirect_blocked_title(c.detail.as_ref()),
            "dns_firewall_untracked" => {
                "untracked UniFi firewall policies carry the PicketEdge: prefix without being tracked in Picket; inspect and remove them in UniFi. Or stop picket-edge.service, run `/data/picket/bin/current/picket-edge cleanup-unifi --include-untracked --yes` and start it again: that removes Picket's current rules too, so nothing is filtered until the edge has made them again"
                    .into()
            }
            _ => format!("a UniFi DNS redirect rule isn't confirmed ({key})"),
        },
        "listener_failed" => {
            let what = match key {
                DOT_LISTENER => "DNS over TLS",
                DOH_LISTENER => "DNS over HTTPS",
                _ => "plain DNS",
            };
            let why = c
                .detail
                .as_ref()
                .and_then(Value::as_str)
                .unwrap_or("no reason reported");
            format!(
                "it doesn't answer {what}: {}",
                crate::util::sanitize_for_message(why, 200)
            )
        }
        "ssd_unavailable" => "the SSD is unavailable".into(),
        "memory_low" => "memory is low".into(),
        "fw_set_full" => format!("firewall set {key} is nearly full"),
        "spool_evicting" => "the log spool is evicting records".into(),
        "helper_disabled" => "Picket's firewall rules are disabled (picket-edge-helper disable)".into(),
        "fw_layout_unknown" => {
            // Per family, why it has no place (a table that can't be read, say).
            let why: Vec<String> = c
                .detail
                .as_ref()
                .and_then(Value::as_object)
                .into_iter()
                .flatten()
                .filter_map(|(f, r)| {
                    Some(format!(
                        "{}: {}",
                        crate::util::sanitize_for_message(f, 8),
                        crate::util::sanitize_for_message(r.as_str()?, 160)
                    ))
                })
                .collect();
            let why = if why.is_empty() {
                String::new()
            } else {
                format!(" ({})", why.join("; "))
            };
            format!(
                "no place for the firewall check on {key}{why}; where UniFi blocks this network by default, \
                 its clients may not be able to open new connections"
            )
        }
        "fw_catch_all" if silent_block(c) => format!(
            "{}'s block drops connections without a reply, so refused ones time out",
            format_catch_all_subject(c.key.as_deref())
        ),
        "fw_catch_all" if early_block(c) => format!(
            "{}'s Block All stands above other policies, so Picket can't open anything",
            format_catch_all_subject(c.key.as_deref())
        ),
        "fw_catch_all" => format!(
            "{}'s catch-all isn't a Block All policy with action Reject",
            format_catch_all_subject(c.key.as_deref())
        ),
        "fw_drift" => "kernel firewall entries differ from the edge's own".into(),
        "firmware_check_failed" => "the self-check after a firmware change failed".into(),
        "cold_unchecked" => format!(
            "it can't check names against bundle {}, and REFUSES those that may be blocked ({})",
            names::bundle(key),
            match c.detail.as_ref().and_then(|d| d["reason"].as_str()) {
                Some("storage_unavailable") => "the edge has no version of the bundle, or its files aren't loaded or can't be read",
                Some("page_file_bad") => "a file is missing or damaged and is being fetched again",
                Some("read_error") => "the drive returns read errors",
                Some("slow") => "the drive answers too slowly",
                Some("busy") => "the drive has more reads waiting than it serves in time",
                _ => "its files can't be read",
            }
        ),
        "secrets_unavailable" => format!(
            "it can't use the secrets core sent ({}); lookups that need them fail until it can",
            match c.detail.as_ref().and_then(|d| d["reason"].as_str()) {
                Some("key_lost") => "its secrets key was lost and a new one was made",
                Some("key_unreadable") => "its secrets key file can't be read",
                Some("unopened") => "they can't be opened with its key",
                Some("fetch") => "they can't be fetched",
                _ => "they can't be read",
            }
        ),
        "oom_killed" => match c.detail.as_ref().and_then(|d| d["during"].as_str()) {
            Some(cfg) => format!(
                "picket-edge was killed for want of memory while activating config {}",
                crate::util::sanitize_for_message(cfg, 64)
            ),
            None => "picket-edge was killed for want of memory".into(),
        },
        "start_fallback" => {
            let d = c.detail.as_ref();
            let why = match d.and_then(|d| d["reason"].as_str()) {
                Some(r) => format!(
                    "the configuration it has stored can't run ({})",
                    crate::util::sanitize_for_message(r, 160)
                ),
                None => format!(
                    "it can't load its filter, because starting with its stored configuration crashed it ({} crashes in a row)",
                    d.and_then(|d| d["crashes"].as_u64()).unwrap_or_default()
                ),
            };
            format!("DNS is off on purpose: {why}")
        }
        "proxy_unreachable" => format!(
            "it can't reach proxy {}; the upstream groups and lookup providers that route through it fail there (check the proxy's reachable_from)",
            names::proxy(key)
        ),
        "diag_off_ssd" => format!(
            "diagnostics can't be written to its SSD and go to the gateway's own storage ({})",
            match c.detail.as_ref().and_then(|d| d["reason"].as_str()) {
                Some("dir_refused") => "the logs directory or file has the wrong owner or permissions",
                Some("floor") => "the SSD is down to its free-space floor",
                Some("backlog") => "the SSD takes them more slowly than they come",
                _ => "writes to the SSD fail",
            }
        ),
        "name_reader_down" => format!(
            "its reader of connection names isn't working, so blocked names reached by address go unnoticed ({})",
            match c.detail.as_ref().and_then(|d| d["reason"].as_str()) {
                Some("accounting_off") =>
                    "UniFi doesn't count connections: switch on Traffic Identification there".into(),
                Some("helper") => "the firewall helper doesn't answer".into(),
                Some("helper_disabled") => "the firewall helper was disabled on the gateway".into(),
                Some("not_running") | None => "it doesn't run or keeps stopping".into(),
                Some(other) => crate::util::sanitize_for_message(other, 256),
            }
        ),
        "update_result_unread" => {
            "it can't read how its last update ended, so it installs no update".into()
        }
        "state_not_saved" => format!(
            "it can't store its state, so changes to UniFi clients and updates wait ({})",
            match c.detail.as_ref().and_then(|d| d["reason"].as_str()) {
                Some("no_room") => "no space is free in its data directory",
                Some("read_only") => "its data directory is read-only",
                _ => "writes to its data directory fail",
            }
        ),
        "spool_off_ssd" => format!(
            "its log spool writes {key} records to the gateway's own storage instead of its SSD ({})",
            match c.detail.as_ref().and_then(|d| d["reason"].as_str()) {
                Some("no_room") => "there is no room for them on the SSD",
                _ => "writes to the SSD fail",
            }
        ),
        "bundles_off_ssd" => bundles_off_ssd_title(key, c.detail.as_ref()),
        "external_health_failed" => {
            let check_name = crate::util::sanitize_for_message(key, 64);
            match c.detail.as_ref().and_then(|d| d["status"].as_str()) {
                Some("stale") => format!("external health check {check_name} is stale"),
                Some("invalid") => format!("external health check {check_name} report is unreadable"),
                Some("missing") => format!("external health check {check_name} has sent no report"),
                _ => format!("external health check {check_name} failed"),
            }
        }
        "external_health_repaired" => format!(
            "external health check {} repaired drift",
            crate::util::sanitize_for_message(key, 64)
        ),
        "ap_guard_deploy_failed" if key == AP_GUARD_RECEIVER => {
            let why = c.detail.as_ref().and_then(|d| d["error"].as_str());
            format!(
                "it can't manage picket-unifi-guard on any access point: {}",
                crate::util::sanitize_for_message(why.unwrap_or("no reason reported"), 200)
            )
        }
        "ap_guard_deploy_failed" | "ap_guard_left_behind" => {
            let ap = c
                .detail
                .as_ref()
                .and_then(|d| d["name"].as_str())
                .filter(|s| !s.is_empty())
                .unwrap_or(key);
            let ap = crate::util::sanitize_for_message(ap, 64);
            if c.kind == "ap_guard_left_behind" {
                format!("AP guard may still be on {ap}, which is no longer a target for it")
            } else {
                format!("AP guard deployment failed for {ap}")
            }
        }
        other => other.to_string(),
    };
    format!("Edge {name}: {what}")
}

/// Formats a `fw_catch_all` condition key (`<interface>:<family>`, or `<interface>`) for titles
/// and remediation steps so the affected address family is explicit.
fn format_catch_all_subject(key: Option<&str>) -> String {
    let Some(raw) = key else {
        return "the network".into();
    };
    match raw.rsplit_once(':') {
        Some((iface, "ipv4")) if !iface.is_empty() => {
            format!("{} (IPv4)", crate::util::sanitize_for_message(iface, 32))
        }
        Some((iface, "ipv6")) if !iface.is_empty() => {
            format!("{} (IPv6)", crate::util::sanitize_for_message(iface, 32))
        }
        _ => crate::util::sanitize_for_message(raw, 40),
    }
}

fn reported_links(c: &Condition, field: &str) -> Vec<String> {
    c.detail
        .as_ref()
        .and_then(|d| d[field].as_array())
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(|i| crate::util::sanitize_for_message(i, 32))
        .collect()
}

/// Whether the helper holds Enforce back for UniFi's guest portal, in either family.
fn holds_enforce_for_the_portal(c: &Condition) -> bool {
    let families = c.detail.as_ref().and_then(Value::as_object);
    families.is_some_and(|f| f.values().any(|r| r == picket_api::helper::GUEST_PORTAL))
}

/// Recovery steps for the administrator.
fn condition_steps(c: &Condition, dns: &crate::settings::EdgeDnsSettings) -> Option<String> {
    let dns_port = dns.port;
    match c.kind.as_str() {
        "start_fallback" => Some(
            "The edge tries the current configuration as soon as it has it; its rollout status shows why that doesn't run. \
             Change the configuration, for example remove the block list named there, and the edge tries it at once. \
             If it crashes with every configuration, update the edge to another release."
                .into(),
        ),
        "unifi_controller" if c.key.as_deref() == Some("truncated") => {
            let of_clients = |d: &String| d.starts_with("clients: ") || d.starts_with("group members: ");
            controller_detail(c).filter(of_clients).map(|_| {
                "Picket lists every connected client and every member of a client group, and won't leave one out, as that \
                 could change who gets DNS. In UniFi, take clients that are no longer used out of their client groups until \
                 there are at most as many as the limit. If the connected clients alone are more, the site is too large for \
                 Picket. The edge reads the list again by itself. If that is before its UniFi assignment ends, DNS isn't \
                 interrupted."
                    .into()
            })
        }
        "update_result_unread" => Some(
            "On the gateway, look at bin/update-result.json in Picket's install directory \
             (/data/picket/bin/update-result.json on a UniFi gateway); picket-edge's log says why it can't be read. \
             If its permissions are wrong, set them back so that the edge's user can read it. If reading it gives an \
             input/output error, check the gateway's storage. The edge tries again every few seconds."
                .into(),
        ),
        "state_not_saved" => {
            let restart = match c.detail.as_ref().and_then(|d| d["reason"].as_str()) {
                Some("no_room") => "may refuse DNS",
                // The replaced assignment can't be deleted there either.
                _ => "may refuse DNS or give back access that was taken away since,",
            };
            Some(format!(
                "Free space in the edge's data directory (/data/picket/var on a UniFi gateway; df -h /data/picket/var \
                 shows how much is left). If it is read-only or writes to it fail, check the gateway's storage. DNS goes on. \
                 This ends by itself once the edge can write again. Until then a requested change to a UniFi client, \
                 device or group waits, and expires after 15 minutes. If you can, don't restart the gateway or the edge \
                 before that: the edge would start with the configuration and assignment it stored last, and {restart} \
                 until it reaches core."
            ))
        }
        "listener_failed" => {
            let (who, port, setting) = match c.key.as_deref() {
                Some(DOT_LISTENER) => (
                    "Devices that use DNS over TLS",
                    dns.dot_port,
                    "Gateway DNS over TLS port",
                ),
                Some(DOH_LISTENER) => (
                    "Browsers that use DNS over HTTPS, and the browser extension,",
                    dns.doh_port,
                    "Gateway DNS over HTTPS port",
                ),
                _ => ("networks with a DNS profile", dns_port, "Gateway DNS port"),
            };
            // The edge keeps its earlier port for plain DNS, until the new one opens.
            let effect = if c.key.as_deref() == Some(DNS_LISTENER) {
                format!(
                    "If the port was changed while the edge was running, DNS goes on at the old port until the new one \
                     opens and the redirects name it, unless DNS over TLS or HTTPS took the old port. Otherwise {who} \
                     get no answers from this edge."
                )
            } else {
                format!("{who} get no answers from this edge.")
            };
            Some(format!(
                "{effect} If another process on the gateway holds port {port} (ss -ltnup shows it), stop it. The edge \
                 keeps trying to open the port. Or set another port, which then applies to all edges: change \
                 \"{setting}\" under Administration → Gateway DNS ports."
            ))
        }
        "redirect_missing" => {
            let family = c.key.as_deref().unwrap_or("ipv4");
            let links = reported_links(c, "interfaces");
            let nets = if links.is_empty() {
                String::new()
            } else {
                format!(" ({})", links.join(", "))
            };
            let bypass =
                "so clients on these networks may use another resolver and bypass Picket's DNS filtering";
            if family == "ipv6" {
                return Some(format!(
                    "Verify the IPv6 DNS reject on the redirected networks{nets}. Check in UniFi that no IPv6 NAT rule \
                     sends port 53 to another port, and that no firewall policy accepts port 53 or DNS-over-TLS ahead of \
                     the gateway's user hooks. Picket checks again every few seconds; if a table it couldn't read stays \
                     unread, see picket-edge-helper's log on the edge."
                ));
            }
            if c.detail.as_ref().is_some_and(|d| d["reason"].is_string()) {
                return Some(format!(
                    "Picket couldn't check {family} DNS interception on the redirected networks{nets} at all, {bypass}. \
                     It checks again every few seconds; if this persists, see picket-edge-helper's log on the edge."
                ));
            }
            Some(format!(
                "Picket couldn't verify that every TCP and UDP port-53 flow on the redirected networks{nets} \
                 reaches the gateway's own {family} address on that network at port {dns_port}, {bypass}. \
                 In the UniFi Network app, under Settings → Policy Table, check that each of these networks \
                 has Picket's Destination NAT rule for both TCP and UDP port 53 to that address and port, and that \
                 no earlier NAT rule sends some port-53 traffic elsewhere. Picket checks a limited number of \
                 NAT rules, so a long chain of earlier rules can also stop it verifying the redirect. If another \
                 alert says that this edge can't open its DNS port, solve that first and leave the rules as they are: \
                 rules made before stay on the old port until then."
            ))
        }
        "fw_layout_unknown" if holds_enforce_for_the_portal(c) => Some(crate::unifi::nat::GUEST_ENFORCE.into()),
        "fw_layout_unknown" => Some(
            "DNS goes on answering, but Picket may not be able to let this network's clients through a Block All \
             policy, so they can't open new connections there. If the reason in the title is about a rule, look in \
             the UniFi Network app, under Settings → Policy Table, at the firewall policies of the network's zone, \
             above and below its Block All, and change, move or remove that one: usually the one changed last. \
             Picket checks again every few seconds. If the reason is another one, such as a table that can't be \
             read, and it stays so, see picket-edge-helper's log on the edge."
                .into(),
        ),
        "fw_catch_all" if silent_block(c) => Some(format!(
            "The block works, but a device waits for a refused connection to time out. For refused connections to fail \
             at once, end {}'s zone → External policies in the UniFi Network app with a Block All policy. \
             Use the action Reject for it, not Block.",
            format_catch_all_subject(c.key.as_deref())
        )),
        "fw_catch_all" if early_block(c) => Some(format!(
            "The block refuses everything, also what Picket allows, and the policies below it never apply. In \
             {}'s zone → External policies in the UniFi Network app, move the Block All policy below all the others, \
             or remove those below it.",
            format_catch_all_subject(c.key.as_deref())
        )),
        "fw_catch_all" => Some(format!(
            "Add a Block All policy with action Reject for every connection state as the catch-all of \
             {}'s zone → External chain in the UniFi Network app.",
            format_catch_all_subject(c.key.as_deref())
        )),
        "ap_guard_deploy_failed" if c.key.as_deref() == Some(AP_GUARD_RECEIVER) => Some(
            "The cause is on the gateway, not on an access point, and the title says what it is. After a \
             \"Permission denied\", give the edge's user back what it keeps about the access points, as root: \
             chown -R picket:picket <data_dir>/ap-guards, which is /data/picket/var/ap-guards on a UniFi gateway. \
             If the address can't be used, stop the process that holds it, or set another ap_guard.listen in \
             edge.json. Then restart picket-edge."
                .into(),
        ),
        "ap_guard_deploy_failed" => Some(
            "Verify that Device SSH Authentication is enabled in UniFi Network (or configure \
             ap_guard.ssh_key_path in edge.json) and that the access point is reachable from the gateway."
                .into(),
        ),
        "ap_guard_left_behind" => Some(
            "The edge checks every hour. While UniFi lists the access point as adopted, make sure it is \
             connected and that Device SSH Authentication is enabled. If UniFi no longer lists it, the edge \
             stops after about a week and this message goes: if the access point was reset, nothing is left \
             to do; otherwise remove the guard by hand, over SSH as root: /data/picket-unifi-guard/picket-unifi-guard uninstall && \
             rm -rf /data/picket-unifi-guard"
                .into(),
        ),
        "cold_unchecked" => Some(
            "Devices get SERVFAIL for these names and ask again, so that no blocked name gets through. A lookup \
             whose scope names the bundle isn't made for them either; with fail_mode open the name is answered \
             all the same. Names \
             that a list in memory blocks, that a rule allows or that the edge answers itself work as ever. The \
             edge gets the files back from its SSD, or from core onto the gateway's own storage. If it lasts, \
             see whether the edge reaches core and has free space. Until then, allow a name that must work."
                .into(),
        ),
        "bundles_off_ssd" if c.detail.as_ref().is_some_and(|d| d["state"] == "ssd_incomplete") => Some(
            "The edge goes on filtering with the newest lists. But if it restarts while it can't reach core, it \
             starts with the older configuration and lists it stored last, or with none if it has stored none, \
             until core is back. The SSD passes its checks, so look at the drive: free space on it, or check it \
             for errors. This ends by itself once the edge can write the files."
                .into(),
        ),
        "bundles_off_ssd" if c.key.as_deref() == Some("update") => Some(
            "The edge goes on with the lists and settings it had when this began. Every other change in the \
             new configuration waits too. The edge takes it by itself once it fits. Sooner than that: free \
             space on the gateway, bring its SSD back, or take the bundle with the large lists out of the profiles."
                .into(),
        ),
        "unifi_assignment" if c.key.as_deref() == Some("clock_ahead") => Some(
            "The gateway's date and time look wrong: it is not a fault in UniFi's groups or networks. Check the time \
             servers (NTP) in UniFi's settings; `date` on the gateway shows its time. DNS comes back by itself once \
             the time is right."
                .into(),
        ),
        "unifi_nat" if c.key.as_deref() == Some("dns_firewall_unknown_field") => Some(
            "If UniFi was updated, look for a newer version of Picket. Otherwise check in UniFi whether somebody \
             changed a policy whose name starts with PicketEdge:. The policies work as before as far as Picket can \
             tell."
                .into(),
        ),
        "unifi_nat" => Some(format!(
            "Check the gateway's UniFi controller write permissions and Policy Table NAT rules for port 53 \
             (target port {dns_port}). Remove any conflicting rule or dismiss released entries once checked."
        )),
        _ => None,
    }
}

/// Every alert kind an edge condition raises (core.md §9).
pub const CONDITION_ALERT_KINDS: &[&str] = &[
    "edge_upstream_down",
    "edge_redirect_missing",
    "edge_helper_unreachable",
    "edge_unifi_conflict",
    "edge_listener_failed",
    "edge_ssd_unavailable",
    "edge_memory_low",
    "edge_fw_set_full",
    "edge_spool_evicting",
    "edge_helper_disabled",
    "edge_fw_layout_unknown",
    "edge_fw_catch_all",
    "edge_fw_drift",
    "edge_firmware_check_failed",
    "edge_cold_unchecked",
    "edge_secrets_unavailable",
    "edge_oom_killed",
    "edge_start_fallback",
    "edge_diag_off_ssd",
    "edge_spool_off_ssd",
    "edge_bundles_off_ssd",
    "edge_proxy_unreachable",
    "edge_unifi_assignment",
    "edge_unifi_controller",
    "edge_unifi_assignment_conflict",
    "edge_unifi_nat",
    "edge_external_health_failed",
    "edge_external_health_repaired",
    "edge_ap_guard_deploy_failed",
    "edge_ap_guard_left_behind",
    "edge_name_reader_down",
    "edge_state_not_saved",
    "edge_update_result_unread",
];

/// A held condition's alert: what to raise once it has held for `threshold` since `since`.
#[derive(Clone, Debug)]
pub struct ConditionAlert {
    pub spec: RaiseSpec,
    pub kind: String,
    pub key: Option<String>,
    pub since: Timestamp,
    pub threshold: Duration,
    /// `threshold` counts from no earlier than the end of the edge's start allowance
    /// ([`counts_after_start`], [`start_allowance_end`]), so a gateway reboot's slow controller
    /// start raises nothing (#1552).
    pub after_start: bool,
}

/// What to do about [`ConditionContext::core_clock`].
const CORE_CLOCK_STEPS: &str = "Check time synchronisation on core's host (timedatectl). If it finds its time servers by name through this edge, \
     it can't reach them while the edge refuses DNS: set at least one NTP server by IP address, or give the host a second DNS resolver. \
     If the edge's own clock is synchronised, setting the host's clock by hand to the correct time also lets core take the next controller read.";

/// What an edge's condition alerts are built from besides the conditions: read before the
/// writer transaction.
struct ConditionContext {
    edge: String,
    name: String,
    settings: Arc<crate::settings::Snapshot>,
    /// Core's unsynchronised clock keeps it from taking the edge's controller reads.
    core_clock: bool,
    /// When the assignment the edge applies ends. An edge reports none that has ended.
    lease_ends: Option<Timestamp>,
}

/// `have`: the edge's latest.
fn condition_context(state: &AppState, edge: &str, have: &Have) -> ConditionContext {
    ConditionContext {
        edge: edge.to_string(),
        name: state.edges.hub.name_of(edge).unwrap_or_else(|| edge.to_string()),
        settings: state.settings(),
        core_clock: !state.clock.synced() && state.unifi.clock_refused(edge),
        lease_ends: have
            .assignment
            .as_ref()
            .and_then(|l| Timestamp::from_second(l.expires_at).ok()),
    }
}

impl ConditionContext {
    fn alerts(&self, list: &[Condition]) -> Vec<ConditionAlert> {
        let edge = self.edge.as_str();
        let mut out = Vec::new();
        for c in list {
            let (Some((delayed, _)), Some(severity)) = (condition_alert(&c.kind), condition_severity(c))
            else {
                continue;
            };
            let kind = delayed.kind();
            let mut details = json!({"edge": edge, "condition": c.kind, "key": c.key, "since": crate::util::ts(&c.since), "detail": c.detail});
            if let Some(steps) = condition_steps(c, &self.settings.edge_dns) {
                details["steps"] = Value::String(steps);
            }
            let mut title = condition_title(c, &self.name);
            if self.core_clock && c.kind == condition_kind::UNIFI_ASSIGNMENT {
                title.push_str(
                    ". Core can't take its controller reads because core's own clock isn't synchronised",
                );
                details["steps"] = Value::String(CORE_CLOCK_STEPS.into());
            }
            if c.kind == condition_kind::UNIFI_CONTROLLER {
                // Without a usable assignment the edge holds that condition too, and refuses DNS.
                if let Some(why) = list.iter().find(|c| c.kind == condition_kind::UNIFI_ASSIGNMENT) {
                    // With a clock that is wrong, DNS comes back when the clock is right again.
                    title.push_str(match why.key.as_deref() {
                        Some("expired" | "missing") => "; it refuses DNS until a complete read",
                        _ => "; it refuses DNS",
                    });
                } else if let Some(ends) = self.lease_ends {
                    let at = ends.strftime("%d %b %Y %H:%M UTC");
                    title.push_str(&format!("; without a complete read it refuses DNS from {at}"));
                }
            }
            let mut spec = RaiseSpec::new(
                kind,
                severity,
                condition_key(kind, edge, c.key.as_deref()),
                title,
                details,
            )
            .edge(edge);
            if c.kind == condition_kind::COLD_UNCHECKED {
                spec.bundle_id.clone_from(&c.key);
            }
            out.push(ConditionAlert {
                spec,
                kind: c.kind.clone(),
                key: c.key.clone(),
                since: c.since,
                threshold: self.settings.alerts.threshold(delayed),
                after_start: counts_after_start(&self.settings.alerts, delayed),
            });
        }
        out
    }
}

/// The alerts of a condition snapshot, built before the writer transaction.
pub fn condition_alerts(
    state: &AppState,
    edge: &str,
    list: &[Condition],
    have: &Have,
) -> Vec<ConditionAlert> {
    condition_context(state, edge, have).alerts(list)
}

/// Whether `kind`'s delay counts from no earlier than [`start_allowance_end`]:
/// `edge_unifi_controller` at its default delay. A delay set in `alerts.delays` counts from when
/// the condition began.
pub fn counts_after_start(alerts: &crate::settings::AlertsSettings, kind: crate::alerts::Delayed) -> bool {
    kind == crate::alerts::delayed::EDGE_UNIFI_CONTROLLER && !alerts.overridden(kind.kind())
}

/// When the start allowance ([`crate::alerts::kinds::UNIFI_CONTROLLER_START_S`]) of `edge`'s
/// current start ends: counted from when core first heard from that start (its hello's boot,
/// `edge_boots.first_seen`), which a restart of core keeps, so only a new start of the edge,
/// such as a gateway reboot, has one. `None` without a current start, or when core's clock has
/// since stepped back from a `first_seen` more than a minute ahead of it.
pub fn start_allowance_end(
    c: &rusqlite::Connection,
    edge: &str,
    now: Timestamp,
) -> rusqlite::Result<Option<Timestamp>> {
    let first_seen: Option<String> = c.query_row(
        "SELECT max(first_seen) FROM edge_boots
          WHERE edge_id = ?1 AND edge_version IS NOT NULL AND superseded_at IS NULL",
        [edge],
        |r| r.get(0),
    )?;
    let ahead = now.as_second().saturating_add(crate::unifi::MAX_SKEW_S);
    let start = jiff::SignedDuration::from_secs(crate::alerts::kinds::UNIFI_CONTROLLER_START_S);
    Ok(first_seen
        .as_deref()
        .and_then(crate::util::parse_ts)
        .filter(|t| t.as_second() <= ahead)
        .and_then(|t| t.checked_add(start).ok()))
}

/// A held condition's alert in `tx`: raised once past its threshold, and while open its severity, title
/// and details follow the condition's latest detail without counting another occurrence.
fn condition_alert_in(
    alerts: &Alerts,
    tx: &Transaction<'_>,
    edge: &str,
    a: &ConditionAlert,
    since: Timestamp,
    now: Timestamp,
    ch: &mut Changes,
) -> rusqlite::Result<()> {
    let since = if a.after_start {
        start_allowance_end(tx, edge, now)?.map_or(since, |end| since.max(end))
    } else {
        since
    };
    let mut spec = a.spec.clone();
    if a.kind == condition_kind::COLD_UNCHECKED
        && let Some(bundle) = &a.key
    {
        spec.details["profiles"] = json!(profiles_blocking_with(tx, bundle)?);
    }
    if alerts.condition_in(tx, &spec, Some(since), a.threshold, now, ch)? {
        if Alerts::open_severity_in(tx, &spec.dedupe_key)? != Some(spec.severity) {
            alerts.reclassify_in(tx, &spec.dedupe_key, spec.severity, &spec.title, &Value::Null, ch)?;
        }
        alerts.refresh_open_in(tx, &spec, ch)?;
    }
    Ok(())
}

/// The names of the profiles that block with `bundle`.
fn profiles_blocking_with(tx: &Transaction<'_>, bundle: &str) -> rusqlite::Result<Vec<String>> {
    tx.prepare_cached(
        "SELECT name FROM profiles WHERE ?1 IN (SELECT value FROM json_each(body_json, '$.block'))
          ORDER BY name LIMIT 50",
    )?
    .query_map([bundle], |r| r.get(0))?
    .collect()
}

/// Context shared across condition and NAT alert application inside one status transaction.
struct AlertApply<'a> {
    alerts: &'a Alerts,
    edge_id: &'a str,
    edge_name: &'a str,
    now: Timestamp,
}

/// Applies a condition snapshot (a hello or a stored heartbeat) in `tx`: each held condition
/// raises once past its threshold, and each open (or resolved by hand) condition alert of the
/// edge that `list` doesn't carry resolves, but for those of the kinds `cut` from it
/// ([`cut_conditions`]): whether they still hold isn't known. Resolving against the alerts, not against the
/// previous report, also clears an alert raised late by the watcher.
fn apply_snapshot_in(
    ctx: &AlertApply<'_>,
    tx: &Transaction<'_>,
    specs: &[ConditionAlert],
    list: &[Condition],
    cut: &BTreeSet<String>,
    retain_keys: &std::collections::HashSet<String>,
    ch: &mut Changes,
) -> rusqlite::Result<()> {
    for a in specs {
        condition_alert_in(ctx.alerts, tx, ctx.edge_id, a, a.since, ctx.now, ch)?;
    }
    let carried: std::collections::HashSet<String> = list
        .iter()
        .filter_map(|c| {
            condition_alert(&c.kind).map(|(k, _)| condition_key(k.kind(), ctx.edge_id, c.key.as_deref()))
        })
        .collect();
    let cut: Vec<&str> = cut
        .iter()
        .filter_map(|kind| condition_alert(kind).map(|(k, _)| k.kind()))
        .collect();
    let whole: Vec<&str> = CONDITION_ALERT_KINDS
        .iter()
        .copied()
        .filter(|k| !cut.contains(k))
        .collect();
    let kinds = serde_json::to_string(&whole).unwrap_or_else(|_| "[]".into());
    let open: Vec<String> = {
        let mut st = tx.prepare_cached(
            "SELECT dedupe_key FROM alerts WHERE edge_id = ?1 AND (state = 'open' OR resolved_by_hand = 1)
               AND kind IN (SELECT value FROM json_each(?2))",
        )?;
        st.query_map(params![ctx.edge_id, kinds], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?
    };
    let cleared = json!({"cleared": crate::util::ts(&ctx.now)});
    for key in open
        .iter()
        .filter(|k| !carried.contains(*k) && !retain_keys.contains(*k))
    {
        ctx.alerts.resolve_in(tx, key, Some(&cleared), ch)?;
    }
    Ok(())
}

/// Whether the edge reports the redirect verified, with no unverified repair gap outstanding.
fn nat_verified(res: &picket_api::unifi_nat::NatResult) -> bool {
    res.state == picket_api::unifi_nat::NatState::Verified
        && res.repaired.as_ref().is_none_or(|r| r.fully_verified)
}

/// True when `applied.controller_nat` reports at least one redirect verified and none that isn't.
/// A network without a target (none of its gateway addresses is on this edge) has no redirect to
/// verify, so it says nothing either way.
fn affirmatively_verified(applied: &picket_api::session::Applied) -> bool {
    let mut redirects = applied
        .controller_nat
        .values()
        .filter(|res| res.state != picket_api::unifi_nat::NatState::NoTarget)
        .peekable();
    redirects.peek().is_some() && redirects.all(nat_verified)
}

/// The keys of the UniFi NAT redirects `edge_id` still wants: one for each network with a profile
/// under its active controller generation.
fn wanted_nat_keys_in(tx: &Transaction<'_>, edge_id: &str) -> rusqlite::Result<BTreeSet<String>> {
    let mut st = tx.prepare_cached(
        "SELECT b.object_id FROM unifi_bindings b
           JOIN unifi_controllers c ON c.edge_id = b.edge_id AND c.generation = b.generation
          WHERE b.edge_id = ?1 AND b.additional = 0",
    )?;
    let networks = st.query_map([edge_id], |r| r.get::<_, String>(0))?;
    networks
        .map(|n| n.map(|n| picket_api::unifi_nat::nat_key(edge_id, &n, picket_api::unifi_nat::Family::Ipv4)))
        .collect()
}

/// Updates the edge's unverified repair gaps (`edge_nat_unverified`) and returns the
/// `edge_redirect_missing` dedupe key that must stay open because of them. A gap ends when its own
/// network's redirect is reported verified or is no longer wanted. The edge reports all the
/// redirects it is asked for together, so one missing beside a verified one isn't asked for any more
/// (its network was disabled, say, and keeps its profile). A report that verifies nothing, or that
/// has no target for the redirect, keeps the gap. A hello also keeps the alert while a wanted
/// redirect isn't verified.
fn nat_retain_keys_in(
    tx: &Transaction<'_>,
    edge_id: &str,
    applied: &picket_api::session::Applied,
    is_hello: bool,
) -> rusqlite::Result<std::collections::HashSet<String>> {
    let wanted = wanted_nat_keys_in(tx, edge_id)?;
    let before: BTreeSet<String> = {
        let mut st = tx.prepare_cached("SELECT intent_key FROM edge_nat_unverified WHERE edge_id = ?1")?;
        st.query_map([edge_id], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?
    };
    let any_verified = applied.controller_nat.values().any(nat_verified);
    let mut gaps = before.clone();
    gaps.retain(|key| {
        let ended = applied.controller_nat.get(key).map_or(any_verified, nat_verified);
        wanted.contains(key) && !ended
    });
    gaps.extend(
        applied
            .controller_nat
            .iter()
            .filter(|(_, res)| res.repaired.as_ref().is_some_and(|r| !r.fully_verified))
            .map(|(key, _)| key.clone()),
    );
    for key in before.difference(&gaps) {
        tx.execute(
            "DELETE FROM edge_nat_unverified WHERE edge_id = ?1 AND intent_key = ?2",
            params![edge_id, key],
        )?;
    }
    for key in gaps.difference(&before) {
        tx.execute(
            "INSERT INTO edge_nat_unverified(edge_id, intent_key) VALUES (?1, ?2)",
            params![edge_id, key],
        )?;
    }
    let mut retain = std::collections::HashSet::new();
    if !gaps.is_empty() || (is_hello && !wanted.is_empty() && !affirmatively_verified(applied)) {
        retain.insert(format!("edge_redirect_missing:{edge_id}:ipv4"));
    }
    Ok(retain)
}

#[derive(Default)]
struct CleanupGroup<'a> {
    failed: Option<&'a picket_api::unifi_nat::NatRule>,
    /// The marker of a rule that is gone, or that a network wants again.
    settled_marker: Option<&'a str>,
}

/// Processes UniFi NAT cleanup failures and repair verification outcomes reported in a hello or
/// stored heartbeat:
/// - Routine successful cleanup stays silent; failed cleanup raises/updates `network_cleanup_failed`
///   and clears once no marker for that network and family still reports a cleanup error and one
///   is gone or wanted again (the network got its profile back before the cleanup succeeded).
/// - Verified repairs with uninterrupted gateway firewall coverage log an auto-resolved
///   `dns_redirect_repaired` operational notice.
/// - Unexpected gaps with confirmed or possible exposure raise a `dns_redirect_exposure` security
///   warning requiring manual review, keeping `detected_at`, `verified_at`, `unprotected_from`,
///   `protected_at` and incident-specific `steps`.
fn apply_nat_cleanup_alerts_in(
    ctx: &AlertApply<'_>,
    tx: &Transaction<'_>,
    applied: &picket_api::session::Applied,
    ch: &mut Changes,
    names: &mut NetworkNames,
) -> rusqlite::Result<()> {
    let mut cleanup_groups: BTreeMap<(&str, picket_api::unifi_nat::Family), CleanupGroup<'_>> =
        BTreeMap::new();
    // The edge may report a rule again before it learns that core forgot it. After that it never
    // mentions the rule again, so an alert raised now would stay open.
    for r in applied.controller_nat_rules.values() {
        let gone = r.state == picket_api::unifi_nat::RuleState::Removed
            || crate::unifi::nat::is_tombstone(tx, ctx.edge_id, &r.marker)?;
        let entry = cleanup_groups.entry((r.network.as_str(), r.family)).or_default();
        if r.remove && r.error.is_some() && !gone {
            if entry.failed.is_none_or(|prev| r.marker < prev.marker) {
                entry.failed = Some(r);
            }
        } else if (gone || !r.remove) && entry.settled_marker.is_none() {
            entry.settled_marker = Some(r.marker.as_str());
        }
    }

    for ((network, family), group) in cleanup_groups {
        let key = format!(
            "network_cleanup_failed:{}:{network}:{}",
            ctx.edge_id,
            family.as_str()
        );
        if let Some(r) = group.failed
            && let Some(err) = &r.error
        {
            let reason = crate::util::sanitize_for_message(&err.detail, 256);
            let steps = vec![
                format!("Verify UniFi controller write permissions for {}.", ctx.edge_name),
                format!(
                    "Check {} redirect cleanup on network {} in UniFi Policy Table.",
                    r.family.as_str().to_uppercase(),
                    names.label(tx, ctx.edge_id, &r.network)?,
                ),
            ];
            let spec = RaiseSpec::new(
                "network_cleanup_failed",
                Severity::Warning,
                key,
                format!(
                    "{} couldn't remove an obsolete {} DNS redirect",
                    ctx.edge_name,
                    r.family.as_str().to_uppercase()
                ),
                json!({
                    "edge": ctx.edge_id,
                    "network": r.network,
                    "family": r.family.as_str(),
                    "marker": r.marker,
                    "rule_id": r.rule_id,
                    "code": err.code,
                    "reason": reason,
                    "steps": steps,
                }),
            )
            .edge(ctx.edge_id);
            if ctx
                .alerts
                .condition_in(tx, &spec, Some(ctx.now), Duration::ZERO, ctx.now, ch)?
            {
                ctx.alerts.refresh_open_in(tx, &spec, ch)?;
            }
        } else if let Some(marker) = group.settled_marker {
            ctx.alerts.resolve_in(
                tx,
                &key,
                Some(&json!({"cleared": crate::util::ts(&ctx.now), "marker": marker})),
                ch,
            )?;
        }
    }
    Ok(())
}

/// What a person knows an edge's networks as, read when the first one is named.
#[derive(Default)]
struct NetworkNames(Option<BTreeMap<String, String>>);

impl NetworkNames {
    /// The network's name in the last read of the controller, else the one it had when it got a profile (it can
    /// be deleted in UniFi by now), else its id.
    fn label(&mut self, tx: &Transaction<'_>, edge: &str, id: &str) -> rusqlite::Result<String> {
        if self.0.is_none() {
            let mut names: BTreeMap<_, _> = crate::unifi::store::bindings(tx, Some(edge))?
                .into_iter()
                .map(|b| (b.object, b.name_at_bind))
                .collect();
            if let Some(site) = crate::unifi::store::snapshot_inventory(tx, edge)? {
                names.extend(
                    site.networks
                        .into_iter()
                        .filter(|n| !n.name.is_empty())
                        .map(|n| (n.id, n.name)),
                );
            }
            self.0 = Some(names);
        }
        let name = self
            .0
            .as_ref()
            .and_then(|names| names.get(id))
            .filter(|n| !n.is_empty());
        Ok(crate::util::sanitize_for_message(
            name.map_or(id, String::as_str),
            64,
        ))
    }
}

fn apply_nat_alerts_in(
    ctx: &AlertApply<'_>,
    tx: &Transaction<'_>,
    applied: &picket_api::session::Applied,
    ch: &mut Changes,
) -> rusqlite::Result<()> {
    let mut names = NetworkNames::default();
    apply_nat_cleanup_alerts_in(ctx, tx, applied, ch, &mut names)?;

    for res in applied.controller_nat.values() {
        let Some(rep) = &res.repaired else {
            continue;
        };
        let net = res.network.as_deref().unwrap_or(&res.key);
        let rule_raw = res.rule_description.as_deref().unwrap_or("PicketEdge:DNS");
        let rule = crate::util::sanitize_for_message(rule_raw, 64);
        let fam = res.family.as_str();
        if !rep.fully_verified {
            // At once, without the kind's delay: the rule went missing unexpectedly, so queries
            // may be bypassing Picket now.
            let crit_key = format!("edge_redirect_missing:{}:{fam}", ctx.edge_id);
            let steps = vec![
                format!(
                    "Verify that {rule} on {} ({}) is active in UniFi Policy Table for TCP and UDP port 53.",
                    ctx.edge_name,
                    names.label(tx, ctx.edge_id, net)?,
                ),
                format!("Confirm the gateway helper reports active {fam} DNS coverage for this network."),
                "Confirm UniFi gateway DNS firewall policies are ordered above catch-all rules.".to_string(),
            ];
            let spec = RaiseSpec::new(
                "edge_redirect_missing",
                Severity::Critical,
                crit_key,
                format!(
                    "{}: {fam} DNS protection unverified after redirect gap",
                    ctx.edge_name
                ),
                json!({
                    "edge": ctx.edge_id,
                    "network": net,
                    "family": fam,
                    "rule": rule,
                    "detected_at": rep.detected_at,
                    "unprotected_from": rep.unprotected_from,
                    "steps": steps,
                }),
            )
            .edge(ctx.edge_id);
            if ctx
                .alerts
                .condition_in(tx, &spec, Some(ctx.now), Duration::ZERO, ctx.now, ch)?
            {
                ctx.alerts.refresh_open_in(tx, &spec, ch)?;
            }
            continue;
        }
        if rep.uninterrupted_protection {
            let key = format!(
                "dns_redirect_repaired:{}:{net}:{fam}:{}",
                ctx.edge_id, rep.detected_at
            );
            let exists: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM alerts WHERE dedupe_key = ?1)",
                params![&key],
                |r| r.get(0),
            )?;
            if exists {
                continue;
            }
            let steps = vec![
                format!("Detected missing {rule} redirect while gateway DNS firewall blocked direct DNS."),
                format!(
                    "Recreated {} DNAT redirect rule and verified controller read-back and helper TCP/UDP coverage.",
                    fam.to_uppercase()
                ),
            ];
            let spec = RaiseSpec::new(
                "dns_redirect_repaired",
                Severity::Info,
                key.clone(),
                format!("{} · {} DNS redirect restored", ctx.edge_name, fam.to_uppercase()),
                json!({
                    "edge": ctx.edge_id,
                    "network": net,
                    "family": fam,
                    "rule": rule,
                    "detected_at": rep.detected_at,
                    "verified_at": rep.verified_at,
                    "uninterrupted_protection": true,
                    "steps": steps,
                }),
            )
            .edge(ctx.edge_id);
            ctx.alerts.raise_in(tx, &spec, ch)?;
            ctx.alerts.resolve_in(
                tx,
                &key,
                Some(&json!({
                    "verified_at": rep.verified_at,
                    "uninterrupted_protection": true,
                })),
                ch,
            )?;
        } else {
            let key = format!(
                "dns_redirect_exposure:{}:{net}:{fam}:{}",
                ctx.edge_id, rep.detected_at
            );
            let exists: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM alerts WHERE dedupe_key = ?1)",
                params![&key],
                |r| r.get(0),
            )?;
            if exists {
                continue;
            }
            let steps = vec![
                format!(
                    "Detected missing {rule} redirect without verified uninterrupted gateway DNS firewall coverage on {}.",
                    ctx.edge_name
                ),
                format!(
                    "Recreated {} DNAT redirect rule and verified controller read-back and helper TCP/UDP coverage.",
                    fam.to_uppercase()
                ),
                format!(
                    "Review UniFi traffic logs between {} and {} before resolving this alert.",
                    crate::util::sanitize_for_message(
                        rep.unprotected_from.as_deref().unwrap_or(&rep.detected_at),
                        64
                    ),
                    crate::util::sanitize_for_message(
                        rep.protected_at
                            .as_deref()
                            .or(rep.verified_at.as_deref())
                            .unwrap_or(&rep.detected_at),
                        64
                    ),
                ),
            ];
            let spec = RaiseSpec::new(
                "dns_redirect_exposure",
                Severity::Warning,
                key,
                format!(
                    "{} · DNS protection interrupted ({})",
                    ctx.edge_name,
                    fam.to_uppercase()
                ),
                json!({
                    "edge": ctx.edge_id,
                    "network": net,
                    "family": fam,
                    "rule": rule,
                    "detected_at": rep.detected_at,
                    "verified_at": rep.verified_at,
                    "unprotected_from": rep.unprotected_from,
                    "protected_at": rep.protected_at,
                    "uninterrupted_protection": false,
                    "steps": steps,
                }),
            )
            .edge(ctx.edge_id);
            ctx.alerts.raise_in(tx, &spec, ch)?;
        }
    }
    Ok(())
}

/// True while `fingerprint` is `edge`'s registered key: a report from a key replaced, or an edge
/// deleted, by a commit before this one changes nothing.
pub(crate) fn key_holds(c: &rusqlite::Connection, edge: &str, fingerprint: &str) -> rusqlite::Result<bool> {
    c.prepare_cached("SELECT 1 FROM edges WHERE id = ?1 AND key_sha256 = ?2")?
        .exists(params![edge, fingerprint])
}

// ---------------------------------------------------------------------------------------------
// Update outcomes (core.md §9 One-off events)

/// Replaces the edge's update record with `candidate` when its `at` is later, or the record's is later
/// than `wrong_after` ([`crate::clock::Clock::wrong_after`]), and its `result_id` differs; returns the new
/// record then. Anything else has no alert effect.
pub fn reconcile_update(
    tx: &Transaction<'_>,
    edge: &str,
    candidate: UpdateRecord,
    wrong_after: Timestamp,
) -> rusqlite::Result<Option<UpdateRecord>> {
    let current: Option<UpdateRecord> = tx
        .query_row(
            "SELECT update_result_json FROM edge_status WHERE edge_id = ?1",
            [edge],
            |r| r.get::<_, Option<String>>(0),
        )
        .optional()?
        .flatten()
        .and_then(|s| serde_json::from_str(&s).ok());
    if let Some(cur) = &current {
        if cur.result_id == candidate.result_id {
            return Ok(None);
        }
        let (a, b) = (
            crate::util::parse_ts(&cur.at),
            crate::util::parse_ts(&candidate.at),
        );
        if !matches!((a, b), (Some(a), Some(b)) if b > a || a > wrong_after) {
            return Ok(None);
        }
    }
    let json = serde_json::to_string(&candidate).unwrap_or_default();
    tx.execute(
        "INSERT INTO edge_status(edge_id, update_result_json) VALUES (?1, ?2)
         ON CONFLICT(edge_id) DO UPDATE SET update_result_json = excluded.update_result_json",
        params![edge, json],
    )?;
    Ok(Some(candidate))
}

/// The update record a hello or heartbeat `update` stands for.
pub fn update_record(u: &UpdateOutcome, now: Timestamp) -> UpdateRecord {
    UpdateRecord {
        result_id: u.result_id.clone(),
        outcome: match u.outcome {
            picket_api::session::Outcome::Ok => "ok".into(),
            picket_api::session::Outcome::Failed => "failed".into(),
        },
        version: u.version.clone(),
        at: crate::util::ts(&picket_api::time::clamp_to_now(u.at, now)),
        stage: u.stage.clone(),
    }
}

/// Raises or resolves `edge_update_failed` in `tx`, the transaction that changed the edge's
/// update record (core.md §9).
pub fn update_alert_in(
    alerts: &Alerts,
    tx: &Transaction<'_>,
    edge: &str,
    rec: &UpdateRecord,
    ch: &mut Changes,
) -> rusqlite::Result<()> {
    let key = format!("edge_update_failed:{edge}");
    if rec.outcome == "failed" {
        let version = crate::util::sanitize_for_message(&rec.version, 64);
        let named = names::edge(edge);
        let message = if rec.stage.as_deref() == Some(picket_api::update::stage::INTERRUPTED) {
            format!(
                "Edge {named}: the update to {version} was interrupted twice, so {version} is blocked on this \
                 edge until core offers another release. To install it anyway, install it directly on the \
                 device"
            )
        } else {
            format!("Edge {named}: the update to {version} failed")
        };
        let spec = RaiseSpec::new(
            "edge_update_failed",
            Severity::Warning,
            key,
            message,
            json!({"edge": edge, "result_id": rec.result_id, "version": rec.version, "stage": rec.stage, "at": rec.at}),
        )
        .edge(edge);
        alerts.raise_in(tx, &spec, ch)?;
    } else {
        alerts.resolve_in(
            tx,
            &key,
            Some(&json!({"result_id": rec.result_id, "version": rec.version})),
            ch,
        )?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Firmware (edge-unifi.md §1)

/// `(target, version)` from `/usr/lib/version`'s first line: the target is the first field, the
/// version the `vX.Y.Z` field (`UCGF.ipq9574.v6.0.17.…` is `UCGF`, `6.0.17`).
pub fn parse_firmware(s: &str) -> Option<(String, Vec<u64>)> {
    let s = s.trim();
    let fields: Vec<&str> = s.split('.').collect();
    let target = fields
        .first()
        .filter(|t| !t.is_empty() && t.len() <= 32)?
        .to_string();
    for (i, f) in fields.iter().enumerate().skip(1) {
        if let Some(major) = f.strip_prefix('v').and_then(|m| m.parse::<u64>().ok()) {
            let minor = fields.get(i + 1)?.parse::<u64>().ok()?;
            let patch: String = fields
                .get(i + 2)?
                .chars()
                .take_while(char::is_ascii_digit)
                .collect();
            let patch = patch.parse::<u64>().ok()?;
            return Some((target, vec![major, minor, patch]));
        }
    }
    None
}

/// Why an edge's firmware is unsupported, or `None` when it is fine (core.md §9: below the
/// minimum for its target, a target with no minimum, or unreadable; never for a newer version).
pub fn firmware_problem(firmware: Option<&str>, mins: &[crate::settings::FirmwareMin]) -> Option<String> {
    let Some(fw) = firmware else {
        return Some("the firmware version can't be read".into());
    };
    let Some((target, version)) = parse_firmware(fw) else {
        return Some("the firmware version can't be read as a version".into());
    };
    let Some(min) = mins.iter().find(|m| m.target == target) else {
        return Some(format!("there is no minimum firmware for target {target}"));
    };
    let min_v = crate::settings::parse_firmware_version(&min.min)?;
    (version < min_v).then(|| format!("below the minimum {} for {target}", min.min))
}

async fn firmware_check(state: &AppState, edge: &crate::config::model::EdgeDef, hello: Option<&HelloInfo>) {
    let Some(h) = hello else { return };
    let mins = crate::settings::compiled_min_firmware();
    let problem = firmware_problem(h.firmware.as_deref(), &mins);
    let fw = h.firmware.clone().unwrap_or_default();
    let spec = RaiseSpec::new(
        "edge_firmware_unsupported",
        Severity::Warning,
        format!("edge_firmware_unsupported:{}", edge.id),
        format!(
            "Edge {}: UniFi OS {} is not supported",
            edge.name,
            crate::util::sanitize_for_message(&fw, 128)
        ),
        json!({"edge": edge.id, "firmware": h.firmware, "problem": problem}),
    )
    .edge(&edge.id);
    let now = state.clock.now();
    let since = problem.as_ref().map(|_| now);
    #[expect(clippy::let_underscore_must_use, reason = "best-effort alert state update")]
    let _ = state
        .alerts
        .condition_following(spec, since, Duration::ZERO, now)
        .await;
}

// ---------------------------------------------------------------------------------------------
// Session reports

/// Upserts `edge_status` fields for `edge`.
fn upsert_status(
    tx: &Transaction<'_>,
    edge: &str,
    cols: &[(&str, &dyn rusqlite::ToSql)],
) -> rusqlite::Result<()> {
    let names: Vec<&str> = cols.iter().map(|(c, _)| *c).collect();
    let marks: Vec<String> = (2..cols.len() + 2).map(|i| format!("?{i}")).collect();
    let sets: Vec<String> = names.iter().map(|c| format!("{c} = excluded.{c}")).collect();
    let sql = format!(
        "INSERT INTO edge_status(edge_id, {}) VALUES (?1, {}) ON CONFLICT(edge_id) DO UPDATE SET {}",
        names.join(", "),
        marks.join(", "),
        sets.join(", ")
    );
    let mut params: Vec<&dyn rusqlite::ToSql> = vec![&edge];
    params.extend(cols.iter().map(|(_, v)| *v));
    tx.execute(&sql, params.as_slice())?;
    Ok(())
}

/// Replaces the normalized positive external health rows for `edge`.
fn replace_external_health(
    tx: &Transaction<'_>,
    edge: &str,
    entries: &[picket_api::session::ExternalHealthEntry],
) -> rusqlite::Result<()> {
    tx.execute("DELETE FROM edge_external_health WHERE edge_id = ?1", [edge])?;
    if entries.is_empty() {
        return Ok(());
    }
    let mut st = tx.prepare_cached(
        "INSERT INTO edge_external_health
         (edge_id, name, status, version, summary, checked_at_unix, max_age_secs)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
    )?;
    for entry in entries {
        let checked_at = i64::try_from(entry.checked_at_unix).unwrap_or(i64::MAX);
        let max_age = entry.max_age_secs.map(|v| i64::try_from(v).unwrap_or(i64::MAX));
        st.execute(params![
            edge,
            entry.name,
            entry.status.as_str(),
            entry.version,
            entry.summary,
            checked_at,
            max_age,
        ])?;
    }
    Ok(())
}

/// Cuts `list` to [`MAX_CONDITIONS`] and returns the kinds it cut from. Every kind keeps up to the
/// same number of entries, the largest with which all fit, so one with many never hides another.
pub fn cut_conditions(list: &mut Vec<Condition>) -> BTreeSet<String> {
    let mut cut = BTreeSet::new();
    if list.len() <= MAX_CONDITIONS {
        return cut;
    }
    let mut of_kind: BTreeMap<String, usize> = BTreeMap::new();
    for c in list.iter() {
        *of_kind.entry(c.kind.clone()).or_default() += 1;
    }
    let fits = |share: &usize| of_kind.values().map(|n| n.min(share)).sum::<usize>() <= MAX_CONDITIONS;
    let share = (0..=MAX_CONDITIONS).rev().find(fits).unwrap_or(0);
    let mut kept: BTreeMap<String, usize> = BTreeMap::new();
    list.retain(|c| {
        let n = kept.entry(c.kind.clone()).or_default();
        *n += 1;
        if *n > share {
            cut.insert(c.kind.clone());
        }
        *n <= share
    });
    cut
}

fn warn_cut(edge: &str, cut: &BTreeSet<String>) {
    if !cut.is_empty() {
        tracing::warn!(edge, kinds = ?cut, "an edge reports more than {MAX_CONDITIONS} conditions; some of these kinds are left out");
    }
}

/// Puts each condition's `since` on core's clock: `now` less how long it has held, as the edge
/// measures it against the report's own time (`sent`). The edge's wall clock may be far off
/// before it synchronises (#1410); only the span between its two readings counts, so an edge
/// clock behind core's can't make a condition look old enough to skip its delay. A `since`
/// after `sent` reads as now; none reads earlier than the epoch.
///
/// A condition the session's last report (`held`) carried keeps the `since` core gave it then:
/// dated afresh, it would move by the report's transit time each time, and its open alert with
/// it.
fn rebase_conditions(list: &mut [Condition], sent: Timestamp, now: Timestamp, held: &[Condition]) {
    for c in list.iter_mut() {
        if let Some(p) = held.iter().find(|p| p.kind == c.kind && p.key == c.key) {
            c.since = p.since;
            continue;
        }
        let span = sent.duration_since(c.since).max(jiff::SignedDuration::ZERO);
        c.since = now
            .checked_sub(span)
            .unwrap_or(Timestamp::UNIX_EPOCH)
            .max(Timestamp::UNIX_EPOCH);
    }
}

/// What a stored report changed that needs work outside the transaction.
#[derive(Default)]
struct Effects {
    update: Option<UpdateRecord>,
    rerender: bool,
    /// Revokes the edge acknowledged in this report.
    acked: crate::edges::requests::Acked,
    /// Grants the edge reported made or refused (A-26).
    grants: bool,
    lags: BTreeMap<String, f64>,
    new_boot: bool,
    recent_boots: i64,
    windows_closed: bool,
}

/// The reasons in `have`.
fn activation_reasons(have: &mut Have) -> impl Iterator<Item = &mut Reason> {
    have.activation.iter_mut().flat_map(|a| {
        let failed = a.failure.iter_mut().map(|f| &mut f.reason);
        failed.chain(a.not_loaded.iter_mut().map(|p| &mut p.reason))
    })
}

/// Writes the names of the resources into the reasons an edge reports: from here on they are text. Returns
/// the reason of its failed activation as the edge gave it.
async fn name_reasons(
    state: &SharedState,
    conditions: &mut Vec<Condition>,
    have: &mut Have,
) -> Option<Reason> {
    let write = |c: Option<&rusqlite::Connection>, conditions: &mut [Condition], have: &mut Have| {
        activation_reasons(have).for_each(|r| *r = names::reason(c, r).into());
        for d in conditions.iter_mut().filter_map(|c| c.detail.as_mut()) {
            // The alert's details have the condition's. Its reason is text when they are built again.
            let said = reason_of(d);
            names::reasons_in(c, d);
            names::note_resources(d, said.as_ref());
        }
    };
    let failure = have.activation.as_ref().and_then(|a| a.failure.as_ref());
    let failure = failure.map(|f| f.reason.clone());
    let in_conditions = conditions
        .iter()
        .any(|c| c.detail.as_ref().and_then(reason_of).is_some());
    if in_conditions || activation_reasons(have).any(|r| r.resources().next().is_some()) {
        let (mut cs, mut h) = (conditions.clone(), have.clone());
        let named = state.db.read(move |c| {
            write(Some(c), &mut cs, &mut h);
            Ok::<_, CoreError>((cs, h))
        });
        match named.await {
            Ok(named) => {
                (*conditions, *have) = named;
                return failure;
            }
            Err(e) => tracing::warn!("reading the names for an edge's reasons: {e}"),
        }
    }
    write(None, conditions, have);
    failure
}

/// Processes a `hello` from session `sid`. Returns false when the session is no longer the
/// edge's (replaced, or its key no longer registered).
pub async fn on_hello(
    state: &SharedState,
    edge: &Registered,
    sid: u64,
    addr: SocketAddr,
    mut hello: Hello,
) -> CoreResult<bool> {
    let now = state.clock.now();
    let now_s = crate::util::ts(&now);
    let cut = cut_conditions(&mut hello.conditions);
    warn_cut(&edge.id, &cut);
    // A new session: what the last one reported may have cleared since.
    rebase_conditions(&mut hello.conditions, hello.ts, now, &[]);
    hello
        .external_health
        .truncate(picket_api::session::MAX_EXTERNAL_HEALTH);
    // A hello's interface report replaces the last one; a hello without one (the edge hasn't
    // read its tables yet) clears it, so nothing from an earlier boot reads as current.
    let interfaces = take_interfaces(&mut hello.interfaces, now);
    let prev = state.edges.hub.live(&edge.id);
    let info = HelloInfo::from_hello(
        &hello,
        prev.hello.as_ref(),
        &now_s,
        Some(crate::net::canonical_addr(addr).to_string()),
    );
    let running_changed = prev.hello_key.as_ref() != Some(&edge.fingerprint)
        || prev.hello.as_ref().is_none_or(|p| {
            p.edge_version != info.edge_version
                || p.arch != info.arch
                || p.lookup_modules != info.lookup_modules
        });
    name_reasons(state, &mut hello.conditions, &mut hello.have).await;
    let specs = condition_alerts(state, &edge.id, &hello.conditions, &hello.have);
    let hub = state.edges.hub.clone();
    let alerts = state.alerts.clone();
    let coalesced = state.events.coalesced().clone();
    let (edge_id, edge_name, fp) = (
        edge.id.clone(),
        // A session outlives a rename: the name it began with is only the fallback.
        hub.name_of(&edge.id).unwrap_or_else(|| edge.name.clone()),
        edge.fingerprint.clone(),
    );
    let (h, inf) = (hello.clone(), info.clone());
    let clock = state.clock.clone();
    let window_start =
        crate::util::ts(&(now - jiff::SignedDuration::try_from(CRASH_LOOP_WINDOW).unwrap_or_default()));
    let out = state
        .db
        .write(move |c| {
            if !hub.is_current(&edge_id, sid) {
                return Ok::<_, CoreError>(None);
            }
            let tx = c.transaction()?;
            if !key_holds(&tx, &edge_id, &fp)? {
                return Ok(None);
            }
            let mut fx = Effects::default();
            let known: Option<Option<String>> = tx
                .query_row(
                    "SELECT edge_version FROM edge_boots WHERE edge_id = ?1 AND boot = ?2",
                    params![edge_id, h.boot],
                    |r| r.get(0),
                )
                .optional()?;
            fx.new_boot = !matches!(known, Some(Some(_)));
            // The hello's boot is current (a boot first seen in spooled records may have been
            // registered as superseded); every other boot is superseded now.
            tx.execute(
                "INSERT INTO edge_boots(edge_id, boot, edge_version, first_seen) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(edge_id, boot) DO UPDATE SET edge_version = excluded.edge_version, superseded_at = NULL",
                params![edge_id, h.boot, h.edge_version, now_s],
            )?;
            tx.execute(
                "UPDATE edge_boots SET superseded_at = ?3 WHERE edge_id = ?1 AND boot <> ?2 AND superseded_at IS NULL",
                params![edge_id, h.boot, now_s],
            )?;
            fx.windows_closed =
                crate::logs::transition_check::close_other_boots_in(&tx, &edge_id, &h.boot, &now_s)? > 0;
            fx.recent_boots = tx.query_row(
                "SELECT count(*) FROM edge_boots WHERE edge_id = ?1 AND edge_version IS NOT NULL AND first_seen >= ?2
                   AND first_seen <= ?3",
                params![edge_id, window_start, crate::clock::latest_ts(&now_s)],
                |r| r.get(0),
            )?;
            // Only the persisted copy carries this key. It comes from the authenticated
            // registration checked in this transaction, never from the reported payload.
            let mut stored = serde_json::to_value(&inf).map_err(anyhow::Error::from)?;
            stored["reported_key"] = serde_json::Value::String(fp.clone());
            let hello_json = stored.to_string();
            let conditions = serde_json::to_string(&h.conditions).unwrap_or_default();
            let applied_json = serde_json::to_string(&h.applied).unwrap_or_default();
            let interfaces_json = interfaces.as_deref().and_then(|r| serde_json::to_string(r).ok());
            upsert_status(
                &tx,
                &edge_id,
                &[
                    ("last_seen", &now_s),
                    ("hello_json", &hello_json),
                    ("edge_version", &h.edge_version),
                    ("conditions_json", &conditions),
                    ("applied_json", &applied_json),
                    ("interfaces_json", &interfaces_json),
                ],
            )?;
            replace_external_health(&tx, &edge_id, &h.external_health)?;
            if let Some(u) = &h.update {
                fx.update = reconcile_update(&tx, &edge_id, update_record(u, now), clock.wrong_after())?;
            }
            // Apply alert updates atomically in this transaction.
            let mut ch = Changes::default();
            // Not `now`: what is acknowledged may have been committed while this write waited.
            let acked_at = clock.now_ts();
            fx.acked = crate::edges::requests::ack_revoke_list(&tx, &edge_id, h.applied.revoked_allows.as_deref(), &acked_at)?;
            fx.grants = crate::edges::grants::ack(
                &tx,
                &alerts,
                &edge_id,
                &edge_name,
                &h.applied.grants,
                &acked_at,
                &mut ch,
            )?;
            fx.rerender = fx.acked.changed || fx.grants;
            fx.rerender |= crate::unifi::store::ack_writes(&tx, &edge_id, &h.applied.controller_writes, &acked_at)?;
            // A rule Picket created changed (#729): the edge's NAT requests follow.
            fx.rerender |=
                crate::unifi::nat::note_rules(&tx, &edge_id, &h.applied.controller_nat_rules, &now_s)?;
            crate::unifi::store::applied(&tx, &edge_id, h.have.assignment.as_ref(), &now_s)?;
            // The edge's secrets key, reported over this authenticated session: a new one has
            // its envelope sealed to it (decision record 0131).
            fx.rerender |= enroll_key(&tx, &edge_id, h.have.secrets_key.as_ref(), &now_s)?;
            crate::edges::publish::end_pins(&tx, &edge_id, &h.have, &now_s)?;
            fx.lags = converge(&tx, &edge_id, None, &h.have, now)?;
            if let Some(u) = &fx.update {
                update_alert_in(&alerts, &tx, &edge_id, u, &mut ch)?;
            }
            let alert_ctx = AlertApply {
                alerts: &alerts,
                edge_id: &edge_id,
                edge_name: &edge_name,
                now,
            };
            let retain_keys = nat_retain_keys_in(&tx, &edge_id, &h.applied, true)?;
            apply_snapshot_in(&alert_ctx, &tx, &specs, &h.conditions, &cut, &retain_keys, &mut ch)?;
            apply_nat_alerts_in(&alert_ctx, &tx, &h.applied, &mut ch)?;
            alerts.resolve_in(
                &tx,
                &format!("edge_offline:{edge_id}"),
                Some(&json!({"by": "hello"})),
                &mut ch,
            )?;
            // A restart drops a pending revert, which lives in the edge's memory (#153 §3.7).
            crate::logs::ingest::resolve_recovery_in(
                &alerts,
                &tx,
                &edge_id,
                |raised_in| raised_in != h.boot,
                &json!({"by": "new_boot", "boot": h.boot}),
                &mut ch,
            )?;
            // core.md §9 edge_crash_loop: more than 3 starts since the last session, or more
            // than 3 new boots in 10 min.
            if h.starts as i64 > CRASH_LOOP_BOOTS || (fx.new_boot && fx.recent_boots > CRASH_LOOP_BOOTS) {
                let spec = RaiseSpec::new(
                    "edge_crash_loop",
                    Severity::Critical,
                    format!("edge_crash_loop:{edge_id}"),
                    format!("Edge {edge_name} keeps restarting"),
                    json!({"edge": edge_id, "starts": h.starts, "boots_in_10_min": fx.recent_boots}),
                )
                .edge(&edge_id);
                alerts.raise_in(&tx, &spec, &mut ch)?;
            }
            tx.commit()?;
            alerts.committed(&ch);
            revoke_acked_event(&coalesced, &edge_id, fx.acked);
            if fx.grants {
                coalesced.temp_allow(&edge_id, crate::web::events::AllowChange::Granted);
            }
            let update = fx.update.clone();
            hub.update_live(&edge_id, move |l| {
                l.hello = Some(inf);
                l.hello_key = Some(fp);
                l.last_seen = Some(now);
                l.last_seen_mono = Some(tokio::time::Instant::now());
                l.conditions = h.conditions.clone();
                l.external_health = h.external_health.clone();
                l.applied = h.applied.clone();
                l.stored_controller_nat = h.applied.controller_nat.clone();
                l.have = h.have.clone();
                l.interfaces = interfaces;
                l.interfaces_unsaved = false;
                if update.is_some() {
                    l.update = update;
                }
            });
            Ok(Some((fx, ch)))
        })
        .await?;
    let Some((fx, ch)) = out else {
        return Ok(false);
    };
    state.alerts.announce(ch);
    if fx.windows_closed {
        state.analysis.wake([]);
    }
    if running_changed || fx.rerender {
        state.edges.publisher.trigger(Some(&edge.id));
    }
    if let Ok(m) = state.config.model_of(crate::config::EntityKind::Edge).await
        && let Some(def) = m.edges.get(&edge.id)
    {
        firmware_check(state, def, Some(&info)).await;
    }
    store_lags(state, &edge.id, &fx.lags).await;
    crate::lanca::rotation::note_cert_roots(state, &edge.id, sid, &hello.cert_roots, true);
    edge_status_event(state, &edge.id, "hello");
    Ok(true)
}

/// An `edge_status` UI event (api.md §7; `web::events::EdgeStatusEvent`).
pub fn edge_status_event(state: &SharedState, edge: &str, event: &str) {
    let ev = crate::web::events::EdgeStatusEvent {
        edge: edge.to_string(),
        event: event.to_string(),
    };
    if let Ok(data) = serde_json::to_value(ev) {
        state.events.send("edge_status", data);
    }
}

/// Notes a `temp_allow` UI event for revokes an edge acknowledged (api.md §7; coalesced). On the
/// writer, right after the commit that stored them (`web::events` module docs).
fn revoke_acked_event(
    coalesced: &crate::web::events::Coalesced,
    edge: &str,
    acked: crate::edges::requests::Acked,
) {
    if acked.allows > 0 {
        coalesced.temp_allow(
            edge,
            crate::web::events::AllowChange::RevokeAcked(acked.allows as u64),
        );
    }
}

/// Takes the interface report out of a hello or heartbeat (#125), its `since` clamped to core's
/// clock: it is kept on its own (`EdgeLive::interfaces`), never with the message it came in.
fn take_interfaces(
    from: &mut Option<picket_api::session::InterfaceReport>,
    now: Timestamp,
) -> Option<Arc<picket_api::session::InterfaceReport>> {
    from.take().map(|mut r| {
        crate::edges::interfaces::clamp(&mut r, now);
        Arc::new(r)
    })
}

/// Whether `hb` names a redirect target that `last` didn't.
fn names_new_target(last: Option<&Heartbeat>, hb: &Heartbeat) -> bool {
    let targets = |hb: &Heartbeat| -> BTreeSet<(String, SocketAddr)> {
        hb.unifi_networks
            .iter()
            .flat_map(|n| n.families.iter().map(move |f| (n.network.clone(), f.target)))
            .filter_map(|(n, t)| Some((n, t?)))
            .collect()
    };
    !targets(hb).is_subset(&last.map(targets).unwrap_or_default())
}

/// Whether `hb` reports a NAT state change (ignoring pass timestamps) relative to `prev`.
fn nat_state_changed(prev: &super::hub::EdgeLive, hb: &Heartbeat) -> bool {
    picket_api::unifi_nat::nat_results_changed(&prev.stored_controller_nat, &hb.applied.controller_nat)
        || picket_api::unifi_nat::nat_rules_changed(
            &prev.applied.controller_nat_rules,
            &hb.applied.controller_nat_rules,
        )
}

/// Whether two controller write results agree on every meaningful field (ignoring `at`).
fn write_result_same(a: &picket_api::unifi::WriteResult, b: &picket_api::unifi::WriteResult) -> bool {
    let picket_api::unifi::WriteResult {
        state: a_state,
        error: a_error,
        created: a_created,
        at: _,
    } = a;
    let picket_api::unifi::WriteResult {
        state: b_state,
        error: b_error,
        created: b_created,
        at: _,
    } = b;
    a_state == b_state && a_error == b_error && a_created == b_created
}

/// Whether `hb` reports any newly reported or meaningfully changed UniFi controller write result
/// relative to `last` (ignoring pruned write IDs and timestamp-only changes).
fn controller_writes_changed(last: Option<&Heartbeat>, hb: &Heartbeat) -> bool {
    match last {
        Some(prev) => hb.applied.controller_writes.iter().any(|(id, cur)| {
            prev.applied
                .controller_writes
                .get(id)
                .is_none_or(|old| !write_result_same(old, cur))
        }),
        None => !hb.applied.controller_writes.is_empty(),
    }
}

/// Whether `hb` reports a different active UniFi assignment than `last`.
fn assignment_changed(last: Option<&Heartbeat>, hb: &Heartbeat) -> bool {
    match last {
        Some(prev) => prev.have.assignment != hb.have.assignment,
        None => hb.have.assignment.is_some(),
    }
}

/// Whether `hb` reports a different Guard status than `last`.
fn guard_changed(last: Option<&Heartbeat>, hb: &Heartbeat) -> bool {
    match last {
        Some(prev) => prev.guard != hb.guard,
        None => hb.guard.is_some(),
    }
}

/// Outcome of processing a heartbeat from an edge session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeartbeatOutcome {
    /// False when the session is no longer the edge's (replaced, or its key no longer registered).
    pub accepted: bool,
    /// True when this heartbeat committed to SQLite (alerts and applied state persisted).
    pub stored: bool,
}

/// Processes a heartbeat from session `sid`, whose hello reported `boot`.
pub async fn on_heartbeat(
    state: &SharedState,
    edge: &Registered,
    sid: u64,
    boot: &str,
    mut hb: Heartbeat,
) -> CoreResult<HeartbeatOutcome> {
    // The storage interval runs from arrival, however long the writer takes.
    let arrived = tokio::time::Instant::now();
    if hb.boot != boot {
        tracing::warn!(edge = %edge.id, "a heartbeat with another boot than its session's hello; ignored");
        return Ok(HeartbeatOutcome {
            accepted: true,
            stored: false,
        });
    }
    let now = state.clock.now();
    let now_s = crate::util::ts(&now);
    let hub = state.edges.hub.clone();
    // The live copy holds what this session reported last (its hello or a heartbeat).
    let prev = hub.live(&edge.id);
    let cut = cut_conditions(&mut hb.conditions);
    warn_cut(&edge.id, &cut);
    rebase_conditions(&mut hb.conditions, hb.ts, now, &prev.conditions);
    let failing_since = hb.have.activation.as_ref().and_then(|a| {
        // By the edge's own clock, as the conditions.
        let span = hb.ts.duration_since(a.failure.as_ref()?.since);
        Some(now.checked_sub(span).unwrap_or(now))
    });
    // After the rebase, which reads the edge's own time.
    hb.ts = picket_api::time::clamp_to_now(hb.ts, now);
    hb.external_health
        .truncate(picket_api::session::MAX_EXTERNAL_HEALTH);
    let has_conflict = hb
        .conditions
        .iter()
        .any(|c| c.kind == crate::unifi::CONFLICT_CONDITION);
    // The interface report, when this heartbeat carries one, is merged into its own field: the
    // heartbeat replaces the last one whole, and most say nothing about interfaces.
    let interfaces = take_interfaces(&mut hb.interfaces, now);
    let said = name_reasons(state, &mut hb.conditions, &mut hb.have).await;
    let hb = Arc::new(hb);
    let prev_hb = prev.heartbeat.as_deref();
    let early = super::hub::HeartbeatEarly {
        new_target: names_new_target(prev_hb, &hb),
        controller_changed: nat_state_changed(&prev, &hb) || controller_writes_changed(prev_hb, &hb),
        assignment_changed: assignment_changed(prev_hb, &hb),
        guard_changed: guard_changed(prev_hb, &hb),
    };
    if !hub.heartbeat_due(&edge.id, arrived, early) {
        // README §2, Bounded: sooner than the interval after the last stored one, a heartbeat
        // only updates the live copy; the next one after the interval is stored (its running
        // totals cover this one's time, api.md §3).
        if !hub.is_current(&edge.id, sid) || !hub.pins(&edge.id, &edge.fingerprint) {
            return Ok(HeartbeatOutcome {
                accepted: false,
                stored: false,
            });
        }
        hub.update_live(&edge.id, |l| {
            if let Some(hello) = &mut l.hello {
                hello.blocked_release.clone_from(&hb.blocked_release);
            }
            l.heartbeat = Some(hb.clone());
            l.heartbeat_at = Some(now);
            l.last_seen = Some(now);
            l.last_seen_mono = Some(tokio::time::Instant::now());
            l.conditions = hb.conditions.clone();
            l.external_health = hb.external_health.clone();
            l.applied = hb.applied.clone();
            l.have = hb.have.clone();
            l.versions = hb.versions.clone();
            if let Some(r) = &interfaces {
                l.interfaces = Some(r.clone());
                l.interfaces_unsaved = true;
            }
        });
        crate::lanca::rotation::note_cert_roots(state, &edge.id, sid, &hb.cert_roots, false);
        if has_conflict {
            crate::unifi::conflict_refresh(
                state,
                &edge.id,
                sid,
                &edge.fingerprint,
                &prev.conditions,
                &hb.conditions,
            )
            .await;
        }
        return Ok(HeartbeatOutcome {
            accepted: true,
            stored: false,
        });
    }
    // What to save with this heartbeat: its own report, else one an unstored heartbeat brought.
    let save = interfaces
        .clone()
        .or_else(|| prev.interfaces_unsaved.then(|| prev.interfaces.clone()).flatten());
    let (hub2, lost) = (hub.clone(), interfaces.clone());
    let specs = condition_alerts(state, &edge.id, &hb.conditions, &hb.have);
    let spike = spike_decision(state, &edge.id, prev.heartbeat.as_deref(), &hb);
    let activation_delay = state
        .settings()
        .alerts
        .threshold(crate::alerts::delayed::EDGE_ACTIVATION_FAILED);
    let alerts = state.alerts.clone();
    let coalesced = state.events.coalesced().clone();
    let fw_ack_late = state.edges.fw_ack_late.clone();
    let (edge_id, edge_name, fp) = (
        edge.id.clone(),
        // A session outlives a rename: the name it began with is only the fallback.
        hub.name_of(&edge.id).unwrap_or_else(|| edge.name.clone()),
        edge.fingerprint.clone(),
    );
    let hb2 = hb.clone();
    let clock = state.clock.clone();
    let out = state
        .db
        .write(move |c| {
            if !hub.is_current(&edge_id, sid) {
                return Ok::<_, CoreError>(None);
            }
            let tx = c.transaction()?;
            if !key_holds(&tx, &edge_id, &fp)? {
                return Ok(None);
            }
            let mut fx = Effects::default();
            let stored: Option<Option<String>> = tx
                .query_row(
                    "SELECT versions_json FROM edge_status WHERE edge_id = ?1",
                    [&edge_id],
                    |r| r.get(0),
                )
                .optional()?;
            let versions = hb2.versions.as_ref().and_then(|v| serde_json::to_string(v).ok());
            let conditions = serde_json::to_string(&hb2.conditions).unwrap_or_default();
            let heartbeat = serde_json::to_string(&*hb2).unwrap_or_default();
            let applied_json = serde_json::to_string(&hb2.applied).unwrap_or_default();
            let interfaces_json = save.as_deref().and_then(|r| serde_json::to_string(r).ok());
            let dns_endpoints_json = serde_json::to_string(&hb2.dns_endpoints).ok();
            let guard_state = hb2.guard.as_ref().map(|g| g.state.as_str().to_owned());
            let guard_installed = hb2.guard.as_ref().and_then(|g| g.installed).map(i64::from);
            let guard_mode = hb2.guard.as_ref().and_then(|g| g.mode.clone());
            let guard_version = hb2.guard.as_ref().and_then(|g| g.version.clone());
            let guard_checked_at = hb2.guard.as_ref().and_then(|g| g.checked_at.clone());
            let guard_repair_count = hb2
                .guard
                .as_ref()
                .and_then(|g| g.repair_count)
                .and_then(|n| i64::try_from(n).ok());
            let guard_last_repair_at = hb2.guard.as_ref().and_then(|g| g.last_repair_at.clone());
            let guard_summary = hb2.guard.as_ref().and_then(|g| g.summary.clone());
            let guard_repaired_issues_json = hb2
                .guard
                .as_ref()
                .filter(|g| !g.repaired_issues.is_empty())
                .and_then(|g| serde_json::to_string(&g.repaired_issues).ok());
            let guard_failures_json = hb2
                .guard
                .as_ref()
                .filter(|g| !g.failures.is_empty())
                .and_then(|g| serde_json::to_string(&g.failures).ok());
            let mut cols: Vec<(&str, &dyn rusqlite::ToSql)> = vec![
                ("last_seen", &now_s),
                ("versions_json", &versions),
                ("conditions_json", &conditions),
                ("heartbeat_json", &heartbeat),
                ("heartbeat_at", &now_s),
                ("applied_json", &applied_json),
                ("dns_endpoints_json", &dns_endpoints_json),
            ];
            if hb2.guard.is_some() {
                cols.push(("guard_state", &guard_state));
                cols.push(("guard_installed", &guard_installed));
                cols.push(("guard_mode", &guard_mode));
                cols.push(("guard_version", &guard_version));
                cols.push(("guard_checked_at", &guard_checked_at));
                cols.push(("guard_repair_count", &guard_repair_count));
                cols.push(("guard_last_repair_at", &guard_last_repair_at));
                cols.push(("guard_summary", &guard_summary));
                cols.push(("guard_repaired_issues_json", &guard_repaired_issues_json));
                cols.push(("guard_failures_json", &guard_failures_json));
            }
            if interfaces_json.is_some() {
                cols.push(("interfaces_json", &interfaces_json));
            }
            // Apply alert updates atomically in this transaction.
            let mut ch = Changes::default();
            crate::edges::sensor::raise_skipped_in(&alerts, &tx, &edge_id, &edge_name, &hb2, &mut ch)?;
            upsert_status(&tx, &edge_id, &cols)?;
            replace_external_health(&tx, &edge_id, &hb2.external_health)?;
            if let Some(Some(old)) = stored
                && versions.as_deref().is_some_and(|v| v != old)
            {
                tx.execute(
                    "UPDATE edge_status SET previous_versions_json = ?2 WHERE edge_id = ?1",
                    params![edge_id, old],
                )?;
            }
            if let Some(u) = &hb2.update {
                fx.update = reconcile_update(&tx, &edge_id, update_record(u, now), clock.wrong_after())?;
            }
            // Not `now`: what is acknowledged may have been committed while this write waited.
            let acked_at = clock.now_ts();
            fx.acked = crate::edges::requests::ack_revoke_list(
                &tx,
                &edge_id,
                hb2.applied.revoked_allows.as_deref(),
                &acked_at,
            )?;
            fx.grants = crate::edges::grants::ack(
                &tx,
                &alerts,
                &edge_id,
                &edge_name,
                &hb2.applied.grants,
                &acked_at,
                &mut ch,
            )?;
            fx.rerender = fx.acked.changed || fx.grants;
            fx.rerender |=
                crate::unifi::store::ack_writes(&tx, &edge_id, &hb2.applied.controller_writes, &acked_at)?;
            let rules =
                crate::unifi::nat::note_rules(&tx, &edge_id, &hb2.applied.controller_nat_rules, &now_s)?;
            // A redirect target or a rule Picket created changed (#729): the edge's NAT requests
            // follow.
            fx.rerender |=
                crate::unifi::nat::note_targets(&tx, &edge_id, &hb2.unifi_networks, &now_s)? || rules;
            crate::unifi::store::applied(&tx, &edge_id, hb2.have.assignment.as_ref(), &now_s)?;
            fx.rerender |= enroll_key(&tx, &edge_id, hb2.have.secrets_key.as_ref(), &now_s)?;
            crate::edges::publish::end_pins(&tx, &edge_id, &hb2.have, &now_s)?;
            fx.lags = converge(&tx, &edge_id, hb2.versions.as_ref(), &hb2.have, now)?;
            if let Some(u) = &fx.update {
                update_alert_in(&alerts, &tx, &edge_id, u, &mut ch)?;
            }
            let alert_ctx = AlertApply {
                alerts: &alerts,
                edge_id: &edge_id,
                edge_name: &edge_name,
                now,
            };
            let retain_keys = nat_retain_keys_in(&tx, &edge_id, &hb2.applied, false)?;
            apply_snapshot_in(
                &alert_ctx,
                &tx,
                &specs,
                &hb2.conditions,
                &cut,
                &retain_keys,
                &mut ch,
            )?;
            apply_nat_alerts_in(&alert_ctx, &tx, &hb2.applied, &mut ch)?;
            if let Some(guard) = &hb2.guard {
                let guard_key = format!("guard_missing:{edge_id}");
                if guard.state == picket_api::session::GuardState::NotInstalled {
                    let spec = RaiseSpec::new(
                        "guard_missing",
                        Severity::Warning,
                        guard_key,
                        format!("Picket Guard is not installed on {edge_name}"),
                        json!({ "edge": edge_id, "state": guard.state.as_str() }),
                    )
                    .edge(&edge_id);
                    alerts.condition_in(&tx, &spec, Some(now), Duration::ZERO, now, &mut ch)?;
                } else if guard.installed == Some(true) {
                    alerts.resolve_in(
                        &tx,
                        &guard_key,
                        Some(&json!({ "state": guard.state.as_str(), "installed": true })),
                        &mut ch,
                    )?;
                }
            }
            alerts.resolve_in(
                &tx,
                &format!("edge_offline:{edge_id}"),
                Some(&json!({"by": "heartbeat"})),
                &mut ch,
            )?;
            let failing = activation_alert(&alert_ctx, &tx, &hb2, said.as_ref())?;
            if let Some(v) = &hb2.versions {
                resolve_activations_in(&alerts, &tx, &edge_id, &hb2, v, failing.as_ref(), &mut ch)?;
            }
            // Its delay counts from the first failure. An open one is brought up to date.
            if let Some(spec) = &failing
                && alerts.condition_in(&tx, spec, failing_since, activation_delay, now, &mut ch)?
            {
                alerts.refresh_open_in(&tx, spec, &mut ch)?;
            }
            if let Some((spec, since, threshold)) = &spike {
                alerts.condition_in(&tx, spec, *since, *threshold, now, &mut ch)?;
            }
            let mono = clock.instant();
            let mut late_since_now = None;
            let (fw_late_next, fw_late_fx) =
                fw_ack_late.stage(&edge_id, &hb2.boot, hb2.metrics.fw_ack_late, mono);
            match fw_late_fx {
                FwAckLateEffect::Active {
                    observed,
                    reports,
                    window_s,
                } => {
                    let spec = fw_ack_late_spec(&edge_id, &edge_name, observed, reports, window_s);
                    let was_open = crate::alerts::Alerts::is_open_in(&tx, &spec.dedupe_key)?;
                    if alerts.condition_in(&tx, &spec, Some(now), Duration::ZERO, now, &mut ch)? {
                        late_since_now = (!was_open).then_some((observed, window_s));
                        alerts.refresh_open_in(&tx, &spec, &mut ch)?;
                    }
                }
                FwAckLateEffect::Resolve => {
                    alerts.resolve_in(
                        &tx,
                        &fw_ack_late_key(&edge_id),
                        Some(&json!({
                            "cleared": crate::util::ts(&now),
                            "recovery_window_s": FW_ACK_LATE_RECOVERY.as_secs(),
                        })),
                        &mut ch,
                    )?;
                }
                FwAckLateEffect::None => {}
            }
            tx.commit()?;
            fw_ack_late.commit(&edge_id, fw_late_next);
            if let Some((late, window_s)) = late_since_now {
                tracing::warn!(edge = %edge_id, late, window_s, "firewall confirmations came late: answers left before the helper confirmed their addresses");
            }
            alerts.committed(&ch);
            revoke_acked_event(&coalesced, &edge_id, fx.acked);
            if fx.grants {
                coalesced.temp_allow(&edge_id, crate::web::events::AllowChange::Granted);
            }
            let update = fx.update.clone();
            hub.update_live(&edge_id, move |l| {
                if let Some(hello) = &mut l.hello {
                    hello.blocked_release.clone_from(&hb2.blocked_release);
                }
                l.heartbeat = Some(hb2.clone());
                l.heartbeat_at = Some(now);
                l.stored_heartbeat_at = Some(now);
                l.last_seen = Some(now);
                l.last_seen_mono = Some(tokio::time::Instant::now());
                l.conditions = hb2.conditions.clone();
                l.external_health = hb2.external_health.clone();
                l.applied = hb2.applied.clone();
                l.stored_controller_nat = hb2.applied.controller_nat.clone();
                l.have = hb2.have.clone();
                l.versions = hb2.versions.clone();
                if let Some(r) = &interfaces {
                    l.interfaces = Some(r.clone());
                    l.interfaces_unsaved = false;
                } else if let (Some(saved), Some(cur)) = (&save, &l.interfaces)
                    && Arc::ptr_eq(saved, cur)
                {
                    l.interfaces_unsaved = false;
                }
                if update.is_some() {
                    l.update = update;
                }
            });
            hub.heartbeat_stored(&edge_id, arrived, early);
            Ok(Some((fx, ch)))
        })
        .await;
    let out = match out {
        Ok(out) => out,
        Err(e) => {
            // The heartbeat is lost with the failed write; its interface report isn't (the
            // edge sends the next one only on a change): the live copy takes it, to be saved
            // with the next stored heartbeat.
            if let Some(r) = lost
                && hub2.is_current(&edge.id, sid)
                && hub2.pins(&edge.id, &edge.fingerprint)
            {
                hub2.update_live(&edge.id, |l| {
                    l.interfaces = Some(r);
                    l.interfaces_unsaved = true;
                });
            }
            return Err(e);
        }
    };
    let Some((fx, ch)) = out else {
        return Ok(HeartbeatOutcome {
            accepted: false,
            stored: false,
        });
    };
    state.alerts.announce(ch);
    if fx.windows_closed {
        state.analysis.wake([]);
    }
    if fx.rerender {
        state.edges.publisher.trigger(Some(&edge.id));
    }
    // Metrics: stored as received (core.md §10).
    let ts_ms = hb.ts.as_millisecond();
    match crate::metrics::store::store_heartbeat(&state.metrics_db, &state.metrics, &edge.id, ts_ms, &hb)
        .await
    {
        Ok(0) => {}
        Ok(n) => {
            tracing::warn!(edge = %edge.id, dropped = n, "heartbeat values over the edge's series share were dropped")
        }
        Err(e) => tracing::warn!(edge = %edge.id, error = %e, "cannot store heartbeat metrics"),
    }
    store_lags(state, &edge.id, &fx.lags).await;
    fw_drift_gauges(state, &edge.id, &hb.conditions).await;
    crate::lanca::rotation::note_cert_roots(state, &edge.id, sid, &hb.cert_roots, false);
    if has_conflict {
        crate::unifi::conflict_refresh(
            state,
            &edge.id,
            sid,
            &edge.fingerprint,
            &prev.conditions,
            &hb.conditions,
        )
        .await;
    }
    edge_status_event(state, &edge.id, "heartbeat");
    Ok(HeartbeatOutcome {
        accepted: true,
        stored: true,
    })
}

/// Stores the secrets key an edge reports (`have.secrets_key`) when it is new: the public half
/// core seals the edge's envelopes to. Called in the status transaction, after the session's key
/// was checked, so only the edge itself can enrol a key. A report whose public key doesn't give
/// its id is ignored; none at all leaves the stored key (an edge that lost its key reports
/// `secrets_unavailable` and a new one). True when the stored key changed.
pub fn enroll_key(
    tx: &Transaction<'_>,
    edge: &str,
    reported: Option<&picket_api::session::EdgeSecretsKey>,
    now: &str,
) -> rusqlite::Result<bool> {
    let Some(k) = reported else { return Ok(false) };
    if picket_api::envelope::reported_public(k).is_none() {
        tracing::warn!(
            edge,
            "an edge reported a secrets key that doesn't check out; ignored"
        );
        return Ok(false);
    }
    let n = tx.execute(
        "INSERT INTO edge_keys(edge_id, key_id, x25519_public, mlkem768_public, enrolled_at)
         VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(edge_id) DO UPDATE SET key_id = excluded.key_id,
            x25519_public = excluded.x25519_public, mlkem768_public = excluded.mlkem768_public,
            enrolled_at = excluded.enrolled_at WHERE edge_keys.key_id <> excluded.key_id",
        params![edge, k.id, k.x25519, k.mlkem768, now],
    )?;
    if n > 0 {
        tracing::info!(edge, key = %picket_api::ids::short_id(&k.id), "edge secrets key enrolled");
    }
    Ok(n > 0)
}

/// Whether a report shows `id` of `kind` and `target` active, every part of it. A config and an
/// envelope are reported by their own ids (decision record 0131): one is active once the edge
/// reports that id, nothing else.
fn runs(
    kind: &str,
    target: &str,
    id: &str,
    versions: Option<&Versions>,
    have: &picket_api::session::Have,
) -> bool {
    let is = |v: &str| !id.is_empty() && (v == id || v == picket_api::ids::short_id(id));
    match kind {
        "config" => versions.is_some_and(|v| is(&v.config)),
        "bundle" => {
            versions.is_some_and(|v| matches!(v.bundles.get(target), Some(BundleVersion::Plain(h)) if is(h)))
        }
        // A verdict set is active when it is the first head `have` lists for its provider.
        "verdict_set" => have
            .verdict_sets
            .get(target)
            .and_then(|l| l.first())
            .is_some_and(|h| h == id),
        // The envelope is active once the edge reports it first: it has applied its values
        // (#169: a rotation is done only then).
        "secrets" => have.secrets.first().is_some_and(|h| h == id),
        _ => false,
    }
}

/// Marks the named versions a report shows active (`edge_named.active_at`) and returns, per
/// kind, `convergence_lag_s`: the largest lag of the versions core names now, a pending one
/// counting with its age so far (core.md §10).
fn converge(
    tx: &Transaction<'_>,
    edge: &str,
    versions: Option<&Versions>,
    have: &picket_api::session::Have,
    now: Timestamp,
) -> rusqlite::Result<BTreeMap<String, f64>> {
    type Row = (String, String, String, String, Option<String>);
    let rows: Vec<Row> = {
        let mut st =
            tx.prepare("SELECT kind, target, id, named_at, active_at FROM edge_named WHERE edge_id = ?1")?;
        st.query_map([edge], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
        })?
        .collect::<rusqlite::Result<_>>()?
    };
    let now_s = crate::util::ts(&now);
    let mut lags: BTreeMap<String, f64> = BTreeMap::new();
    for (kind, target, id, named_at, active_at) in rows {
        let active_now = active_at.is_some() || runs(&kind, &target, &id, versions, have);
        let active_at = match active_at {
            Some(a) => Some(a),
            None if active_now => {
                tx.execute(
                    "UPDATE edge_named SET active_at = ?4 WHERE edge_id = ?1 AND kind = ?2 AND target = ?3",
                    params![edge, kind, target, now_s],
                )?;
                Some(now_s.clone())
            }
            None => None,
        };
        let Some(named) = crate::util::parse_ts(&named_at) else {
            continue;
        };
        let end = active_at
            .as_deref()
            .and_then(crate::util::parse_ts)
            .unwrap_or(now);
        let lag = (end - named).as_millis().max(0) as f64 / 1000.0;
        let e = lags.entry(kind).or_insert(0.0);
        *e = e.max(lag);
    }
    Ok(lags)
}

async fn store_lags(state: &AppState, edge: &str, lags: &BTreeMap<String, f64>) {
    for (kind, lag) in lags {
        state
            .metrics
            .gauge(
                &state.metrics_db,
                &state.clock,
                "convergence_lag_s",
                crate::metrics::labels(edge, &[("kind", kind)]),
                *lag,
            )
            .await;
    }
}

/// `fw_drift{edge, kind}`: the missing, unknown and longer counts while `fw_drift` holds, else 0.
async fn fw_drift_gauges(state: &AppState, edge: &str, conditions: &[Condition]) {
    let drift = conditions
        .iter()
        .find(|c| c.kind == picket_api::session::condition_kind::FW_DRIFT);
    let mut items = Vec::new();
    for kind in ["missing", "unknown", "longer"] {
        let v = drift
            .and_then(|c| c.detail.as_ref())
            .and_then(|d| d.get(kind))
            .and_then(Value::as_f64)
            .unwrap_or(0.0);
        items.push((
            "fw_drift".to_string(),
            crate::metrics::labels(edge, &[("kind", kind)]),
            v,
        ));
    }
    // Stored like the other core gauges, so it can be charted (core.md §10).
    state.metrics.gauges(&state.metrics_db, &state.clock, items).await;
}

/// The `edge_activation_failed` alert about the part that the heartbeat `hb` says the edge fails to put into
/// service.
fn activation_alert(
    ctx: &AlertApply<'_>,
    tx: &Transaction<'_>,
    hb: &Heartbeat,
    said: Option<&Reason>,
) -> rusqlite::Result<Option<RaiseSpec>> {
    use picket_api::session::ActivationState as S;
    let failing = |a: &&picket_api::session::ActivationStatus| {
        matches!(a.state, S::Retrying | S::Blocked | S::Reverting)
    };
    let Some(f) = hb
        .have
        .activation
        .as_ref()
        .filter(failing)
        .and_then(|a| a.failure.as_ref())
    else {
        return Ok(None);
    };
    let field = |k: &str| match k {
        "head" | "config" => f.head.as_deref(),
        k if k == f.component => f.id.as_deref(),
        _ => None,
    };
    let assignment = f.component == ASSIGNMENT;
    let (target, details) = if assignment {
        (ASSIGNMENT.to_owned(), json!({ASSIGNMENT: f.head}))
    } else {
        crate::logs::ingest::activation_target_in(tx, ctx.edge_id, field)?
    };
    let id = f.id.as_deref().unwrap_or_default();
    let what = match f.component.as_str() {
        "bundle" => format!("the new version of bundle {}", names::bundle(id)),
        "verdict_set" => format!(
            "the new verdicts of lookup provider {}",
            names::lookup_provider(id)
        ),
        ASSIGNMENT => "its new UniFi assignment".into(),
        _ => "its new configuration".into(),
    };
    let mut title = format!("Edge {} can't put {what} into service", ctx.edge_name);
    let held = hb.have.assignment.as_ref();
    let mut ends = None;
    if hb
        .conditions
        .iter()
        .any(|c| c.kind == condition_kind::UNIFI_ASSIGNMENT)
        || (assignment && held.is_none())
    {
        title.push_str(". It refuses DNS on its UniFi networks");
    } else {
        // It serves parts of both while it goes back to the old one.
        if !hb.have.unfinished_attempt && hb.versions.as_ref().is_some_and(|v| !v.config.is_empty()) {
            title.push_str("; the settings before it stay in use");
        }
        // Core renews only the assignment it names now.
        let named = named_assignment(tx, ctx.edge_id)?;
        ends = held
            .filter(|h| named.as_ref().is_some_and(|n| *n != h.id))
            .and_then(|h| Timestamp::from_second(h.expires_at).ok());
        if let Some(at) = ends {
            let at = at.strftime("%d %b %Y %H:%M UTC");
            title.push_str(&format!(
                ". DNS on its UniFi networks stops at {at} if this lasts until then"
            ));
        }
    }
    let mut spec = RaiseSpec::new(
        "edge_activation_failed",
        Severity::Warning,
        format!("edge_activation_failed:{}:{target}", ctx.edge_id),
        title,
        json!({"edge": ctx.edge_id, "target": details, "part": f.part, "stage": f.stage, "reason": f.reason,
               "dns_ends": ends.map(|t| crate::util::ts(&t))}),
    )
    .edge(ctx.edge_id);
    names::note_resources(&mut spec.details, said);
    Ok(Some(spec))
}

/// The part of an activation that is the edge's UniFi assignment.
const ASSIGNMENT: &str = "assignment";

/// The id of the assignment core names for `edge` now.
fn named_assignment(tx: &Transaction<'_>, edge: &str) -> rusqlite::Result<Option<String>> {
    tx.prepare_cached("SELECT assignment_id FROM unifi_edge_state WHERE edge_id = ?1")?
        .query_row([edge], |r| r.get(0))
        .optional()
        .map(Option::flatten)
}

/// Resolves, in `tx`, the `edge_activation_failed` alerts whose cause the heartbeat `hb` shows gone:
/// - the edge runs the version that failed, every part of it (never on a matching `head` inside the
///   object form);
/// - core names another version of that config, bundle or verdict set now, and the edge fully runs
///   that one;
/// - core names none for the edge any more, and the edge runs the config core names;
/// - for a UniFi assignment: the edge applies the one core names now, or core names none.
///
/// The second and third wait while the edge serves what an unfinished attempt published, which can still be
/// undone. What `hb` itself says is `failing` stays: the running config's own failure, say. Targets core never
/// offered share one alert, which ends once nothing fails.
/// Ids are compared for equality only: core can go back to an older version.
fn resolve_activations_in(
    alerts: &Alerts,
    tx: &Transaction<'_>,
    edge: &str,
    hb: &Heartbeat,
    v: &Versions,
    failing: Option<&RaiseSpec>,
    ch: &mut Changes,
) -> rusqlite::Result<()> {
    let open: Vec<(String, String)> = {
        let mut st = tx.prepare_cached(
            "SELECT dedupe_key, details_json FROM alerts
             WHERE kind = 'edge_activation_failed' AND edge_id = ?1
               AND (state = 'open' OR resolved_by_hand = 1)",
        )?;
        st.query_map([edge], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?
    };
    let named = |kind: &str, target: &str| {
        tx.prepare_cached("SELECT id FROM edge_named WHERE edge_id = ?1 AND kind = ?2 AND target = ?3")?
            .query_row([edge, kind, target], |r| r.get::<_, String>(0))
            .optional()
    };
    // Every part of it: what the edge last recorded can be more than what it has loaded.
    let runs = |kind: &str, target: &str, id: &str| {
        let unloaded = match kind {
            "bundle" => v.not_loaded.cold.iter().any(|b| b == target),
            "verdict_set" => v.not_loaded.verdict_sets.iter().any(|p| p == target),
            _ => false,
        };
        !unloaded && runs(kind, target, id, Some(v), &hb.have)
    };
    for (key, details) in open {
        let details: Value = serde_json::from_str(&details).unwrap_or(Value::Null);
        if failing.is_some_and(|f| f.dedupe_key == key) {
            continue;
        }
        let t = &details["target"];
        if t["other"] == true {
            let applied = picket_api::session::ActivationState::Applied;
            if hb.have.activation.as_ref().is_some_and(|a| a.state == applied) {
                alerts.resolve_in(tx, &key, Some(&json!({"by": "nothing fails"})), ch)?;
            }
            continue;
        }
        if !t[ASSIGNMENT].is_null() {
            let named = named_assignment(tx, edge)?;
            if named.is_none() || named == hb.have.assignment.as_ref().map(|h| h.id.clone()) {
                alerts.resolve_in(tx, &key, Some(&json!({"by": "heartbeat versions"})), ch)?;
            }
            continue;
        }
        let (kind, target, failed) = if let Some(b) = t["bundle"].as_str() {
            ("bundle", b, &t["head"])
        } else if let Some(p) = t["verdict_set"].as_str() {
            ("verdict_set", p, &t["head"])
        } else {
            ("config", "", &t["config"])
        };
        let Some(failed) = failed.as_str() else { continue };
        let by = if runs(kind, target, failed) {
            json!({"by": "heartbeat versions"})
        } else if hb.have.unfinished_attempt {
            continue;
        } else {
            match named(kind, target)? {
                Some(id) if id != failed && runs(kind, target, &id) => {
                    json!({"by": "replaced", "runs": id})
                }
                None if named("config", "")?.is_some_and(|cfg| runs("config", "", &cfg)) => {
                    json!({"by": "no longer named"})
                }
                _ => continue,
            }
        };
        alerts.resolve_in(tx, &key, Some(&by), ch)?;
    }
    Ok(())
}

/// Sustained late firewall acknowledgement detection (`edge_fw_ack_late`).
///
/// Sliding observation window over which `fw_ack_late` increases are accumulated per edge.
pub const FW_ACK_LATE_WINDOW: Duration = Duration::from_secs(5 * 60);
/// Minimum total `fw_ack_late` increase within [`FW_ACK_LATE_WINDOW`] required to raise the alert.
pub const FW_ACK_LATE_MIN_COUNT: u64 = 5;
/// Minimum distinct heartbeat intervals with a positive `fw_ack_late` delta within
/// [`FW_ACK_LATE_WINDOW`] required to raise the alert (filters out isolated delays and single bursts).
pub const FW_ACK_LATE_MIN_REPORTS: usize = 3;
/// Minimum span between the first and latest positive `fw_ack_late` sample in
/// [`FW_ACK_LATE_WINDOW`] required to raise the alert (filters out closely spaced early heartbeats).
pub const FW_ACK_LATE_MIN_SPAN: Duration = Duration::from_secs(30);
/// Continuous healthy reporting duration (`delta == 0` with consecutive heartbeats within
/// [`FW_ACK_LATE_MAX_GAP`]) required before resolving an open `edge_fw_ack_late` alert.
pub const FW_ACK_LATE_RECOVERY: Duration = Duration::from_secs(5 * 60);
/// Maximum gap between stored heartbeats treated as continuous reporting (matches
/// [`super::OFFLINE_AFTER`]). A longer gap establishes a new baseline so missing reports neither
/// raise an alert nor count towards recovery.
pub const FW_ACK_LATE_MAX_GAP: Duration = super::OFFLINE_AFTER;

/// Tracks per-edge `fw_ack_late` baselines and sliding windows across stored heartbeats.
#[derive(Default)]
pub struct FwAckLateTracker {
    edges: Mutex<HashMap<String, FwAckLateState>>,
}

#[derive(Clone, Debug)]
struct FwAckLateState {
    boot: String,
    last_count: u64,
    last_at: tokio::time::Instant,
    /// `(at, delta)` for intervals with `delta > 0` inside [`FW_ACK_LATE_WINDOW`].
    samples: VecDeque<(tokio::time::Instant, u64)>,
    /// Start of the current uninterrupted healthy run (`delta == 0`, gaps <= [`FW_ACK_LATE_MAX_GAP`]).
    healthy_since: Option<tokio::time::Instant>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FwAckLateEffect {
    None,
    Active {
        observed: u64,
        reports: usize,
        window_s: u64,
    },
    Resolve,
}

impl FwAckLateState {
    fn baseline(boot: &str, count: u64, now: tokio::time::Instant) -> Self {
        Self {
            boot: boot.to_owned(),
            last_count: count,
            last_at: now,
            samples: VecDeque::new(),
            healthy_since: None,
        }
    }

    fn prune(&mut self, now: tokio::time::Instant) {
        while self
            .samples
            .front()
            .is_some_and(|(at, _)| now.saturating_duration_since(*at) > FW_ACK_LATE_WINDOW)
        {
            self.samples.pop_front();
        }
    }

    fn observe(&mut self, boot: &str, count: u64, now: tokio::time::Instant) -> FwAckLateEffect {
        // New boot or counter regression starts a clean baseline.
        if self.boot != boot || count < self.last_count {
            *self = Self::baseline(boot, count, now);
            return FwAckLateEffect::None;
        }
        // A reporting gap establishes a new baseline and clears earlier samples and healthy
        // continuity so missing reports neither raise an alert nor count towards recovery.
        if now.saturating_duration_since(self.last_at) > FW_ACK_LATE_MAX_GAP {
            *self = Self::baseline(boot, count, now);
            return FwAckLateEffect::None;
        }
        let delta = count - self.last_count;
        self.last_count = count;
        self.last_at = now;
        self.prune(now);
        if delta > 0 {
            self.healthy_since = None;
            self.samples.push_back((now, delta));
            let reports = self.samples.len();
            let observed = self
                .samples
                .iter()
                .map(|(_, d)| *d)
                .fold(0u64, u64::saturating_add);
            let span = self
                .samples
                .front()
                .map_or(Duration::ZERO, |(first, _)| now.saturating_duration_since(*first));
            if reports >= FW_ACK_LATE_MIN_REPORTS
                && observed >= FW_ACK_LATE_MIN_COUNT
                && span >= FW_ACK_LATE_MIN_SPAN
            {
                return FwAckLateEffect::Active {
                    observed,
                    reports,
                    window_s: FW_ACK_LATE_WINDOW.as_secs(),
                };
            }
            return FwAckLateEffect::None;
        }
        let since = *self.healthy_since.get_or_insert(now);
        if self.samples.is_empty() && now.saturating_duration_since(since) >= FW_ACK_LATE_RECOVERY {
            FwAckLateEffect::Resolve
        } else {
            FwAckLateEffect::None
        }
    }
}

impl FwAckLateTracker {
    /// Computes the next state and alert effect for `(edge, boot, count)` without mutating stored
    /// state until [`Self::commit`] runs after the database transaction succeeds.
    fn stage(
        &self,
        edge: &str,
        boot: &str,
        count: u64,
        now: tokio::time::Instant,
    ) -> (FwAckLateState, FwAckLateEffect) {
        let prev = self
            .edges
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(edge)
            .cloned();
        match prev {
            None => (FwAckLateState::baseline(boot, count, now), FwAckLateEffect::None),
            Some(mut state) => {
                let fx = state.observe(boot, count, now);
                (state, fx)
            }
        }
    }

    fn commit(&self, edge: &str, next: FwAckLateState) {
        let mut m = self.edges.lock().unwrap_or_else(PoisonError::into_inner);
        if m.len() > 4096 && !m.contains_key(edge) {
            m.clear();
        }
        m.insert(edge.to_owned(), next);
    }

    pub(crate) fn retain(&self, keep: impl Fn(&str) -> bool) {
        let mut m = self.edges.lock().unwrap_or_else(PoisonError::into_inner);
        m.retain(|k, _| keep(k));
    }
}

pub fn fw_ack_late_key(edge: &str) -> String {
    format!("edge_fw_ack_late:{edge}")
}

fn fw_ack_late_spec(edge: &str, name: &str, observed: u64, reports: usize, window_s: u64) -> RaiseSpec {
    let mins = window_s / 60;
    let steps = format!(
        "Check gateway CPU load and picket-edge-helper logs on {name}. \
         If sustained delays continue under normal traffic, review the gateway's firewall acknowledgement wait (ack_wait_ms) or per-network confirm_before_answer setting."
    );
    RaiseSpec::new(
        "edge_fw_ack_late",
        Severity::Warning,
        fw_ack_late_key(edge),
        format!("Edge {name}: {observed} late firewall confirmations in the last {mins} min"),
        json!({
            "edge": edge,
            "observed": observed,
            "reports": reports,
            "window_s": window_s,
            "steps": steps,
        }),
    )
    .edge(edge)
}

/// `upstream_invalid_spike` per edge: above 1 % of misses for 5 min raises; 5 min below
/// resolves (core.md §9). Measured between heartbeats of one boot.
#[derive(Default)]
pub struct SpikeTracker {
    edges: Mutex<HashMap<String, SpikeState>>,
}

/// Since when an edge has been above the spike threshold, and since when below.
type SpikeState = (Option<tokio::time::Instant>, Option<tokio::time::Instant>);

/// The `upstream_invalid_spike` effect of a heartbeat, applied in its transaction: the spec,
/// since when the share has been above the threshold (`None` to resolve), and the threshold.
/// `None` when nothing changes.
fn spike_decision(
    state: &AppState,
    edge: &str,
    prev: Option<&Heartbeat>,
    hb: &Heartbeat,
) -> Option<(RaiseSpec, Option<Timestamp>, Duration)> {
    let prev = prev.filter(|p| p.boot == hb.boot)?;
    let invalid = |h: &Heartbeat| -> u64 {
        h.metrics
            .upstream
            .values()
            .flat_map(|u| u.invalid.values())
            .fold(0u64, |a, b| a.saturating_add(*b))
    };
    let d_invalid = invalid(hb).saturating_sub(invalid(prev));
    let d_misses = hb.metrics.cache_misses.saturating_sub(prev.metrics.cache_misses);
    let above = d_invalid > 0 && (d_misses == 0 || d_invalid as f64 / d_misses as f64 > INVALID_SPIKE_SHARE);
    let threshold = state
        .settings()
        .alerts
        .threshold(crate::alerts::delayed::UPSTREAM_INVALID_SPIKE);
    let now = state.clock.now();
    let mono = tokio::time::Instant::now();
    let (since, resolve) = {
        let mut m = state.edges.spikes.edges.lock().ok()?;
        if m.len() > 4096 && !m.contains_key(edge) {
            m.clear();
        }
        let e = m.entry(edge.to_string()).or_default();
        if above {
            e.1 = None;
            let since = *e.0.get_or_insert(mono);
            (crate::clock::held_since(Some(since), mono, now), false)
        } else {
            e.0 = None;
            let below = *e.1.get_or_insert(mono);
            (None, mono.saturating_duration_since(below) >= threshold)
        }
    };
    let spec = RaiseSpec::new(
        "upstream_invalid_spike",
        Severity::Warning,
        format!("upstream_invalid_spike:{edge}"),
        format!(
            "Edge {}: invalid upstream answers above 1 % of misses",
            names::edge(edge)
        ),
        json!({"edge": edge, "invalid": d_invalid, "misses": d_misses}),
    )
    .edge(edge);
    (since.is_some() || resolve).then_some((spec, since, threshold))
}

/// When `edge` was last seen, measured on the monotonic clock where core saw it itself. After a
/// restart it is core's start: an edge can't reconnect to a core that isn't running, so an outage of
/// core never counts towards `edge_offline`, and the stored time only says that it had been there. One
/// never seen counts from when core first knew of it ([`known_since`]).
fn last_seen(live: &EdgeLive, known: Timestamp, core_started: Timestamp, now: Timestamp) -> Timestamp {
    if let Some(m) = live.last_seen_mono {
        return crate::clock::held_since(Some(m), tokio::time::Instant::now(), now).unwrap_or(now);
    }
    if live.last_seen.is_some() {
        return core_started;
    }
    known
}

/// Since when this core process knows of `edge` as it was added at `created`, on the monotonic clock.
/// The time it was added can be off by any step of the clock since: a new edge has its whole delay so,
/// and one that never connects goes offline.
fn known_since(state: &AppState, edge: &str, created: Option<&str>) -> Option<tokio::time::Instant> {
    let key = (edge.to_owned(), created.map(str::to_owned));
    let mut known = state
        .edges
        .known
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    known.note(&key, true, state.clock.instant())
}

/// While `edge` is offline, the time `edge_offline`'s delay is counted from ([`last_seen`], as the
/// watcher counts it), and that delay in seconds. It reads the clock itself, as a caller's time can be
/// from before a wait: whoever shows whether the edge is online goes by this.
pub fn offline_accounting(state: &AppState, edge: &str, created: Option<&str>) -> (Option<Timestamp>, u64) {
    let live = state.edges.hub.live(edge);
    let after = state
        .settings()
        .alerts
        .threshold(crate::alerts::delayed::EDGE_OFFLINE)
        .as_secs();
    let core_started = state.edges.core_started_at(&state.clock);
    let now = state.clock.now();
    let since = (!online(&live, core_started, now)).then(|| {
        let known = known_since(state, edge, created);
        let known = crate::clock::held_since(known, state.clock.instant(), now).unwrap_or(now);
        last_seen(&live, known, core_started, now)
    });
    (since, after)
}

/// True when `edge` is online: a hello or heartbeat within the last 90 s. After a restart of core only
/// the stored time tells. That is from before core's start (`core_started`): a later one means that the
/// clock was set back since, and says nothing.
pub fn online(live: &EdgeLive, core_started: Timestamp, now: Timestamp) -> bool {
    if let Some(m) = live.last_seen_mono {
        return m.elapsed() < crate::edges::OFFLINE_AFTER;
    }
    live.last_seen.is_some_and(|t| {
        t <= core_started
            && std::time::Duration::try_from(now - t).is_ok_and(|ago| ago < crate::edges::OFFLINE_AFTER)
    })
}

/// The watcher (module docs), until shutdown.
pub fn spawn_watcher(state: SharedState) {
    tokio::spawn(async move {
        let mut t = tokio::time::interval(WATCH_EVERY);
        t.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = state.shutdown.cancelled() => return,
                _ = t.tick() => {}
            }
            if let Err(e) = watch_once(&state).await {
                tracing::warn!(error = %e, "edge watcher failed");
            }
        }
    });
}

/// One round of the watcher (also called by tests).
pub async fn watch_once(state: &SharedState) -> CoreResult<()> {
    let model = state.config.model().await?;
    let settings = state.settings();
    let now = state.clock.now();
    let hour_ago = crate::util::ts(&(now - jiff::SignedDuration::from_hours(1)));
    // Repairs dated ahead raise nothing. They hold an open alert until their dates are sure to be wrong.
    let latest = crate::util::ts(&crate::clock::latest(now));
    let wrong_after = crate::util::ts(&state.clock.wrong_after());
    // The events of these times may not have come yet: too few of them end no alert then.
    let repairs_missing = crate::logs::room::may_miss(state, Duration::from_secs(3600)).await;
    let refusals_missing = crate::logs::room::may_miss(state, TLS_REFUSED_QUIET).await;
    if let Ok(mut known) = state.edges.known.lock() {
        known.retain(|(id, created)| model.edges.get(id).is_some_and(|e| e.created_at == *created));
    }
    for (id, def) in &model.edges {
        let live = state.edges.hub.live(id);
        if let Err(e) = offline_tick(
            state,
            id,
            &def.name,
            def.created_at.clone(),
            settings.alerts.threshold(crate::alerts::delayed::EDGE_OFFLINE),
        )
        .await
        {
            tracing::warn!(edge = %id, error = %e, "edge_offline check failed");
        }
        // Held conditions keep counting while the edge is offline.
        if !live.conditions.is_empty()
            && let Err(e) = condition_tick(state, id, &live.conditions).await
        {
            tracing::warn!(edge = %id, error = %e, "condition threshold check failed");
        }
        let dates = [id.clone(), hour_ago.clone(), latest.clone(), wrong_after.clone()];
        let (repairs, dated_ahead): (i64, i64) = state
            .db
            .read(move |c| {
                Ok::<_, CoreError>(c.query_row(
                    "SELECT coalesce(sum(at <= ?3), 0), coalesce(sum(at > ?3 AND at <= ?4), 0) FROM edge_events
                     WHERE edge_id = ?1 AND kind = 'rules_repaired' AND at >= ?2",
                    dates,
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?)
            })
            .await?;
        let ended = !repairs_missing && repairs + dated_ahead <= FW_REPAIRS_PER_HOUR;
        if repairs > FW_REPAIRS_PER_HOUR || ended {
            fw_repairs_alert(state, id, &def.name, repairs).await;
        }
        if let Err(e) = crash_loop_tick(state, id).await {
            tracing::warn!(edge = %id, error = %e, "edge_crash_loop check failed");
        }
        if !refusals_missing && let Err(e) = tls_refused_tick(state, id).await {
            tracing::warn!(edge = %id, error = %e, "edge_tls_version_refused check failed");
        }
        firmware_check(state, def, live.hello.as_ref()).await;
        if let Err(e) = crate::lanca::rotation::other_root_tick(state, &model, id, &def.name).await {
            tracing::warn!(edge = %id, error = %e, "lanca_listener_other_root check failed");
        }
    }
    if let Err(e) = crate::unifi::watch(state, &model).await {
        tracing::warn!(error = %e, "UniFi snapshot check failed");
    }
    crate::lanca::rotation::forget_deleted_edges(state, &model);
    state.edges.fw_ack_late.retain(|e| model.edges.contains_key(e));
    state.metrics.retain_cpu(|e| model.edges.contains_key(e));
    if let Err(e) = correct_dates_ahead(state).await {
        tracing::warn!(error = %e, "correcting the requests and trials dated ahead failed");
    }
    // Whoever saved the change that refused an allow may have gone before the alert was raised.
    crate::edges::grants::link_refusal_alerts(state).await;
    let alerts = state.alerts.clone();
    if let Err(e) = state.db.write(move |c| resolve_deleted_edges(c, &alerts)).await {
        tracing::warn!(error = %e, "resolving the alerts of deleted edges failed");
    }
    Ok(())
}

/// Ends what waits for an edge, UniFi writes and temporary allows, and was asked for while the clock ran
/// ahead, when its time is over. By its date it would wait, and be carried out, until then. A trial of a
/// bundle that started then starts now: it would count no query before its date.
async fn correct_dates_ahead(state: &AppState) -> CoreResult<()> {
    if !state.clock.synced() {
        return Ok(());
    }
    let clock = state.clock.clone();
    state
        .db
        .write(move |c| {
            let tx = c.transaction()?;
            let (now, last_step) = (clock.now(), clock.last_step().0);
            crate::edges::grants::end_grants_dated_ahead(&tx, now, last_step)?;
            crate::unifi::store::expire_writes_dated_ahead(&tx, now, last_step)?;
            tx.execute(
                "UPDATE profile_trials SET started_at = ?1 WHERE started_at > ?2",
                [now, clock.wrong_after()].map(|t| crate::util::ts(&t)),
            )?;
            tx.commit()?;
            Ok(())
        })
        .await
}

/// What [`resolve_deleted_edges`] looks for: the open (or resolved by hand) alerts about an edge
/// `core.db` no longer has, of the kinds `?1` (a JSON array).
const DELETED_EDGES_OPEN: &str = "SELECT dedupe_key FROM alerts
     WHERE (state = 'open' OR resolved_by_hand = 1)
       AND edge_id IS NOT NULL AND edge_id NOT IN (SELECT id FROM edges)
       AND kind IN (SELECT value FROM json_each(?1))";

/// Resolves the open alerts about deleted edges whose kinds core resolves itself (a condition
/// that clears or a later event, `alerts::kinds::Resolves`; not raised from query records, whose
/// alerts concern a name or a device and only name the edge their records came from): no check
/// of a deleted edge runs again, so `edge_offline`, an edge condition's alert or
/// `lanca_listener_other_root` would stay open for good, and an edge created with the id again
/// would take them over. Alerts only an admin resolves stay. On the writer right after each commit
/// of the configuration, and in the watcher's rounds for one a check raised meanwhile; most find
/// none and only read.
pub(super) fn resolve_deleted_edges(c: &rusqlite::Connection, alerts: &Alerts) -> CoreResult<()> {
    use crate::alerts::kinds::{Records, Resolves};
    let kinds: Vec<&str> = crate::alerts::KINDS
        .iter()
        .filter(|d| d.records == Records::NotRaised && d.resolves != Resolves::ByHand)
        .map(|d| d.kind)
        .collect();
    let kinds = serde_json::to_string(&kinds).map_err(anyhow::Error::from)?;
    let keys: Vec<String> = c
        .prepare_cached(DELETED_EDGES_OPEN)?
        .query_map([&kinds], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    if keys.is_empty() {
        return Ok(());
    }
    let tx = c.unchecked_transaction()?;
    let mut ch = Changes::default();
    for key in keys {
        alerts.resolve_in(&tx, &key, Some(&json!({"edge_deleted": true})), &mut ch)?;
    }
    tx.commit()?;
    alerts.committed(&ch);
    alerts.announce(ch);
    Ok(())
}

/// Resolves `edge_crash_loop` after 10 min with no new boot (core.md §9), decided in the
/// resolving transaction: a hello that registered a new boot or raised the alert (its starts are
/// new boots too) while the watcher waited for the writer keeps it open.
async fn crash_loop_tick(state: &AppState, edge: &str) -> CoreResult<()> {
    let key = format!("edge_crash_loop:{edge}");
    // Most ticks have nothing open: no writer transaction for them (one raised after this read
    // is newer than any reason to resolve it).
    let k = key.clone();
    let open = state
        .db
        .read(move |c| {
            Ok::<_, CoreError>(
                c.query_row(
                    "SELECT 1 FROM alerts WHERE dedupe_key = ?1 AND (state = 'open' OR resolved_by_hand = 1)",
                    [k],
                    |_| Ok(()),
                )
                .optional()?
                .is_some(),
            )
        })
        .await?;
    if !open {
        return Ok(());
    }
    let alerts = state.alerts.clone();
    let clock = state.clock.clone();
    let edge = edge.to_string();
    let ch = state
        .db
        .write(move |c| {
            let tx = c.transaction()?;
            let mut ch = Changes::default();
            let now = clock.now();
            let cutoff =
                crate::util::ts(&(now - jiff::SignedDuration::try_from(CRASH_LOOP_WINDOW).unwrap_or_default()));
            // What is dated ahead says nothing: it would keep the alert open until then.
            let wrong_after = crate::util::ts(&clock.wrong_after());
            let raised: Option<String> = tx
                .query_row(
                    "SELECT last_seen FROM alerts
                     WHERE dedupe_key = ?1 AND (state = 'open' OR resolved_by_hand = 1)",
                    [&key],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(raised) = raised {
                let recent_boot = tx
                    .query_row(
                        "SELECT 1 FROM edge_boots WHERE edge_id = ?1 AND edge_version IS NOT NULL AND first_seen >= ?2
                           AND first_seen <= ?3 LIMIT 1",
                        params![edge, cutoff, wrong_after],
                        |_| Ok(()),
                    )
                    .optional()?
                    .is_some();
                if !recent_boot && (raised < cutoff || raised > wrong_after) {
                    let by = if raised > wrong_after {
                        DATED_AHEAD
                    } else {
                        "10 min without a new boot"
                    };
                    alerts.resolve_in(&tx, &key, Some(&json!({"by": by})), &mut ch)?;
                }
            }
            tx.commit()?;
            alerts.committed(&ch);
            Ok::<_, CoreError>(ch)
        })
        .await?;
    state.alerts.announce(ch);
    Ok(())
}

/// Resolves the edge's `edge_tls_version_refused` alerts that went [`TLS_REFUSED_QUIET`] without
/// a new event, decided in the resolving transaction: an event that raised one again while the
/// watcher waited for the writer keeps it open. At most [`MAX_TLS_REFUSED_PER_TICK`] a tick.
async fn tls_refused_tick(state: &AppState, edge: &str) -> CoreResult<()> {
    const QUIET_SQL: &str = "SELECT dedupe_key, last_seen > ?4 FROM alerts
         WHERE kind = 'edge_tls_version_refused' AND edge_id = ?1 AND (state = 'open' OR resolved_by_hand = 1)
           AND (last_seen < ?2 OR last_seen > ?4)
         LIMIT ?3";
    let now = state.clock.now();
    let cutoff = crate::util::ts(&crate::util::window_start(now, TLS_REFUSED_QUIET));
    // One dated ahead would stay open until then.
    let latest = crate::util::ts(&state.clock.wrong_after());
    // Most ticks have none: no writer transaction for them.
    let (e, c, l) = (edge.to_string(), cutoff.clone(), latest.clone());
    let any = state
        .db
        .read(move |db| {
            Ok::<_, CoreError>(
                db.query_row(QUIET_SQL, params![e, c, 1, l], |_| Ok(()))
                    .optional()?
                    .is_some(),
            )
        })
        .await?;
    if !any {
        return Ok(());
    }
    let alerts = state.alerts.clone();
    let edge = edge.to_string();
    let ch = state
        .db
        .write(move |db| {
            let tx = db.transaction()?;
            let mut ch = Changes::default();
            let keys: Vec<(String, bool)> = tx
                .prepare(QUIET_SQL)?
                .query_map(params![edge, cutoff, MAX_TLS_REFUSED_PER_TICK, latest], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })?
                .collect::<Result<_, _>>()?;
            let hours = TLS_REFUSED_QUIET.as_secs() / 3600;
            for (k, ahead) in keys {
                let by = if ahead {
                    DATED_AHEAD.to_owned()
                } else {
                    format!("{hours} h without a refused handshake")
                };
                alerts.resolve_in(&tx, &k, Some(&json!({"by": by})), &mut ch)?;
            }
            tx.commit()?;
            alerts.committed(&ch);
            Ok::<_, CoreError>(ch)
        })
        .await?;
    state.alerts.announce(ch);
    Ok(())
}

/// Events the edge page shows: the newest of every kind but `tls_version_refused`, and the
/// newest of that kind, which an edge logs up to once per listener and device an hour. A
/// `blocked_name_reached` event isn't among them: its alert tells it.
pub const PAGE_EVENTS: i64 = 50;
pub const PAGE_TLS_REFUSALS: i64 = 20;

/// Why an alert is resolved whose last date is ahead ([`crate::clock::Clock::wrong_after`]).
const DATED_AHEAD: &str = "a correction of core's clock: its last date was ahead";

/// `edge_tls_version_refused` alerts resolved per edge and watcher tick (the rest wait a tick).
const MAX_TLS_REFUSED_PER_TICK: i64 = 200;

/// `edge_offline` for one edge: no heartbeat for its threshold (5 min; offline after 90 s).
/// Decided on the writer against the live copy there, so a hello or heartbeat that committed
/// first (it updates the live copy right after its commit) wins.
async fn offline_tick(
    state: &SharedState,
    edge: &str,
    name: &str,
    created: Option<String>,
    threshold: Duration,
) -> CoreResult<()> {
    let s = state.clone();
    let known = known_since(state, edge, created.as_deref());
    let (edge, name) = (edge.to_string(), name.to_string());
    let ch = state
        .db
        .write(move |c| {
            let live = s.edges.hub.live(&edge);
            // Read together: the clock may have stepped while this write waited.
            let (now, core_started) = (s.clock.now(), s.edges.core_started_at(&s.clock));
            let known = crate::clock::held_since(known, s.clock.instant(), now).unwrap_or(now);
            let seen = last_seen(&live, known, core_started, now);
            let offline = !online(&live, core_started, now);
            let spec = RaiseSpec::new(
                "edge_offline",
                Severity::Warning,
                format!("edge_offline:{edge}"),
                format!("Edge {name} is offline"),
                json!({"edge": edge, "last_seen": live.last_seen.map(|t| crate::util::ts(&t))}),
            )
            .edge(&edge);
            let tx = c.transaction()?;
            // `known` is of the edge added then, not of one created again with its id since.
            let same = tx
                .prepare_cached("SELECT 1 FROM edges WHERE id = ?1 AND created_at IS ?2")?
                .exists(params![edge, created])?;
            let mut ch = Changes::default();
            if same {
                s.alerts
                    .condition_in(&tx, &spec, offline.then_some(seen), threshold, now, &mut ch)?;
            }
            tx.commit()?;
            s.alerts.committed(&ch);
            Ok::<_, CoreError>(ch)
        })
        .await?;
    state.alerts.announce(ch);
    Ok(())
}

/// Thresholds of an edge's held conditions while no report arrives (core.md §9), decided on the
/// writer against the stored snapshot: a condition a heartbeat cleared and resolved first is
/// never raised again here.
async fn condition_tick(state: &AppState, edge: &str, live: &[Condition]) -> CoreResult<()> {
    let ctx = condition_context(state, edge, &state.edges.hub.live(edge).have);
    let alerts = state.alerts.clone();
    let clock = state.clock.clone();
    let live: Vec<(String, Option<String>)> = live.iter().map(|c| (c.kind.clone(), c.key.clone())).collect();
    let ch = state
        .db
        .write(move |c| {
            let tx = c.transaction()?;
            let stored: Vec<Condition> = tx
                .query_row(
                    "SELECT conditions_json FROM edge_status WHERE edge_id = ?1",
                    [&ctx.edge],
                    |r| r.get::<_, Option<String>>(0),
                )
                .optional()?
                .flatten()
                .and_then(|s| serde_json::from_str(&s).ok())
                .unwrap_or_default();
            // The alert is built from the stored condition that authorizes it, so a heartbeat
            // that changed its detail since the watcher's snapshot raises the new one.
            let held: Vec<Condition> = stored
                .into_iter()
                .filter(|c| live.iter().any(|(k, key)| *k == c.kind && *key == c.key))
                // Dated ahead it would never be held: its alert takes it for now each time.
                .map(|c| Condition {
                    since: clock.began(c.since),
                    ..c
                })
                .collect();
            let now = clock.now();
            let mut ch = Changes::default();
            for a in ctx.alerts(&held) {
                let since = picket_api::time::clamp_to_now(a.since, now);
                condition_alert_in(&alerts, &tx, &ctx.edge, &a, since, now, &mut ch)?;
            }
            tx.commit()?;
            alerts.committed(&ch);
            Ok::<_, CoreError>(ch)
        })
        .await?;
    state.alerts.announce(ch);
    Ok(())
}

/// The `edge_fw_repairs` alert of an edge with `repairs_last_hour` repairs.
pub fn fw_repairs_spec(edge: &str, name: &str, repairs_last_hour: i64) -> RaiseSpec {
    RaiseSpec::new(
        "edge_fw_repairs",
        Severity::Warning,
        format!("edge_fw_repairs:{edge}"),
        format!("Edge {name}: Picket's firewall rules keep being repaired"),
        json!({"edge": edge, "repairs_last_hour": repairs_last_hour}),
    )
    .edge(edge)
}

/// `edge_fw_repairs`: more than 10 repairs in the last hour raises; an hour with ≤ 10 resolves.
pub async fn fw_repairs_alert(state: &AppState, edge: &str, name: &str, repairs_last_hour: i64) {
    let spec = fw_repairs_spec(edge, name, repairs_last_hour);
    let now = state.clock.now();
    let since = (repairs_last_hour > FW_REPAIRS_PER_HOUR).then_some(now);
    #[expect(clippy::let_underscore_must_use, reason = "best-effort alert state update")]
    let _ = state.alerts.condition(spec, since, Duration::ZERO, now).await;
}

// ---------------------------------------------------------------------------------------------
// The UI's view of one edge

/// A version core names in the edge's config object, with its convergence.
#[derive(Clone, Debug, Serialize, schemars::JsonSchema)]
pub struct NamedVersion {
    pub kind: String,
    pub target: String,
    pub id: String,
    pub named_at: String,
    pub active_at: Option<String>,
    /// How long it took to become active, or how long it has been pending so far.
    pub lag_s: f64,
    /// Whether core has seen it active on the edge.
    pub state: NamedState,
    /// How long it took to become active; `None` while it is pending.
    pub completed_lag_s: Option<f64>,
    /// How long it has been pending; `None` once it was seen active. Kept apart from
    /// `completed_lag_s` so a version that stays pending never reads as a lag that was measured.
    pub pending_age_s: Option<f64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum NamedState {
    Active,
    Pending,
}

/// What brings an edge and core back to the same release (#184).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ReleaseNext {
    /// Nothing to do: the same release, or nothing known to compare.
    None,
    /// The edge installs the offered release on its own (`auto_update`).
    Automatic,
    /// An operator asks for it: Update.
    Update,
    /// An operator asks for it as a downgrade (Update with `downgrade`): core never downgrades
    /// an edge on its own.
    Downgrade,
    /// The edge's `edge.json` forbids updates (`updates_enabled: false`): only on the device.
    UpdatesDisabled,
    /// An update to the offered release failed in a way that blocks it on this edge, until core
    /// offers another release or this one is installed on the device.
    Blocked,
}

/// The release an edge runs against the one core offers it (#184). Picket has one release
/// version; core and edge differ only for a while, after one of them was updated or rolled back
/// alone. Config keeps flowing meanwhile: each side ignores settings its release doesn't know,
/// so a change that needs the newer release takes effect only where that release runs.
#[derive(Clone, Debug, Serialize, schemars::JsonSchema)]
pub struct ReleaseState {
    /// Core's own release.
    pub core_version: String,
    /// The release core offers this edge; `None` when it has none for the edge's architecture
    /// (or none at all: `release_invalid`).
    pub offered: Option<String>,
    /// The release the edge reported running in its last hello.
    pub running: Option<String>,
    pub relation: crate::edges::render::ReleaseRelation,
    pub next: ReleaseNext,
}

/// The release state of an edge whose last hello is `hello`, offered `offered`.
pub fn release_state(hello: Option<&HelloInfo>, offered: Option<&str>, auto_update: bool) -> ReleaseState {
    use crate::edges::render::{ReleaseRelation, release_relation};
    let running = hello.map(|h| h.edge_version.clone());
    let offered = offered.filter(|_| {
        running
            .as_deref()
            .and_then(crate::instance::unsupported_release)
            .is_none()
    });
    let relation = offered.map_or(ReleaseRelation::Unknown, |o| {
        release_relation(running.as_deref(), o)
    });
    let enabled = hello.is_some_and(|h| h.updates_enabled);
    let blocked = offered.is_some() && hello.and_then(|h| h.blocked_release.as_deref()) == offered;
    let next = match relation {
        ReleaseRelation::Same | ReleaseRelation::Unknown => ReleaseNext::None,
        _ if !enabled => ReleaseNext::UpdatesDisabled,
        _ if blocked => ReleaseNext::Blocked,
        ReleaseRelation::EdgeOlder if auto_update => ReleaseNext::Automatic,
        ReleaseRelation::EdgeOlder => ReleaseNext::Update,
        ReleaseRelation::EdgeNewer => ReleaseNext::Downgrade,
    };
    ReleaseState {
        core_version: picket_api::release_version().to_owned(),
        offered: offered.map(str::to_owned),
        running,
        relation,
        next,
    }
}

/// One recent edge event or condition change (72 h).
#[derive(Clone, Debug, Serialize, schemars::JsonSchema)]
pub struct EventView {
    pub at: String,
    pub kind: String,
    pub detail: Value,
}

/// An edge's live state for the UI (`GET /api/ui/v1/edges/{id}/status`).
#[derive(Clone, Debug, Serialize, schemars::JsonSchema)]
pub struct EdgeStatusView {
    pub edge: String,
    pub name: String,
    pub online: bool,
    pub last_seen: Option<String>,
    /// While offline: the time `edge_offline`'s delay is counted from (A-51, as on
    /// `StatusSummary`); null while online.
    pub offline_since: Option<String>,
    /// `edge_offline`'s delay in seconds.
    pub alert_after_s: u64,
    pub session: Option<SessionInfo>,
    pub hello: Option<HelloInfo>,
    /// The last heartbeat as received.
    pub heartbeat: Option<Value>,
    /// Where the edge's diagnostic lines go, why not its SSD, and how many were lost, as its
    /// last heartbeat says (#248); null before one that says.
    pub diag_log: Option<picket_api::session::DiagLog>,
    /// The network sensor set up for the edge; null while none is. The edge follows a change once it
    /// runs the config that has it.
    pub sensor: Option<super::sensor::SensorView>,
    /// The reader of connection names on the gateway; null while it is switched off.
    pub name_reader: Option<super::sensor::NameReaderView>,
    /// Typed Picket Guard installation and health status as last reported in heartbeat.
    pub guard: Option<picket_api::session::GuardStatus>,
    /// Active DNS, DoT and DoH endpoints as last reported in heartbeat.
    pub dns_endpoints: Vec<picket_api::session::DnsEndpoint>,
    /// Its conditions as last reported (`[{kind, key?, since, detail?, severity}]`), each with the
    /// severity of the alert it raises (`critical` or `warning`); null for a kind that raises none.
    pub conditions: Vec<Value>,
    /// Positive external health status and versions reported by gateway and AP guards.
    pub external_health: Vec<ExternalHealthEntry>,
    /// Last AP guard deploy/update outcomes reported by the edge, keyed by AP MAC.
    pub ap_guard: BTreeMap<String, ApGuardResult>,
    /// The config core serves the edge now (its id: what the edge reports running).
    pub config: Option<String>,
    /// The configuration revision core last rendered that config at: it holds every change
    /// saved at that revision or before (`Effects.revision`). Null until core rendered it since
    /// it started; it doesn't move while a newer config is held back.
    pub config_revision: Option<i64>,
    /// Why core holds a newer config back from the edge, while it does.
    pub config_held: Option<crate::edges::publish::Held>,
    /// When core first published that config.
    pub config_published_at: Option<String>,
    /// The manifest core serves the edge now: the config, envelope, targets and requests it
    /// names (decision record 0131).
    pub manifest: Option<String>,
    pub manifest_published_at: Option<String>,
    /// The secrets envelope core serves the edge now.
    pub secrets: Option<String>,
    pub missing_heads: Vec<String>,
    pub missing_verdict_sets: Vec<String>,
    pub missing_secrets: Vec<String>,
    /// Secrets the edge's config references whose source can't answer now: the edge keeps the
    /// values it has.
    pub unavailable_secrets: Vec<String>,
    /// The edge's config references secrets, and the edge hasn't reported the key they are
    /// sealed to: none are sent until it does.
    pub secrets_waiting_for_key: bool,
    pub release: Option<Value>,
    /// The release the edge runs against the one core offers it.
    pub release_state: ReleaseState,
    pub named: Vec<NamedVersion>,
    /// Every version core names for the edge against what the edge runs: published or applied,
    /// and why not yet (#119).
    pub rollout: crate::edges::rollout::Rollout,
    /// The edge's own account of the newest config object it knows (`have.activation`): the
    /// object runs, is being activated, failed and is retried, or is refused. `None` from an
    /// edge that doesn't report it.
    pub activation: Option<picket_api::session::ActivationStatus>,
    /// What the edge last reported it keeps.
    pub have: Value,
    /// The versions the edge reports active, and those before them.
    pub versions: Option<Value>,
    pub ready_version: Option<String>,
    pub requests: Vec<crate::edges::requests::RequestView>,
    pub update: Option<UpdateRecord>,
    /// The network interfaces the edge reports, and how current they are.
    pub interfaces: crate::edges::interfaces::InterfacesView,
    pub events: Vec<EventView>,
}

/// Builds `edge`'s status view.
pub async fn view(state: &SharedState, edge: &str) -> CoreResult<EdgeStatusView> {
    let model = state.config.model().await?;
    let def = model
        .edges
        .get(edge)
        .ok_or_else(|| CoreError::NotFound(format!("no edge {edge:?}")))?
        .clone();
    let live = state.edges.hub.live_with_hello_for(edge, &def.key);
    let now = state.clock.now();
    let current = crate::edges::interfaces::current(&live);
    let (published, mut decision) = state
        .edges
        .publisher
        .served_for(edge, &def.key)
        .unwrap_or_default();
    let (e1, applied) = (edge.to_string(), live.applied.clone());
    let failed = crate::edges::rollout::failed_part(&live);
    let held = decision.held.as_ref().map(|h| h.message.clone());
    let offered = state.edges.releases.offer().map(|o| o.version);
    let names_seen = live.heartbeat.as_ref().and_then(|h| h.sensor.clone());
    let reader = live.heartbeat.as_ref().and_then(|h| h.name_reader.clone());
    let reads_names = def.settings.name_reader;
    let (named, requests, events, sensor, name_reader, failed, held) = state
        .db
        .read(move |c| {
            let mut st = c.prepare(
                "SELECT kind, target, id, named_at, active_at FROM edge_named WHERE edge_id = ?1 ORDER BY kind, target",
            )?;
            let named = st
                .query_map([&e1], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, Option<String>>(4)?,
                    ))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            // Retired requests show as such (#154); an install request for a release core no
            // longer offers is retired by the next render, and until then pending no more.
            let requests: Vec<_> = crate::edges::requests::views(c, &e1, &applied)?
                .into_iter()
                .filter(|r| {
                    r.kind != crate::edges::requests::kind::INSTALL_NOW
                        || r.version == offered
                        || r.state == crate::edges::requests::RequestState::Retired
                })
                .collect();
            // The newest events, of which `tls_version_refused` (up to one per listener and
            // device an hour) takes at most its own share, so the others stay in view.
            let mut events = Vec::new();
            for (sql, limit) in [
                (
                    "SELECT at, kind, detail_json FROM edge_events WHERE edge_id = ?1 AND kind NOT IN (?2, 'blocked_name_reached') ORDER BY at DESC LIMIT ?3",
                    PAGE_EVENTS,
                ),
                (
                    "SELECT at, kind, detail_json FROM edge_events WHERE edge_id = ?1 AND kind = ?2 ORDER BY at DESC LIMIT ?3",
                    PAGE_TLS_REFUSALS,
                ),
            ] {
                let mut st = c.prepare(sql)?;
                let rows = st.query_map(params![e1, event_kind::TLS_VERSION_REFUSED, limit], |r| {
                    Ok(EventView {
                        at: r.get(0)?,
                        kind: r.get(1)?,
                        detail: r
                            .get::<_, Option<String>>(2)?
                            .and_then(|s| serde_json::from_str(&s).ok())
                            .unwrap_or(Value::Null),
                    })
                })?;
                events.extend(rows.collect::<rusqlite::Result<Vec<_>>>()?);
            }
            events.sort_by(|a, b| b.at.cmp(&a.at));
            let name_reader = reads_names
                .then(|| super::sensor::reader_view(c, &e1, reader, names_seen.clone()))
                .transpose()?;
            let sensor = super::sensor::view(c, &e1, names_seen)?;
            let failed = failed.map(|f| names::reason(Some(c), &f));
            let held = held.map(|m| names::held(Some(c), &m));
            Ok::<_, CoreError>((named, requests, events, sensor, name_reader, failed, held))
        })
        .await?;
    let rows: Vec<crate::edges::rollout::Named> = named
        .iter()
        .cloned()
        .map(
            |(kind, target, id, named_at, active_at)| crate::edges::rollout::Named {
                kind,
                target,
                id,
                named_at,
                active_at,
            },
        )
        .collect();
    let rollout = crate::edges::rollout::derive(&rows, &live, current, failed.as_deref());
    if let (Some(h), Some(message)) = (&mut decision.held, held) {
        h.message = message.into();
    }
    let named = named
        .into_iter()
        .map(|(kind, target, id, named_at, active_at)| {
            let start = crate::util::parse_ts(&named_at).unwrap_or(now);
            let end = active_at
                .as_deref()
                .and_then(crate::util::parse_ts)
                .unwrap_or(now);
            let lag_s = (end - start).as_millis().max(0) as f64 / 1000.0;
            let active = active_at.is_some();
            NamedVersion {
                kind,
                target,
                id,
                named_at,
                lag_s,
                state: if active {
                    NamedState::Active
                } else {
                    NamedState::Pending
                },
                completed_lag_s: active.then_some(lag_s),
                pending_age_s: (!active).then_some(lag_s),
                active_at,
            }
        })
        .collect();
    let (offline_since, alert_after_s) = offline_accounting(state, edge, def.created_at.as_deref());
    Ok(EdgeStatusView {
        edge: edge.to_string(),
        name: def.name.clone(),
        online: offline_since.is_none(),
        last_seen: live.last_seen.map(|t| crate::util::ts(&t)),
        offline_since: offline_since.map(|t| crate::util::ts(&t)),
        alert_after_s,
        session: state.edges.hub.session(edge),
        hello: live.hello.clone(),
        heartbeat: live
            .heartbeat
            .as_ref()
            .and_then(|h| serde_json::to_value(&**h).ok()),
        diag_log: live.heartbeat.as_ref().and_then(|h| h.diag_log.clone()),
        sensor,
        name_reader,
        guard: live.heartbeat.as_ref().and_then(|h| h.guard.clone()),
        dns_endpoints: live
            .heartbeat
            .as_ref()
            .map(|h| h.dns_endpoints.clone())
            .unwrap_or_default(),
        conditions: live.conditions.iter().filter_map(condition_view).collect(),
        external_health: live.external_health.clone(),
        ap_guard: live.applied.ap_guard.clone(),
        config: published.as_ref().map(|p| p.config_id.clone()),
        config_revision: published.as_ref().and_then(|p| p.config_revision),
        config_held: decision.held,
        config_published_at: published.as_ref().map(|p| p.config_published_at.clone()),
        manifest: published.as_ref().map(|p| p.id.clone()),
        manifest_published_at: published.as_ref().map(|p| p.published_at.clone()),
        secrets: published
            .as_ref()
            .and_then(|p| p.envelope.as_ref().map(|e| e.id.clone())),
        unavailable_secrets: published
            .as_ref()
            .map(|p| p.unavailable_secrets.clone())
            .unwrap_or_default(),
        secrets_waiting_for_key: published.as_ref().is_some_and(|p| p.waiting_for_key),
        missing_heads: published
            .as_ref()
            .map(|p| p.missing_heads.clone())
            .unwrap_or_default(),
        missing_verdict_sets: published
            .as_ref()
            .map(|p| p.missing_verdict_sets.clone())
            .unwrap_or_default(),
        missing_secrets: published
            .as_ref()
            .map(|p| p.missing_secrets.clone())
            .unwrap_or_default(),
        release: match &decision.update {
            Some(u) => u.release.as_ref(),
            None => published.as_ref().and_then(|p| p.manifest.release.as_ref()),
        }
        .and_then(|r| serde_json::to_value(r).ok()),
        release_state: release_state(
            live.hello.as_ref(),
            // The release for this edge's architecture, as the offer would name it.
            state
                .edges
                .releases
                .offer()
                .filter(|o| {
                    live.hello
                        .as_ref()
                        .is_some_and(|h| o.manifests.contains_key(&h.arch))
                })
                .map(|o| o.version)
                .as_deref(),
            def.settings.auto_update,
        ),
        named,
        rollout,
        activation: live
            .have
            .activation
            .as_ref()
            .map(|a| crate::edges::rollout::shown(a, now)),
        have: serde_json::to_value(&live.have).unwrap_or(Value::Null),
        versions: live.versions.as_ref().and_then(|v| serde_json::to_value(v).ok()),
        ready_version: live.heartbeat.as_ref().and_then(|h| h.ready_version.clone()),
        requests,
        update: live.update.clone(),
        interfaces: crate::edges::interfaces::view(&live, current),
        events,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #1410: `since` goes onto core's clock as how long the edge says a condition has held,
    /// whichever way the edge's clock is off; one the last report carried keeps its `since`.
    #[test]
    fn a_shown_condition_has_a_detail_only_if_the_edge_gave_one() {
        let shown = |detail: Option<Value>| {
            condition_view(&Condition {
                kind: condition_kind::START_FALLBACK.into(),
                key: None,
                since: Timestamp::UNIX_EPOCH,
                detail,
            })
            .unwrap()
        };
        assert_eq!(shown(None).get("detail"), None);
        let named = json!({"reason": "in Ads", "resources": [{"kind": "bundle", "id": "b1"}]});
        assert_eq!(shown(Some(named))["detail"], json!({"reason": "in Ads"}));
        assert_eq!(shown(Some(json!("text")))["detail"], "text");
    }

    #[test]
    fn conditions_are_dated_on_cores_clock_by_how_long_they_have_held() {
        let t = |s: &str| -> Timestamp { s.parse().unwrap() };
        let cond = |kind: &str, since: Timestamp| Condition {
            kind: kind.into(),
            key: Some("k".into()),
            since,
            detail: None,
        };
        let now = t("2026-06-01T12:00:00Z");
        let mut list = vec![
            // Clock ten minutes behind: held 5 s.
            cond("a", t("2026-06-01T11:49:55Z")),
            // A `since` after the report's time: just begun.
            cond("b", t("2026-06-01T11:50:30Z")),
            // A span past the epoch.
            cond("c", t("0001-01-01T00:00:00Z")),
        ];
        rebase_conditions(&mut list, t("2026-06-01T11:50:00Z"), now, &[]);
        let since: Vec<Timestamp> = list.iter().map(|c| c.since).collect();
        assert_eq!(since, [t("2026-06-01T11:59:55Z"), now, Timestamp::UNIX_EPOCH]);
        // Clock ten minutes ahead: held 5 s.
        let mut ahead = vec![cond("a", t("2026-06-01T12:09:55Z"))];
        rebase_conditions(&mut ahead, t("2026-06-01T12:10:00Z"), now, &[]);
        assert_eq!(ahead[0].since, t("2026-06-01T11:59:55Z"));
        // Held an hour before the edge reconnected: still an hour on core's clock.
        let mut long = vec![cond("a", t("2026-06-01T10:50:00Z"))];
        rebase_conditions(&mut long, t("2026-06-01T11:50:00Z"), now, &[]);
        assert_eq!(long[0].since, t("2026-06-01T11:00:00Z"));
        // The next report, a moment later in transit: the `since` core gave it stays; another
        // key of the kind is new.
        let mut next = vec![cond("a", t("2026-06-01T11:49:56Z")), {
            let mut c = cond("a", t("2026-06-01T11:50:00Z"));
            c.key = Some("other".into());
            c
        }];
        let later = t("2026-06-01T12:00:01.5Z");
        rebase_conditions(&mut next, t("2026-06-01T11:50:01Z"), later, &list);
        assert_eq!(next[0].since, t("2026-06-01T11:59:55Z"));
        assert_eq!(next[1].since, t("2026-06-01T12:00:00.5Z"));
    }

    #[test]
    fn firmware_versions() {
        assert_eq!(
            parse_firmware("UCGF.ipq9574.v6.0.17.0d2a1b3.240611.1525"),
            Some(("UCGF".into(), vec![6, 0, 17]))
        );
        assert_eq!(
            parse_firmware("UCGF.ipq9574.v6.1.0"),
            Some(("UCGF".into(), vec![6, 1, 0]))
        );
        assert!(parse_firmware("garbage").is_none());
        // An example: the real floor is in packaging/firmware.json.
        let mins = vec![crate::settings::FirmwareMin {
            target: "UCGF".into(),
            min: "100.2.10".into(),
        }];
        assert!(firmware_problem(Some("UCGF.ipq9574.v100.2.10.x"), &mins).is_none());
        assert!(
            firmware_problem(Some("UCGF.ipq9574.v100.3.0.x"), &mins).is_none(),
            "never for a newer version"
        );
        assert!(firmware_problem(Some("UCGF.ipq9574.v100.2.9.x"), &mins).is_some());
        assert!(
            firmware_problem(Some("UDMP.al324.v4.0.0.x"), &mins).is_some(),
            "no minimum for the target"
        );
        assert!(firmware_problem(Some("???"), &mins).is_some());
        assert!(firmware_problem(None, &mins).is_some());
    }

    #[test]
    fn redirect_and_layout_titles_name_the_networks_and_why() {
        let cond = |kind: &str, key: &str, detail: Option<Value>| Condition {
            kind: kind.into(),
            key: Some(key.into()),
            since: Timestamp::UNIX_EPOCH,
            detail,
        };
        let t = condition_title(&cond("redirect_missing", "ipv6", None), "gw");
        assert_eq!(
            t,
            "Edge gw: Picket can't verify that every ipv6 DNS query is intercepted; clients there may use \
             another resolver and bypass its DNS filtering"
        );
        assert!(!t.contains("monitor and off"), "{t}");
        let t = condition_title(
            &cond(
                "redirect_missing",
                "ipv4",
                Some(
                    json!({"interfaces": ["br0", "br10"], "reason": "the ipv4 nat table can't be read (exec_timeout)"}),
                ),
            ),
            "gw",
        );
        assert!(
            t.contains("every ipv4 DNS query on br0, br10 is intercepted (the ipv4 nat table can't be read (exec_timeout))"),
            "{t}"
        );
        let t = condition_title(
            &cond(
                "fw_layout_unknown",
                "br0",
                Some(json!({"ipv6": "the ipv6 filter table can't be read (exec_timeout)"})),
            ),
            "gw",
        );
        assert_eq!(
            t,
            "Edge gw: no place for the firewall check on br0 (ipv6: the ipv6 filter table can't be read (exec_timeout)); \
             where UniFi blocks this network by default, its clients may not be able to open new connections"
        );
        let c = cond(
            "fw_layout_unknown",
            "br0",
            Some(json!({"ipv4": "set_type:hash:mac"})),
        );
        assert!(condition_title(&c, "gw").contains("br0 (ipv4: set_type:hash:mac); where"));
        let steps = condition_steps(&c, &dns(5335)).unwrap();
        assert!(steps.contains("DNS goes on answering"), "{steps}");
        assert!(steps.contains("change, move or remove"), "{steps}");
    }

    /// UniFi's own jump to the guest portal can't be moved or removed, so the step says what helps.
    #[test]
    fn enforce_on_a_guest_network_says_what_to_do() {
        let c = |reason: &str| Condition {
            kind: "fw_layout_unknown".into(),
            key: Some("br20".into()),
            since: Timestamp::UNIX_EPOCH,
            detail: Some(json!({ "ipv4": reason })),
        };
        let portal =
            c("UniFi's guest portal decides after its firewall policies, so Enforce can't work here");
        assert!(condition_title(&portal, "gw").contains("UniFi's guest portal decides"));
        let steps = condition_steps(&portal, &dns(5335)).unwrap();
        for part in [
            "Hotspot",
            "Use Monitor or Off",
            "another zone",
            "no internet access",
        ] {
            assert!(steps.contains(part), "{part}: {steps}");
        }
        assert!(!steps.contains("change, move or remove"), "{steps}");
        let other = condition_steps(&c("a jump to X below the block in Y"), &dns(5335)).unwrap();
        assert!(other.contains("change, move or remove"), "{other}");
    }

    fn dns(port: u16) -> crate::settings::EdgeDnsSettings {
        crate::settings::EdgeDnsSettings {
            port,
            ..Default::default()
        }
    }

    #[test]
    fn an_edge_that_cant_open_its_dns_port_says_so() {
        let c = |key: &str| Condition {
            kind: "listener_failed".into(),
            key: Some(key.into()),
            since: Timestamp::UNIX_EPOCH,
            detail: Some(json!("bind udp [::]:5335: Address already in use")),
        };
        assert_eq!(
            condition_title(&c("dns"), "gw"),
            "Edge gw: it doesn't answer plain DNS: bind udp [::]:5335: Address already in use"
        );
        assert!(condition_title(&c("doh"), "gw").contains("doesn't answer DNS over HTTPS"));
        for (key, port, setting) in [
            ("dns", 5400, "\"Gateway DNS port\""),
            ("dot", 853, "\"Gateway DNS over TLS port\""),
            ("doh", 9853, "\"Gateway DNS over HTTPS port\""),
        ] {
            let steps = condition_steps(&c(key), &dns(5400)).unwrap();
            assert!(steps.contains(&format!("holds port {port}")), "{steps}");
            assert!(steps.contains(setting), "{steps}");
            // The edge keeps its earlier port for plain DNS only.
            assert_eq!(steps.contains("goes on at the old port"), key == "dns", "{steps}");
        }
    }

    #[test]
    fn an_edge_that_cannot_manage_any_ap_guard_names_the_cause_on_the_gateway() {
        let c = |key: &str, detail: Value| Condition {
            kind: "ap_guard_deploy_failed".into(),
            key: Some(key.into()),
            since: Timestamp::UNIX_EPOCH,
            detail: Some(detail),
        };
        let own = c(
            "receiver",
            json!({"error": "reading state.json: Permission denied (os error 13)"}),
        );
        assert_eq!(
            condition_title(&own, "gw"),
            "Edge gw: it can't manage picket-unifi-guard on any access point: reading state.json: Permission \
             denied (os error 13)"
        );
        let steps = condition_steps(&own, &dns(5335)).unwrap();
        assert!(
            steps.contains("chown -R picket:picket") && !steps.contains("SSH"),
            "{steps}"
        );
        let ap = c("02:00:00:00:00:01", json!({"name": "Hall"}));
        assert_eq!(
            condition_title(&ap, "gw"),
            "Edge gw: AP guard deployment failed for Hall"
        );
        assert!(condition_steps(&ap, &dns(5335)).unwrap().contains("SSH"));
    }

    #[test]
    fn redirect_steps_for_the_ipv6_reject_and_an_unreadable_table() {
        let c = |key: &str, detail: Option<Value>| Condition {
            kind: "redirect_missing".into(),
            key: Some(key.into()),
            since: Timestamp::UNIX_EPOCH,
            detail,
        };
        let s = condition_steps(&c("ipv6", Some(json!({"interfaces": ["br0"]}))), &dns(5335)).unwrap();
        assert!(s.contains("IPv6 DNS reject") && s.contains("(br0)"), "{s}");
        assert!(!s.contains("Destination NAT"), "{s}");
        let moved = json!({"interfaces": ["br0"], "reason": "a NAT rule"});
        let s = condition_steps(&c("ipv6", Some(moved)), &dns(5335)).unwrap();
        assert!(s.contains("no IPv6 NAT rule") && s.contains("(br0)"), "{s}");
        let s = condition_steps(
            &c("ipv4", Some(json!({"interfaces": ["br0"], "reason": "x"}))),
            &dns(5335),
        )
        .unwrap();
        assert!(s.contains("couldn't check ipv4 DNS interception"), "{s}");
        let s = condition_steps(&c("ipv4", Some(json!({"interfaces": ["br0"]}))), &dns(5400)).unwrap();
        assert!(s.contains("at port 5400"), "{s}");
        assert!(s.contains("(br0)"), "{s}");
        let s = condition_steps(&c("ipv4", Some(json!({"interfaces": ["br0"]}))), &dns(5335)).unwrap();
        assert!(s.contains("Destination NAT rule"), "{s}");
        assert!(s.contains("(br0)"), "{s}");
        assert!(!s.contains("monitor and off"), "{s}");
        let no_detail = condition_steps(&c("ipv4", None), &dns(5335)).unwrap();
        assert!(!no_detail.contains("()"), "{no_detail}");
    }

    #[test]
    fn a_list_file_the_ssd_does_not_take_says_what_to_do() {
        let c = |state: &str| Condition {
            kind: "bundles_off_ssd".into(),
            key: Some("copy".into()),
            since: Timestamp::UNIX_EPOCH,
            detail: Some(json!({"state": state, "reason": "store"})),
        };
        let title = bundles_off_ssd_title("copy", c("ssd_incomplete").detail.as_ref());
        assert!(title.contains("aren't all on its SSD"), "{title}");
        let steps = condition_steps(&c("ssd_incomplete"), &dns(5335)).unwrap();
        for part in ["goes on filtering", "older configuration", "free space on it"] {
            assert!(steps.contains(part), "{steps}");
        }
        assert!(condition_steps(&c("in_use"), &dns(5335)).is_none());
    }

    #[test]
    fn condition_kinds_map_to_alerts() {
        for k in [
            "upstream_down",
            "redirect_missing",
            "helper_unreachable",
            "unifi_conflict",
            "listener_failed",
            "ssd_unavailable",
            "memory_low",
            "fw_set_full",
            "spool_evicting",
            "helper_disabled",
            "fw_layout_unknown",
            "fw_catch_all",
            "fw_drift",
            "firmware_check_failed",
            "cold_unchecked",
            "secrets_unavailable",
            "oom_killed",
            "start_fallback",
            "diag_off_ssd",
            "spool_off_ssd",
            "bundles_off_ssd",
            "proxy_unreachable",
            "unifi_assignment",
            "unifi_controller",
            "unifi_assignment_conflict",
            "unifi_nat",
            "external_health_failed",
            "external_health_repaired",
            "name_reader_down",
            "state_not_saved",
            "update_result_unread",
            "ap_guard_deploy_failed",
            "ap_guard_left_behind",
        ] {
            let alert = condition_alert(k).unwrap().0.kind();
            assert!(crate::alerts::is_known_kind(alert), "{alert}");
            // Every report resolves the open alerts of these kinds it doesn't carry.
            assert!(CONDITION_ALERT_KINDS.contains(&alert), "{alert}");
        }
        assert!(condition_alert("future_kind").is_none());
        // The UI is told how severe each is, as its alert is.
        for (kind, key, severity) in [
            ("start_fallback", None, json!("critical")),
            ("upstream_down", Some("up"), json!("warning")),
            ("listener_failed", Some("dot"), json!("warning")),
            ("listener_failed", Some(DNS_LISTENER), json!("critical")),
            ("future_kind", None, Value::Null),
        ] {
            let view = condition_view(&Condition {
                kind: kind.into(),
                key: key.map(Into::into),
                since: Timestamp::UNIX_EPOCH,
                detail: None,
            })
            .unwrap();
            assert_eq!((&view["kind"], &view["severity"]), (&json!(kind), &severity));
        }
        assert_eq!(CONDITION_ALERT_KINDS.len(), 33);

        for (detail, why) in [
            (json!({"crashes": 3}), "3 crashes in a row"),
            (json!({"reason": "no such module"}), "can't run (no such module)"),
        ] {
            let title = condition_title(
                &Condition {
                    kind: "start_fallback".into(),
                    key: None,
                    since: Timestamp::UNIX_EPOCH,
                    detail: Some(detail),
                },
                "edge-1",
            );
            assert!(
                title.contains("DNS is off on purpose") && title.contains(why),
                "{title}"
            );
        }

        for (key, ahead_s, needle) in [
            (
                "clock_ahead",
                json!(365 * 86_400),
                "its clock seems to be about 365 days ahead, so",
            ),
            (
                "clock_ahead",
                json!(26 * 3600),
                "its clock seems to be about 26 hours ahead, so",
            ),
            ("clock_ahead", json!(3600), "its clock seems to be ahead, so"),
            ("expired", Value::Null, "its UniFi assignment expired"),
        ] {
            let c = Condition {
                kind: "unifi_assignment".into(),
                key: Some(key.into()),
                since: Timestamp::UNIX_EPOCH,
                detail: Some(json!({"expires_at": 1, "ahead_s": ahead_s})),
            };
            let title = condition_title(&c, "edge-1");
            assert!(title.contains(needle), "{title}");
            let steps = condition_steps(&c, &crate::settings::EdgeDnsSettings::default());
            assert_eq!(steps.is_some(), key == "clock_ahead", "{key}");
        }

        let title = condition_title(
            &Condition {
                kind: "unifi_nat".into(),
                key: Some("untracked".into()),
                since: Timestamp::UNIX_EPOCH,
                detail: Some(json!({"count": 1})),
            },
            "edge-1",
        );
        assert!(title.contains("PicketEdge:"), "{title}");
        assert!(
            title.contains("cleanup-unifi --include-untracked --yes"),
            "{title}"
        );

        let title = condition_title(
            &Condition {
                kind: "unifi_nat".into(),
                key: Some("dns_firewall_redirect_blocked".into()),
                since: Timestamp::UNIX_EPOCH,
                detail: Some(json!({"count": 1, "blocked": [
                    {"zone": "Hotspot", "networks": ["Guest", "Cafe"], "ports": [5335], "why": "refused (http_400)"},
                ]})),
            },
            "edge-1",
        );
        assert_eq!(
            title,
            "Edge edge-1: UniFi's firewall may block DNS of networks redirected to Picket. Guest, Cafe (zone \
             Hotspot, IPv4): refused (http_400). They need a UniFi policy from Hotspot to Gateway that allows TCP and \
             UDP to port 5335 on the gateway, above any that blocks it"
        );

        for (key, needle) in [
            ("dns_firewall_failed", "DNS/DoT/DoH"),
            ("dns_firewall_dpi_disabled", "DPI"),
            ("dns_firewall_unknown_field", "a setting it doesn't know"),
            ("dns_firewall_unsupported", "zone-based firewall"),
            ("conflict", "another UniFi NAT rule"),
            (
                "dns_firewall_untracked",
                "cleanup-unifi --include-untracked --yes",
            ),
        ] {
            let t = condition_title(
                &Condition {
                    kind: "unifi_nat".into(),
                    key: Some(key.into()),
                    since: Timestamp::UNIX_EPOCH,
                    detail: None,
                },
                "edge-1",
            );
            assert!(t.contains(needle), "{key}: {t}");
        }
    }

    #[test]
    fn controller_writes_changed_ignores_pruning_and_timestamp_only_updates() {
        use picket_api::unifi::{ControllerError, WriteResult, WriteState};

        let make = |writes: Vec<(&str, WriteResult)>| {
            let mut hb = Heartbeat::default();
            for (id, res) in writes {
                hb.applied.controller_writes.insert(id.into(), res);
            }
            hb
        };
        let res = |state: WriteState, created: Option<&str>, error: Option<&str>, at: i64| WriteResult {
            state,
            error: error.map(|c| ControllerError::new(c, "detail")),
            created: created.map(str::to_owned),
            at,
        };

        let empty = make(vec![]);
        let w1_acc = make(vec![("w1", res(WriteState::Accepted, Some("g1"), None, 100))]);
        let w1_acc_later = make(vec![("w1", res(WriteState::Accepted, Some("g1"), None, 120))]);
        let w1_ver = make(vec![("w1", res(WriteState::Verified, Some("g1"), None, 120))]);
        let w1_w2 = make(vec![
            ("w1", res(WriteState::Verified, Some("g1"), None, 120)),
            ("w2", res(WriteState::Failed, None, Some("unsupported"), 121)),
        ]);

        assert!(!controller_writes_changed(None, &empty));
        assert!(controller_writes_changed(None, &w1_acc));
        assert!(controller_writes_changed(Some(&empty), &w1_acc));
        assert!(
            !controller_writes_changed(Some(&w1_acc), &w1_acc_later),
            "timestamp-only bump must not trigger an early store"
        );
        assert!(controller_writes_changed(Some(&w1_acc), &w1_ver));
        assert!(controller_writes_changed(Some(&w1_ver), &w1_w2));
        assert!(
            !controller_writes_changed(Some(&w1_w2), &w1_ver),
            "pruning a finished write must not trigger an early store"
        );
        assert!(
            !controller_writes_changed(Some(&w1_ver), &empty),
            "pruning all finished writes must not trigger an early store"
        );
    }

    fn fw_catch_all(key: &str, found: &str) -> Condition {
        Condition {
            kind: "fw_catch_all".into(),
            key: Some(key.into()),
            since: Timestamp::UNIX_EPOCH,
            detail: Some(json!(found)),
        }
    }

    #[test]
    fn fw_catch_all_says_what_is_wrong_with_the_block() {
        let missing = "'s catch-all isn't a Block All policy with action Reject";
        let early = "'s Block All stands above other policies, so Picket can't open anything";
        let silent = "'s block drops connections without a reply, so refused ones time out";
        for (key, subject) in [
            ("br0:ipv4", "br0 (IPv4)"),
            ("br0:ipv6", "br0 (IPv6)"),
            ("br0", "br0"),
        ] {
            // Some or all traffic isn't refused, against a complete block that only stays silent.
            for (found, severity, title, step) in [
                ("allow", Severity::Critical, missing, "Add a Block All policy"),
                ("partial", Severity::Critical, missing, "Add a Block All policy"),
                (
                    "early",
                    Severity::Warning,
                    early,
                    "move the Block All policy below",
                ),
                ("drop", Severity::Warning, silent, "Use the action Reject"),
            ] {
                let c = fw_catch_all(key, found);
                assert_eq!(condition_severity(&c), Some(severity), "{found}");
                assert_eq!(
                    condition_title(&c, "gw"),
                    format!("Edge gw: {subject}{title}"),
                    "{found}"
                );
                let steps = condition_steps(&c, &dns(5335)).unwrap();
                assert!(
                    steps.contains(step) && steps.contains(subject),
                    "{found}: {steps}"
                );
            }
        }
    }

    /// The alert about a new version that the edge can't take (#2870): not for a try that fails once, then with
    /// what stays in use and, while the edge holds another UniFi assignment than core names, until when.
    #[test]
    fn a_failed_activation_says_what_stays_in_use_and_until_when() {
        use picket_api::session::{ActivationFailure, ActivationState, ActivationStatus};
        let dir = tempfile::tempdir().unwrap();
        let opts = crate::db::DbOptions::core(dir.path());
        crate::db::schema::create_fresh(&opts, &crate::db::schema::CORE).unwrap();
        let db = crate::db::Db::open(opts).unwrap();
        let alerts = Alerts::new(db, crate::state::UiEvents::new(), Arc::default());
        let mut conn = rusqlite::Connection::open_in_memory().unwrap();
        crate::db::schema::create(&mut conn, &crate::db::schema::CORE).unwrap();
        let tx = conn.transaction().unwrap();
        let id = |s: &str| picket_api::ids::object_id(s.as_bytes());
        tx.execute(
            "INSERT INTO unifi_edge_state(edge_id, assignment_id) VALUES ('e1', ?1)",
            [id("a2")],
        )
        .unwrap();
        tx.execute(
            "INSERT INTO edge_configs(edge_id, config_id, published_at, body_json) VALUES ('e1', ?1, 'x', '{}')",
            [id("c2")],
        )
        .unwrap();
        let began = Timestamp::from_second(1_800_000_000).unwrap();
        // A report `after_s` seconds into a failure of `component`, holding assignment `held`.
        let report = |component: &str, head: &str, after_s: i64, held: Option<&str>| Heartbeat {
            ts: began + jiff::SignedDuration::from_secs(after_s),
            boot: "b1".into(),
            versions: Some(Versions {
                config: "c1".into(),
                ..Default::default()
            }),
            have: Have {
                assignment: held.map(|a| picket_api::unifi::AssignmentLease {
                    id: id(a),
                    observed_at: began.as_second(),
                    expires_at: began.as_second() + 86_400,
                    read_id: None,
                }),
                activation: Some(ActivationStatus {
                    state: ActivationState::Retrying,
                    failure: Some(ActivationFailure {
                        component: component.into(),
                        head: Some(id(head)),
                        stage: "fetch".into(),
                        reason: "core doesn't answer".into(),
                        since: began,
                        at: began,
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            },
            ..Default::default()
        };
        let mut ch = Changes::default();
        // The title of the open alert of `target` after `hb`. Core's clock is an hour behind the edge's.
        let mut title = |hb: &Heartbeat, target: &str| {
            let ctx = AlertApply {
                alerts: &alerts,
                edge_id: "e1",
                edge_name: "home",
                now: hb.ts - jiff::SignedDuration::from_hours(1),
            };
            let failing = activation_alert(&ctx, &tx, hb, None).unwrap();
            let v = hb.versions.as_ref().unwrap();
            resolve_activations_in(&alerts, &tx, "e1", hb, v, failing.as_ref(), &mut ch).unwrap();
            let raised = "SELECT count FROM alerts WHERE dedupe_key = ?1";
            if let Some(spec) = &failing {
                let since = Some(ctx.now - hb.ts.duration_since(began));
                let delay = Duration::from_secs(60);
                if alerts
                    .condition_in(&tx, spec, since, delay, ctx.now, &mut ch)
                    .unwrap()
                {
                    alerts.refresh_open_in(&tx, spec, &mut ch).unwrap();
                    let n: i64 = tx.query_row(raised, [&spec.dedupe_key], |r| r.get(0)).unwrap();
                    assert_eq!(n, 1, "raised once");
                }
            }
            let open = "SELECT title FROM alerts WHERE dedupe_key = ?1 AND state = 'open'";
            tx.query_row(open, [format!("edge_activation_failed:e1:{target}")], |r| {
                r.get::<_, String>(0)
            })
            .optional()
            .unwrap()
        };
        let config = format!("config:{}", id("c2"));
        assert_eq!(title(&report("config", "c2", 59, Some("a1")), &config), None);
        assert_eq!(
            title(&report("config", "c2", 60, Some("a1")), &config).unwrap(),
            "Edge home can't put its new configuration into service; the settings before it stay in use. \
             DNS on its UniFi networks stops at 16 Jan 2027 08:00 UTC if this lasts until then"
        );
        // Core renews the assignment it names itself.
        assert_eq!(
            title(&report("config", "c2", 61, Some("a2")), &config).unwrap(),
            "Edge home can't put its new configuration into service; the settings before it stay in use"
        );
        let mut leftover = report("config", "c2", 62, Some("a2"));
        leftover.have.unfinished_attempt = true;
        assert_eq!(
            title(&leftover, &config).unwrap(),
            "Edge home can't put its new configuration into service"
        );
        assert_eq!(
            title(&report("assignment", "a2", 59, Some("a1")), "assignment"),
            None
        );
        assert_eq!(
            title(&report("assignment", "a2", 60, Some("a1")), "assignment").unwrap(),
            "Edge home can't put its new UniFi assignment into service; the settings before it stay in use. \
             DNS on its UniFi networks stops at 16 Jan 2027 08:00 UTC if this lasts until then"
        );
        assert_eq!(
            title(&report("assignment", "a2", 90_000, None), "assignment").unwrap(),
            "Edge home can't put its new UniFi assignment into service. It refuses DNS on its UniFi networks"
        );
        // The old one's lease ended, or another controller ended it, while the configuration still fails.
        let mut closed = report("config", "c2", 90_000, None);
        closed.conditions = vec![Condition {
            kind: condition_kind::UNIFI_ASSIGNMENT.into(),
            key: Some("missing".into()),
            since: began,
            detail: None,
        }];
        assert_eq!(
            title(&closed, &config).unwrap(),
            "Edge home can't put its new configuration into service. It refuses DNS on its UniFi networks"
        );
        // The running config's own failure, as with a list that doesn't fit, stays while the edge reports it.
        let mut own = report("config", "c2", 63, Some("a2"));
        own.versions.as_mut().unwrap().config = picket_api::ids::short_id(&id("c2")).to_owned();
        for _ in 0..2 {
            assert!(title(&own, &config).is_some());
        }
        own.have.activation.as_mut().unwrap().state = ActivationState::Applied;
        assert_eq!(title(&own, &config), None);
        // A manifest the edge refuses is of no target that core knows.
        let mut refused = report("config", "c2", 64, Some("a2"));
        refused
            .have
            .activation
            .as_mut()
            .unwrap()
            .failure
            .as_mut()
            .unwrap()
            .head = None;
        assert!(title(&refused, "other").is_some());
        refused.have.activation.as_mut().unwrap().state = ActivationState::Applied;
        assert_eq!(title(&refused, "other"), None);
        let mut taken = report("assignment", "a2", 90_001, Some("a2"));
        taken.have.activation = None;
        assert_eq!(title(&taken, "assignment"), None);
    }

    /// A controller the edge can't read ends DNS once its assignment does, so the alert says when, and then
    /// that it has; for a site too large it says how large, and what to do.
    #[test]
    fn a_failed_controller_read_says_when_dns_ends() {
        let now = Timestamp::from_second(1_800_000_000).unwrap();
        let condition = |kind: &str, key: &str, detail: &str| Condition {
            kind: kind.into(),
            key: Some(key.into()),
            since: now,
            detail: Some(json!({"detail": detail})),
        };
        let alert = |list: &[Condition], lease_ends: Option<i64>| {
            let ctx = ConditionContext {
                edge: "e1".into(),
                name: "Home".into(),
                settings: Default::default(),
                core_clock: false,
                lease_ends: lease_ends.map(|s| now + jiff::SignedDuration::from_secs(s)),
            };
            let spec = ctx.alerts(list).remove(0).spec;
            (spec.title, spec.details["steps"].as_str().map(str::to_owned))
        };
        let large = condition(
            condition_kind::UNIFI_CONTROLLER,
            "truncated",
            "clients: 8292 connected or in a client group, over 8192",
        );
        let (title, steps) = alert(std::slice::from_ref(&large), Some(3600));
        assert_eq!(
            title,
            "Edge Home: Picket can't read its whole UniFi site (clients: 8292 connected or in a client group, over 8192); \
             without a complete read it refuses DNS from 15 Jan 2027 09:00 UTC"
        );
        assert!(steps.unwrap().contains("out of their client groups"));
        // Once the assignment has ended, and where there never was one, the edge reports no lease.
        for (key, says) in [
            ("expired", "it refuses DNS until a complete read"),
            ("missing", "it refuses DNS until a complete read"),
            ("clock_ahead", "it refuses DNS"),
            ("unverifiable", "it refuses DNS"),
        ] {
            let ended = condition(condition_kind::UNIFI_ASSIGNMENT, key, "");
            let (title, _) = alert(&[large.clone(), ended], None);
            assert!(title.ends_with(&format!("over 8192); {says}")), "{key}: {title}");
        }
        let ahead = "this gateway's clock is ahead of core's";
        let refused = condition(condition_kind::UNIFI_CONTROLLER, "core_refused", ahead);
        let (title, steps) = alert(&[refused], None);
        assert_eq!(
            title,
            format!("Edge Home: core refuses its reads of the UniFi controller ({ahead})")
        );
        assert_eq!(steps, None);
    }

    /// An open alert follows its cause: the administrator completes a block, or takes it away.
    #[tokio::test]
    async fn an_open_catch_all_alert_changes_with_its_cause() {
        let (_dir, alerts, mut conn) = nat_alerts_db();
        let tx = conn.transaction().unwrap();
        let now = Timestamp::from_second(1_800_000_000).unwrap();
        let key = condition_key("edge_fw_catch_all", "e1", Some("br0:ipv4"));
        let mut seen = Vec::new();
        for found in ["allow", "drop", "partial"] {
            let c = fw_catch_all("br0:ipv4", found);
            let spec = RaiseSpec::new(
                "edge_fw_catch_all",
                condition_severity(&c).unwrap(),
                key.clone(),
                condition_title(&c, "Home"),
                json!({"steps": condition_steps(&c, &dns(5335))}),
            );
            let a = ConditionAlert {
                spec: spec.edge("e1"),
                kind: c.kind.clone(),
                key: c.key.clone(),
                since: c.since,
                threshold: Duration::ZERO,
                after_start: false,
            };
            condition_alert_in(&alerts, &tx, "e1", &a, a.since, now, &mut Changes::default()).unwrap();
            let row: (String, String, String, i64) = tx
                .query_row(
                    "SELECT severity, title, details_json, count FROM alerts WHERE dedupe_key = ?1 AND state = 'open'",
                    [&key],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )
                .unwrap();
            assert_eq!(row.1, a.spec.title);
            assert_eq!(row.2.contains("Use the action Reject"), found == "drop");
            assert_eq!(row.3, 1, "the same alert");
            seen.push(row.0);
        }
        assert_eq!(seen, ["critical", "warning", "critical"]);
    }

    #[test]
    fn assignment_changed_detects_new_and_cleared_assignments() {
        let lease = |id: &str, expires_at: i64| picket_api::unifi::AssignmentLease {
            id: id.into(),
            observed_at: 100,
            expires_at,
            read_id: Some("r1".into()),
        };
        let with = |l: Option<picket_api::unifi::AssignmentLease>| {
            let mut hb = Heartbeat::default();
            hb.have.assignment = l;
            hb
        };
        let none = with(None);
        let a1 = with(Some(lease("a1", 1000)));
        let a1_renewed = with(Some(lease("a1", 2000)));
        let a2 = with(Some(lease("a2", 1000)));
        assert!(!assignment_changed(None, &none));
        assert!(assignment_changed(None, &a1));
        assert!(assignment_changed(Some(&none), &a1));
        assert!(!assignment_changed(Some(&a1), &a1));
        assert!(assignment_changed(Some(&a1), &a1_renewed));
        assert!(assignment_changed(Some(&a1), &a2));
        assert!(assignment_changed(Some(&a1), &none));
    }

    #[test]
    fn fw_ack_late_tracker_filters_isolated_and_burst_and_detects_sustained_and_recovery() {
        let tracker = FwAckLateTracker::default();
        let t0 = tokio::time::Instant::now();
        let step = |edge: &str, boot: &str, count: u64, secs: u64| {
            let (next, fx) = tracker.stage(edge, boot, count, t0 + Duration::from_secs(secs));
            tracker.commit(edge, next);
            fx
        };

        // First sample is always a baseline, even with a large existing count.
        assert_eq!(step("e1", "b1", 100, 0), FwAckLateEffect::None);
        // Isolated single late confirmation is ignored.
        assert_eq!(step("e1", "b1", 101, 30), FwAckLateEffect::None);
        assert_eq!(step("e1", "b1", 101, 60), FwAckLateEffect::None);

        // Single large burst in one interval is ignored.
        assert_eq!(step("e2", "b1", 0, 0), FwAckLateEffect::None);
        assert_eq!(step("e2", "b1", 50, 30), FwAckLateEffect::None);
        assert_eq!(step("e2", "b1", 50, 60), FwAckLateEffect::None);

        // Sustained delays across 3 intervals totalling >= 5 raise; further delays refresh.
        assert_eq!(step("e3", "b1", 10, 0), FwAckLateEffect::None);
        assert_eq!(step("e3", "b1", 12, 30), FwAckLateEffect::None);
        assert_eq!(step("e3", "b1", 14, 60), FwAckLateEffect::None);
        assert_eq!(
            step("e3", "b1", 16, 90),
            FwAckLateEffect::Active {
                observed: 6,
                reports: 3,
                window_s: FW_ACK_LATE_WINDOW.as_secs(),
            }
        );
        assert_eq!(
            step("e3", "b1", 19, 120),
            FwAckLateEffect::Active {
                observed: 9,
                reports: 4,
                window_s: FW_ACK_LATE_WINDOW.as_secs(),
            }
        );

        // Healthy reporting starts at 150s; a gap > MAX_GAP must not count towards recovery.
        assert_eq!(step("e3", "b1", 19, 150), FwAckLateEffect::None);
        // 400s gap (> 90s): baseline resets, recovery must NOT trigger.
        assert_eq!(step("e3", "b1", 19, 550), FwAckLateEffect::None);
        // First continuous healthy interval starts recovery at 580s; still not recovered at 850s.
        assert_eq!(step("e3", "b1", 19, 580), FwAckLateEffect::None);
        for s in (610..=850).step_by(30) {
            assert_eq!(step("e3", "b1", 19, s), FwAckLateEffect::None, "t={s}");
        }
        // At 880s (300s of continuous healthy reporting since 580s), resolves.
        assert_eq!(step("e3", "b1", 19, 880), FwAckLateEffect::Resolve);
    }

    /// Delays count for the last five minutes only, also while the edge reports without a break: few of them
    /// never add up to an alert, and one that is over is resolved.
    #[test]
    fn old_fw_ack_delays_are_forgotten_while_an_edge_goes_on_reporting() {
        let tracker = FwAckLateTracker::default();
        let t0 = tokio::time::Instant::now();
        let step = |edge: &str, count: u64, secs: u64| {
            let (next, fx) = tracker.stage(edge, "b1", count, t0 + Duration::from_secs(secs));
            tracker.commit(edge, next);
            fx
        };
        // Two more every three minutes: never three reports within the window.
        for s in (0..3_600).step_by(60) {
            assert_eq!(step("rare", 2 * (s / 180), s), FwAckLateEffect::None, "t={s}");
        }

        for (count, s) in [(0, 0), (2, 30), (4, 60)] {
            assert_eq!(step("over", count, s), FwAckLateEffect::None);
        }
        assert!(matches!(step("over", 6, 90), FwAckLateEffect::Active { .. }));
        // The healthy run begins at 120 s.
        for s in (120..420).step_by(30) {
            assert_eq!(step("over", 6, s), FwAckLateEffect::None, "t={s}");
        }
        assert_eq!(step("over", 6, 420), FwAckLateEffect::Resolve);
    }

    #[test]
    fn fw_ack_late_tracker_resets_baseline_on_boot_change_regression_and_gap() {
        let tracker = FwAckLateTracker::default();
        let t0 = tokio::time::Instant::now();
        let step = |edge: &str, boot: &str, count: u64, secs: u64| {
            let (next, fx) = tracker.stage(edge, boot, count, t0 + Duration::from_secs(secs));
            tracker.commit(edge, next);
            fx
        };

        // Two late intervals, then a boot change resets the baseline.
        assert_eq!(step("e1", "b1", 0, 0), FwAckLateEffect::None);
        assert_eq!(step("e1", "b1", 3, 30), FwAckLateEffect::None);
        assert_eq!(step("e1", "b1", 6, 60), FwAckLateEffect::None);
        assert_eq!(step("e1", "b2", 20, 90), FwAckLateEffect::None);
        assert_eq!(step("e1", "b2", 25, 120), FwAckLateEffect::None);

        // Counter regression resets the baseline.
        assert_eq!(step("e2", "b1", 50, 0), FwAckLateEffect::None);
        assert_eq!(step("e2", "b1", 53, 30), FwAckLateEffect::None);
        assert_eq!(step("e2", "b1", 56, 60), FwAckLateEffect::None);
        assert_eq!(step("e2", "b1", 2, 90), FwAckLateEffect::None);
        assert_eq!(step("e2", "b1", 10, 120), FwAckLateEffect::None);

        // Reporting gap (> 90s) clears earlier samples and must not raise even if the counter
        // jumped during the gap or increased once right after it.
        assert_eq!(step("e3", "b1", 0, 0), FwAckLateEffect::None);
        assert_eq!(step("e3", "b1", 3, 30), FwAckLateEffect::None);
        assert_eq!(step("e3", "b1", 6, 60), FwAckLateEffect::None);
        assert_eq!(step("e3", "b1", 50, 180), FwAckLateEffect::None);
        assert_eq!(step("e3", "b1", 55, 210), FwAckLateEffect::None);

        // Closely spaced early heartbeats within one interval (< 30s span) do not prematurely trip.
        assert_eq!(step("e4", "b1", 0, 0), FwAckLateEffect::None);
        assert_eq!(step("e4", "b1", 2, 1), FwAckLateEffect::None);
        assert_eq!(step("e4", "b1", 4, 2), FwAckLateEffect::None);
        assert_eq!(step("e4", "b1", 6, 3), FwAckLateEffect::None);
    }

    /// Every kind of target: when a heartbeat ends the warning about a version that failed.
    #[tokio::test]
    async fn a_heartbeat_resolves_a_failed_version_the_edge_moved_past() {
        let dir = tempfile::tempdir().unwrap();
        let opts = crate::db::DbOptions::core(dir.path());
        crate::db::schema::create_fresh(&opts, &crate::db::schema::CORE).unwrap();
        let db = crate::db::Db::open(opts).unwrap();
        let alerts = Alerts::new(db.clone(), crate::state::UiEvents::new(), Arc::default());
        let id = |s: &str| picket_api::ids::object_id(s.as_bytes());
        let short = |s: &str| picket_api::ids::short_id(&id(s)).to_owned();
        // Whether the warning about `failed` of `kind` is open after a heartbeat of an edge that
        // runs config `cfg` and `running` of `kind`, core naming config "c" and `names` of `kind`.
        struct Case {
            kind: &'static str,
            failed: &'static str,
            names: Option<&'static str>,
            cfg: &'static str,
            running: Option<&'static str>,
            not_loaded: bool,
            unfinished_attempt: bool,
        }
        let open_after = |t: Case| {
            let mut conn = rusqlite::Connection::open_in_memory().unwrap();
            crate::db::schema::create(&mut conn, &crate::db::schema::CORE).unwrap();
            let tx = conn.transaction().unwrap();
            let (target, details) = match t.kind {
                "config" => ("", json!({"config": id(t.failed)})),
                kind => ("x", json!({kind: "x", "head": id(t.failed)})),
            };
            let mut named = vec![("config", "", "c")];
            if t.kind == "config" {
                named.clear();
            }
            named.extend(t.names.map(|n| (t.kind, target, n)));
            for (kind, target, n) in named {
                tx.execute(
                    "INSERT INTO edge_named(edge_id, kind, target, id, named_at) VALUES ('e1', ?1, ?2, ?3, 'x')",
                    params![kind, target, id(n)],
                )
                .unwrap();
            }
            let spec = RaiseSpec::new(
                "edge_activation_failed",
                Severity::Warning,
                "k",
                "t",
                json!({"target": details}),
            )
            .edge("e1");
            let mut ch = Changes::default();
            alerts.raise_in(&tx, &spec, &mut ch).unwrap();
            let mut hb = Heartbeat::default();
            hb.have.unfinished_attempt = t.unfinished_attempt;
            let mut v = Versions {
                config: short(t.cfg),
                ..Default::default()
            };
            match (t.kind, t.running) {
                ("bundle", Some(r)) => {
                    v.bundles.insert("x".into(), BundleVersion::Plain(short(r)));
                }
                ("verdict_set", Some(r)) => {
                    hb.have.verdict_sets.insert("x".into(), vec![id(r)]);
                }
                _ => {}
            }
            if t.not_loaded {
                v.not_loaded.cold.push("x".into());
                v.not_loaded.verdict_sets.push("x".into());
            }
            resolve_activations_in(&alerts, &tx, "e1", &hb, &v, None, &mut ch).unwrap();
            Alerts::is_open_in(&tx, "k").unwrap()
        };
        for kind in ["bundle", "verdict_set"] {
            let case = |names, running| Case {
                kind,
                failed: "f",
                names,
                cfg: "c",
                running,
                not_loaded: false,
                unfinished_attempt: false,
            };
            assert!(
                !open_after(case(Some("f"), Some("f"))),
                "{kind}: it runs after all"
            );
            assert!(!open_after(case(Some("n"), Some("n"))), "{kind}: replaced");
            assert!(
                open_after(case(Some("f"), Some("o"))),
                "{kind}: still named, gone back"
            );
            assert!(
                open_after(case(Some("n"), Some("o"))),
                "{kind}: the replacement isn't running"
            );
            assert!(open_after(case(Some("n"), None)), "{kind}: nothing reported");
            assert!(!open_after(case(None, None)), "{kind}: no longer named");
            let mut t = case(None, Some("o"));
            t.cfg = "old";
            assert!(
                open_after(t),
                "{kind}: the edge still runs the config that names it"
            );
            let mut t = case(Some("n"), Some("n"));
            t.not_loaded = true;
            assert!(open_after(t), "{kind}: not all of it is loaded");
            for names in [Some("n"), None] {
                let mut t = case(names, names);
                t.unfinished_attempt = true;
                assert!(open_after(t), "{kind}: an unfinished attempt can still be undone");
            }
            let mut t = case(Some("f"), Some("f"));
            t.not_loaded = true;
            assert!(open_after(t), "{kind}: recorded, but not loaded");
        }
        let config = |names, cfg| Case {
            kind: "config",
            failed: "f",
            names,
            cfg,
            running: None,
            not_loaded: false,
            unfinished_attempt: false,
        };
        assert!(!open_after(config(Some("f"), "f")), "it runs after all");
        assert!(!open_after(config(Some("n"), "n")), "replaced");
        assert!(
            open_after(config(Some("n"), "o")),
            "the replacement isn't running"
        );
        assert!(open_after(config(Some("f"), "o")), "still named");
        assert!(open_after(config(None, "o")), "core names nothing");
    }

    #[tokio::test]
    async fn nat_alerts_aggregate_cleanup_emit_array_steps_and_retain_on_hello() {
        use picket_api::unifi::ControllerError;
        use picket_api::unifi_nat::{Family, NatRepair, NatResult, NatRule, NatState, RuleState, nat_key};

        let dir = tempfile::tempdir().unwrap();
        let opts = crate::db::DbOptions::core(dir.path());
        crate::db::schema::create_fresh(&opts, &crate::db::schema::CORE).unwrap();
        let db = crate::db::Db::open(opts).unwrap();
        let alerts = Alerts::new(db.clone(), crate::state::UiEvents::new(), Arc::default());
        let now = Timestamp::from_second(1_800_000_000).unwrap();
        let mut conn = rusqlite::Connection::open_in_memory().unwrap();
        crate::db::schema::create(&mut conn, &crate::db::schema::CORE).unwrap();

        let mut applied = picket_api::session::Applied::default();
        // Marker A failed removal; marker B for the same (network, family) succeeded.
        // Cleanup warning must stay open (B must not clear A's failure) and emit `steps` as array.
        applied.controller_nat_rules.insert(
            "aaaa000000000001".into(),
            NatRule {
                marker: "aaaa000000000001".into(),
                key: "e1:lan:ipv4".into(),
                generation: "g1".into(),
                edge: "e1".into(),
                network: "lan".into(),
                family: Family::Ipv4,
                rule_id: Some("r1".into()),
                target: None,
                remove: true,
                state: RuleState::Owned,
                error: Some(ControllerError::new("forbidden", "no write permission")),
                at: 1_800_000_000,
            },
        );
        applied.controller_nat_rules.insert(
            "bbbb000000000002".into(),
            NatRule {
                marker: "bbbb000000000002".into(),
                key: "e1:lan:ipv4".into(),
                generation: "g1".into(),
                edge: "e1".into(),
                network: "lan".into(),
                family: Family::Ipv4,
                rule_id: Some("r2".into()),
                target: None,
                remove: true,
                state: RuleState::Removed,
                error: None,
                at: 1_800_000_000,
            },
        );
        applied.controller_nat.insert(
            nat_key("e1", "lan", Family::Ipv4),
            NatResult {
                key: "e1:lan:ipv4".into(),
                generation: "g1".into(),
                family: Family::Ipv4,
                network: Some("lan".into()),
                rule_description: Some("PicketEdge:DNS:LAN:IPv4".into()),
                state: NatState::Failed,
                repaired: Some(NatRepair {
                    detected_at: "2026-12-19T00:00:00Z".into(),
                    unprotected_from: Some("2026-12-19T00:00:00Z".into()),
                    fully_verified: false,
                    ..Default::default()
                }),
                ..Default::default()
            },
        );

        let tx = conn.transaction().unwrap();
        tx.execute(
            "INSERT INTO edges(id, name, key_sha256, settings_json, created_at) VALUES ('e1', 'Home', 'SHA256:test', '{}', '2026-12-19T00:00:00Z')",
            [],
        )
        .unwrap();
        tx.execute(
            "INSERT INTO unifi_controllers(edge_id, generation, url, api_key_secret, refresh_s, max_age_s, updated_at, proven_url)
             VALUES ('e1', 'g1', 'https://192.168.1.1', 'u1', 60, 600, '2026-12-19T00:00:00Z', 'https://192.168.1.1')",
            [],
        )
        .unwrap();
        tx.execute(
            "INSERT INTO unifi_bindings(id, edge_id, generation, object_id, profile_id, additional, name_at_bind, created_at, updated_at)
             VALUES ('b1', 'e1', 'g1', 'lan', 'default', 0, 'LAN', '2026-12-19T00:00:00Z', '2026-12-19T00:00:00Z')",
            [],
        )
        .unwrap();
        let ctx = AlertApply {
            alerts: &alerts,
            edge_id: "e1",
            edge_name: "Home",
            now,
        };
        let mut ch = Changes::default();
        let initial_retained = nat_retain_keys_in(&tx, "e1", &applied, false).unwrap();
        assert!(initial_retained.contains("edge_redirect_missing:e1:ipv4"));
        apply_nat_alerts_in(&ctx, &tx, &applied, &mut ch).unwrap();
        let (cleanup_state, cleanup_details): (String, String) = tx
            .query_row(
                "SELECT state, details_json FROM alerts WHERE dedupe_key = 'network_cleanup_failed:e1:lan:ipv4'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(cleanup_state, "open");
        let parsed: serde_json::Value = serde_json::from_str(&cleanup_details).unwrap();
        assert!(parsed["steps"].is_array(), "steps must be an array: {parsed}");

        // On reconnect (`is_hello = true`) or a later heartbeat with empty `applied.controller_nat`,
        // the stored gap (`edge_nat_unverified`) retains `edge_redirect_missing:e1:ipv4`.
        let empty = picket_api::session::Applied::default();
        let retained_hello = nat_retain_keys_in(&tx, "e1", &empty, true).unwrap();
        assert!(retained_hello.contains("edge_redirect_missing:e1:ipv4"));
        let retained_hb = nat_retain_keys_in(&tx, "e1", &empty, false).unwrap();
        assert!(retained_hb.contains("edge_redirect_missing:e1:ipv4"));

        // If the network is unmanaged (no longer wanted), the stored gap clears instead of
        // stranding `edge_redirect_missing` open forever.
        tx.execute("DELETE FROM unifi_bindings WHERE id = 'b1'", [])
            .unwrap();
        let retained_unmanaged = nat_retain_keys_in(&tx, "e1", &empty, false).unwrap();
        assert!(!retained_unmanaged.contains("edge_redirect_missing:e1:ipv4"));
        tx.execute(
            "INSERT INTO unifi_bindings(id, edge_id, generation, object_id, profile_id, additional, name_at_bind, created_at, updated_at)
             VALUES ('b1', 'e1', 'g1', 'lan', 'default', 0, 'LAN', '2026-12-19T00:00:00Z', '2026-12-19T00:00:00Z')",
            [],
        )
        .unwrap();
        assert!(
            nat_retain_keys_in(&tx, "e1", &applied, false)
                .unwrap()
                .contains("edge_redirect_missing:e1:ipv4")
        );

        // Once affirmatively verified, it is no longer retained.
        let mut verified = picket_api::session::Applied::default();
        verified.controller_nat.insert(
            nat_key("e1", "lan", Family::Ipv4),
            NatResult {
                key: "e1:lan:ipv4".into(),
                generation: "g1".into(),
                family: Family::Ipv4,
                network: Some("lan".into()),
                state: NatState::Verified,
                repaired: Some(NatRepair {
                    detected_at: "2026-12-19T00:00:00Z".into(),
                    verified_at: Some("2026-12-19T00:01:00Z".into()),
                    fully_verified: true,
                    uninterrupted_protection: false,
                    ..Default::default()
                }),
                ..Default::default()
            },
        );
        let retained_after = nat_retain_keys_in(&tx, "e1", &verified, true).unwrap();
        assert!(!retained_after.contains("edge_redirect_missing:e1:ipv4"));
        apply_nat_alerts_in(&ctx, &tx, &verified, &mut ch).unwrap();
        let exposure_details: String = tx
            .query_row(
                "SELECT details_json FROM alerts WHERE kind = 'dns_redirect_exposure'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let exp: serde_json::Value = serde_json::from_str(&exposure_details).unwrap();
        assert!(exp["steps"].is_array(), "exposure steps must be an array: {exp}");
    }

    /// Edge `e1` with a controller and a profile on the networks `lan` and `iot`.
    fn nat_alerts_db() -> (tempfile::TempDir, Alerts, rusqlite::Connection) {
        let dir = tempfile::tempdir().unwrap();
        let opts = crate::db::DbOptions::core(dir.path());
        crate::db::schema::create_fresh(&opts, &crate::db::schema::CORE).unwrap();
        let db = crate::db::Db::open(opts).unwrap();
        let alerts = Alerts::new(db, crate::state::UiEvents::new(), Arc::default());
        let mut conn = rusqlite::Connection::open_in_memory().unwrap();
        crate::db::schema::create(&mut conn, &crate::db::schema::CORE).unwrap();
        conn.execute_batch(
            "INSERT INTO edges(id, name, key_sha256, settings_json, created_at)
                 VALUES ('e1', 'Home', 'SHA256:test', '{}', '2026-12-19T00:00:00Z');
             INSERT INTO unifi_controllers(edge_id, generation, url, api_key_secret, refresh_s, max_age_s, updated_at, proven_url)
                 VALUES ('e1', 'g1', 'https://192.168.1.1', 'u1', 60, 600, '2026-12-19T00:00:00Z', 'https://192.168.1.1');
             INSERT INTO unifi_bindings(id, edge_id, generation, object_id, profile_id, additional, name_at_bind, created_at, updated_at)
                 VALUES ('b1', 'e1', 'g1', 'lan', 'default', 0, 'LAN', '2026-12-19T00:00:00Z', '2026-12-19T00:00:00Z'),
                        ('b2', 'e1', 'g1', 'iot', 'default', 0, 'IoT', '2026-12-19T00:00:00Z', '2026-12-19T00:00:00Z');",
        )
        .unwrap();
        (dir, alerts, conn)
    }

    /// A redirect put back while the gateway's firewall blocked direct DNS all along is recorded
    /// once, already resolved, and never as an exposure.
    #[tokio::test]
    async fn a_redirect_repaired_without_exposure_is_recorded_once_as_resolved() {
        use picket_api::unifi_nat::{Family, NatRepair, NatResult, NatState, nat_key};

        let (_dir, alerts, mut conn) = nat_alerts_db();
        let tx = conn.transaction().unwrap();
        let ctx = AlertApply {
            alerts: &alerts,
            edge_id: "e1",
            edge_name: "Home",
            now: Timestamp::from_second(1_800_000_000).unwrap(),
        };
        let mut applied = picket_api::session::Applied::default();
        applied.controller_nat.insert(
            nat_key("e1", "lan", Family::Ipv4),
            NatResult {
                family: Family::Ipv4,
                network: Some("lan".into()),
                state: NatState::Verified,
                repaired: Some(NatRepair {
                    detected_at: "2026-12-19T00:00:00Z".into(),
                    fully_verified: true,
                    uninterrupted_protection: true,
                    ..Default::default()
                }),
                ..Default::default()
            },
        );
        for _ in 0..2 {
            apply_nat_alerts_in(&ctx, &tx, &applied, &mut Changes::default()).unwrap();
        }
        let mut st = tx.prepare("SELECT kind, state, count FROM alerts").unwrap();
        let rows: Vec<(String, String, i64)> = st
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(rows, [("dns_redirect_repaired".into(), "resolved".into(), 1)]);
    }

    /// A cleanup that failed is settled when the network gets its profile back: its rule is wanted
    /// again, so nothing is left to remove.
    #[tokio::test]
    async fn a_failed_cleanup_is_settled_once_its_rule_is_wanted_again() {
        use picket_api::unifi_nat::{Family, NatRule, RuleState};

        let (_dir, alerts, mut conn) = nat_alerts_db();
        let tx = conn.transaction().unwrap();
        let ctx = AlertApply {
            alerts: &alerts,
            edge_id: "e1",
            edge_name: "Home",
            now: Timestamp::from_second(1_800_000_000).unwrap(),
        };
        let state_after = |remove: bool, failed: bool| -> String {
            let mut applied = picket_api::session::Applied::default();
            applied.controller_nat_rules.insert(
                "aaaa000000000001".into(),
                NatRule {
                    marker: "aaaa000000000001".into(),
                    edge: "e1".into(),
                    network: "lan".into(),
                    family: Family::Ipv4,
                    remove,
                    state: RuleState::Owned,
                    error: failed
                        .then(|| picket_api::unifi::ControllerError::new("unavailable", "restarting")),
                    ..Default::default()
                },
            );
            let mut ch = Changes::default();
            apply_nat_alerts_in(&ctx, &tx, &applied, &mut ch).unwrap();
            tx.query_row(
                "SELECT state FROM alerts WHERE dedupe_key = 'network_cleanup_failed:e1:lan:ipv4'",
                [],
                |r| r.get(0),
            )
            .unwrap()
        };
        assert_eq!(state_after(true, true), "open");
        assert_eq!(state_after(true, false), "open", "still to be removed");
        assert_eq!(state_after(false, false), "resolved");
    }

    /// A person dismissed a rule that couldn't be removed. A report the edge sent before it learnt
    /// that doesn't raise the alert again: nothing could settle it any more.
    #[tokio::test]
    async fn a_late_report_leaves_a_dismissed_cleanup_settled() {
        use picket_api::unifi_nat::{Family, NatRule, RuleState};

        let (_dir, alerts, mut conn) = nat_alerts_db();
        let tx = conn.transaction().unwrap();
        let ctx = AlertApply {
            alerts: &alerts,
            edge_id: "e1",
            edge_name: "Home",
            now: Timestamp::from_second(1_800_000_000).unwrap(),
        };
        let marker = "aaaa000000000001";
        let mut applied = picket_api::session::Applied::default();
        applied.controller_nat_rules.insert(
            marker.into(),
            NatRule {
                marker: marker.into(),
                key: "e1:lan:ipv4".into(),
                generation: "g0".into(),
                edge: "e1".into(),
                network: "lan".into(),
                family: Family::Ipv4,
                rule_id: Some("r1".into()),
                remove: true,
                state: RuleState::Unproven,
                error: Some(picket_api::unifi::ControllerError::new(
                    "unproven",
                    "another controller",
                )),
                ..Default::default()
            },
        );
        let now = "2026-12-19T00:00:00Z";
        let report = || {
            crate::unifi::nat::note_rules(&tx, "e1", &applied.controller_nat_rules, now).unwrap();
            apply_nat_alerts_in(&ctx, &tx, &applied, &mut Changes::default()).unwrap();
        };
        let state = || -> String {
            tx.query_row(
                "SELECT state FROM alerts WHERE dedupe_key = 'network_cleanup_failed:e1:lan:ipv4'",
                [],
                |r| r.get(0),
            )
            .unwrap()
        };
        report();
        assert_eq!(state(), "open");
        let Ok(rule) = crate::unifi::nat::dismiss(&tx, marker, now).unwrap() else {
            panic!("not dismissed");
        };
        crate::unifi::nat::resolve_cleanup_alert(&tx, &alerts, &rule, "dismissed", &mut Changes::default())
            .unwrap();
        assert_eq!(state(), "resolved");
        report();
        assert_eq!(state(), "resolved");
    }

    /// A redirect gap is held for its own network: another network that never gets a target doesn't
    /// keep it, and a report that verifies nothing doesn't end it. One that verifies another network
    /// and leaves this one out does: the edge isn't asked for its redirect any more.
    #[tokio::test]
    async fn a_redirect_gap_ends_with_its_own_network_only() {
        use picket_api::unifi_nat::{Family, NatRepair, NatResult, NatState, nat_key};

        let (_dir, _alerts, mut conn) = nat_alerts_db();
        let tx = conn.transaction().unwrap();
        let held_beside = |iot: NatState, lan: Option<(NatState, Option<bool>)>, is_hello: bool| -> bool {
            let mut applied = picket_api::session::Applied::default();
            let mut add = |network: &str, state: NatState, gap_verified: Option<bool>| {
                let key = nat_key("e1", network, Family::Ipv4);
                applied.controller_nat.insert(
                    key.clone(),
                    NatResult {
                        key,
                        generation: "g1".into(),
                        network: Some(network.into()),
                        state,
                        repaired: gap_verified.map(|fully_verified| NatRepair {
                            detected_at: "2026-12-19T00:00:00Z".into(),
                            fully_verified,
                            ..Default::default()
                        }),
                        ..Default::default()
                    },
                );
            };
            add("iot", iot, None);
            if let Some((state, gap_verified)) = lan {
                add("lan", state, gap_verified);
            }
            nat_retain_keys_in(&tx, "e1", &applied, is_hello)
                .unwrap()
                .contains("edge_redirect_missing:e1:ipv4")
        };
        let held = |lan: Option<(NatState, Option<bool>)>, is_hello: bool| {
            held_beside(NatState::NoTarget, lan, is_hello)
        };
        assert!(!held(Some((NatState::Verified, None)), false), "no gap yet");
        assert!(held(Some((NatState::Verified, Some(false))), false));
        assert!(held(None, false), "nothing reported about lan");
        assert!(held(Some((NatState::NoTarget, None)), false), "not verified");
        assert!(held(Some((NatState::NoTarget, None)), true), "not verified");
        assert!(!held(Some((NatState::Verified, Some(true))), false));
        assert!(!held(None, false), "the gap is over");
        assert!(held(None, true), "a hello that verifies nothing ends nothing");
        assert!(!held(Some((NatState::Verified, None)), true));

        assert!(held(Some((NatState::Verified, Some(false))), false));
        assert!(
            held_beside(NatState::Verified, Some((NatState::NoTarget, None)), false),
            "still asked for"
        );
        assert!(
            !held_beside(NatState::Verified, None, false),
            "lan is no longer asked for"
        );
        assert!(!held(None, false), "the gap is over");
    }
}
