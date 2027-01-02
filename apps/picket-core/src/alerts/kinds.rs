//! The alert-kind catalogue (core.md §9; #127, ui/API-NEEDS A-9): every kind core raises, with
//! its type, area (docs/decisions/0002 §3), title and description; whether a delay stored in
//! `alerts.delays` changes when it is raised, with its default and what the delay counts;
//! where the kind fires at a level a chart can draw, that level ([`Boundary`]); how its alerts
//! resolve ([`Resolves`]); and whether it is raised from query records and keeps them as
//! evidence ([`Records`]).
//!
//! **One source of truth for delays.** A kind's raise reads its delay only through
//! [`crate::settings::AlertsSettings::threshold`], which takes a [`Delayed`], and a `Delayed`
//! exists only as one of the constants in [`delayed`]. So code can't wait on a delay the
//! catalogue says has no effect, and a stored delay for any other kind is refused at save time
//! (`settings::validate`). The other direction (a kind the catalogue says waits, whose code never
//! reads its delay) is the test `every_delayed_kind_is_read`, which finds each constant used
//! outside this file. One raise of a kind with a delay doesn't wait for it: `edge_redirect_missing`
//! for a redirect rule that went missing unexpectedly and isn't verified again yet
//! (`edges::status::apply_nat_alerts_in`), since queries may bypass Picket meanwhile. Its `measures`
//! says so.
//!
//! A delay of 0 means "raise at once", never "don't raise": no delay disables an alert.

use schemars::JsonSchema;
use serde::Serialize;

use super::AlertType;

/// The most a stored delay may be (`alerts.delays`, `settings::validate`).
pub const MAX_DELAY_S: u64 = 7 * 86_400;

/// Which part of the product an alert concerns (docs/decisions/0002 §3 "Alert area"; the UI's
/// tabs Traffic, Lists and System health).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, serde::Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Area {
    /// A device made a request: something was blocked, or an answered name was found bad.
    Traffic,
    /// Rule quality: safety findings, broad rules, dropped rules, held updates, new feeds.
    Lists,
    /// System health: edges, core, providers and storage.
    Health,
}

/// A kind whose raise waits until its condition has held for the kind's delay
/// (`alerts.delays`, else `default_s`). Only the constants in [`delayed`] exist.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Delayed {
    kind: &'static str,
    default_s: u64,
    measures: &'static str,
}

impl Delayed {
    pub const fn kind(self) -> &'static str {
        self.kind
    }

    /// The delay when `alerts.delays` names none (core.md §9's table; 0: at once).
    pub const fn default_s(self) -> u64 {
        self.default_s
    }

    /// What the delay counts from, for the UI.
    pub const fn measures(self) -> &'static str {
        self.measures
    }
}

macro_rules! delayed_kinds {
    ($($name:ident = $kind:literal, $default_s:expr, $measures:expr;)*) => {
        /// Every kind whose raise waits for its delay ([`Delayed`]).
        pub mod delayed {
            use super::{Delayed, EDGE_CONDITION, UNIFI_CONTROLLER_CONDITION};
            $(pub const $name: Delayed = Delayed { kind: $kind, default_s: $default_s, measures: $measures };)*
            /// All of them.
            pub const ALL: &[Delayed] = &[$($name),*];
            /// The constants' names, for `every_delayed_kind_is_read`.
            #[cfg(test)]
            pub(super) const NAMES: &[&str] = &[$(stringify!($name)),*];
        }
    };
}

/// What an edge condition's delay counts.
const EDGE_CONDITION: &str = "How long the edge must report the condition, counted from when it began on the edge, before the alert is raised.";

/// What `edge_unifi_controller`'s delay counts: with the default delay, not from before
/// [`UNIFI_CONTROLLER_START_S`] after core first heard from the edge's current start.
const UNIFI_CONTROLLER_CONDITION: &str = "How long the edge must report the condition, counted from when it began on the edge, before the alert is raised. \
     With the default delay, it counts from no earlier than two minutes after core first heard from the edge since it \
     last started: after a gateway reboot the UniFi Network application can take more than a minute to answer. A delay \
     set here counts from when the condition began.";

/// How long after core first hears from an edge's current start (a gateway reboot restarts it)
/// its UniFi Network application may still be starting: with its default delay,
/// `edge_unifi_controller` counts from no earlier than this after it. In field reboots the
/// application answered 33 to 69 s after the gateway's WAN route came up; the default delay of a
/// failure that began later is unchanged.
pub const UNIFI_CONTROLLER_START_S: i64 = 120;

delayed_kinds! {
    EDGE_OFFLINE = "edge_offline", 300,
        "How long the edge must go without a heartbeat, counted from its last one (or from when it was added, \
         or from core's start, whichever is latest), before the alert is raised.";
    EDGE_UPSTREAM_DOWN = "edge_upstream_down", 120, EDGE_CONDITION;
    // A download that fails and works seconds later raises nothing.
    EDGE_ACTIVATION_FAILED = "edge_activation_failed", 60,
        "How long the edge must fail to put the same version into service, counted from the first failure since it started, \
         before the alert is raised.";
    EDGE_REDIRECT_MISSING = "edge_redirect_missing", 120,
        "How long the edge must report the condition, counted from when it began on the edge, before the alert is raised. \
        A redirect rule that went missing unexpectedly raises it at once, whatever the delay, until the edge verifies the redirect again.";
    EDGE_FW_LAYOUT_UNKNOWN = "edge_fw_layout_unknown", 120, EDGE_CONDITION;
    EDGE_FW_CATCH_ALL = "edge_fw_catch_all", 120, EDGE_CONDITION;
    // The edge reports it after two minutes, which a start or a restart of the reader never takes.
    EDGE_NAME_READER_DOWN = "edge_name_reader_down", 120, EDGE_CONDITION;
    // The edge writes again within seconds: one write that failed raises nothing.
    EDGE_STATE_NOT_SAVED = "edge_state_not_saved", 60, EDGE_CONDITION;
    // Read every few seconds: one read that failed raises nothing.
    EDGE_UPDATE_RESULT_UNREAD = "edge_update_result_unread", 60, EDGE_CONDITION;
    EDGE_HELPER_UNREACHABLE = "edge_helper_unreachable", 60, EDGE_CONDITION;
    EDGE_SSD_UNAVAILABLE = "edge_ssd_unavailable", 600, EDGE_CONDITION;
    // A full or misconfigured logs directory, not a passing moment: a write that fails once
    // and works again raises nothing.
    EDGE_DIAG_OFF_SSD = "edge_diag_off_ssd", 600, EDGE_CONDITION;
    // An SSD at its floor, not one write that failed and worked again.
    EDGE_SPOOL_OFF_SSD = "edge_spool_off_ssd", 600, EDGE_CONDITION;
    // A copy takes a minute or two, and what waits may fit the next moment.
    EDGE_BUNDLES_OFF_SSD = "edge_bundles_off_ssd", 600, EDGE_CONDITION;
    // Held for as long as lookups keep going unchecked (the edge ends it two minutes after the
    // last one): a drive's one slow moment raises nothing.
    EDGE_COLD_UNCHECKED = "edge_cold_unchecked", 300, EDGE_CONDITION;
    EDGE_UNIFI_CONFLICT = "edge_unifi_conflict", 0, EDGE_CONDITION;
    EDGE_LISTENER_FAILED = "edge_listener_failed", 0, EDGE_CONDITION;
    EDGE_MEMORY_LOW = "edge_memory_low", 0, EDGE_CONDITION;
    EDGE_FW_SET_FULL = "edge_fw_set_full", 0, EDGE_CONDITION;
    EDGE_SPOOL_EVICTING = "edge_spool_evicting", 0, EDGE_CONDITION;
    EDGE_HELPER_DISABLED = "edge_helper_disabled", 0, EDGE_CONDITION;
    EDGE_FW_DRIFT = "edge_fw_drift", 0, EDGE_CONDITION;
    EDGE_FIRMWARE_CHECK_FAILED = "edge_firmware_check_failed", 0, EDGE_CONDITION;
    EDGE_SECRETS_UNAVAILABLE = "edge_secrets_unavailable", 0, EDGE_CONDITION;
    EDGE_OOM_KILLED = "edge_oom_killed", 0, EDGE_CONDITION;
    EDGE_START_FALLBACK = "edge_start_fallback", 0, EDGE_CONDITION;
    // A proxy a route names can't be reached from the edge (#66): a connection the proxy drops
    // once raises nothing, a wrong `reachable_from` holds it.
    EDGE_PROXY_UNREACHABLE = "edge_proxy_unreachable", 60, EDGE_CONDITION;
    // UniFi (#729): a controller request that fails once and works on the retry ten seconds
    // later raises nothing. An edge refusing DNS for want of a usable assignment waits a minute
    // too: after a gateway reboot the edge holds `unverifiable` until its clock synchronises,
    // which usually takes seconds; a refusal that lasts is still raised, as critical (#1410).
    EDGE_UNIFI_ASSIGNMENT = "edge_unifi_assignment", 60, EDGE_CONDITION;
    // A controller still starting after a gateway reboot raises nothing (#1552):
    // UNIFI_CONTROLLER_START_S.
    EDGE_UNIFI_CONTROLLER = "edge_unifi_controller", 60, UNIFI_CONTROLLER_CONDITION;
    EDGE_UNIFI_ASSIGNMENT_CONFLICT = "edge_unifi_assignment_conflict", 0, EDGE_CONDITION;
    // #729 §5: a NAT pass that fails once and works on the retry raises nothing.
    EDGE_UNIFI_NAT = "edge_unifi_nat", 60, EDGE_CONDITION;
    EDGE_EXTERNAL_HEALTH_FAILED = "edge_external_health_failed", 0, EDGE_CONDITION;
    EDGE_EXTERNAL_HEALTH_REPAIRED = "edge_external_health_repaired", 0, EDGE_CONDITION;
    EDGE_AP_GUARD_DEPLOY_FAILED = "edge_ap_guard_deploy_failed", 0, EDGE_CONDITION;
    EDGE_AP_GUARD_LEFT_BEHIND = "edge_ap_guard_left_behind", 0, EDGE_CONDITION;
    UPSTREAM_INVALID_SPIKE = "upstream_invalid_spike", 300,
        "How long an edge's heartbeats must keep showing more than 1 % of its upstream answers invalid, counted from the first \
         such heartbeat, before the alert is raised.";
    FEED_DOWN = "feed_down", 3600,
        "How long a feed's checks must keep failing, counted from the first failure, before the alert is raised. A file over \
         feeds.max_download_mib raises it at the first failed check.";
    FEED_PROVIDER_DOWN = "feed_provider_down", 3600,
        "How long a feed provider's checks must keep failing, counted from the first failure, before the alert is raised. With no \
         feed yet, a file over feeds.max_download_mib raises it at the first failed check.";
    FEED_FILES_FAILING = "feed_files_failing", 3600,
        "How long a selected file must keep failing to be read, counted from the first failure, before the alert is raised; it is \
         tried about once an hour. A file over feeds.max_download_mib raises it at the first failure.";
    SQS_QUEUE_DOWN = "sqs_queue_down", 3600,
        "How long an SQS queue's receives or deletes must keep failing, counted from the first failure, before the alert is \
         raised.";
    DNSSEC_UNAVAILABLE = "dnssec_unavailable", 3600,
        "How long DNSSEC validation must stay stalled (answers wait, none is validated), counted from when it stalled, before \
         the alert is raised.";
    LOOKUP_PROVIDER_DOWN = "lookup_provider_down", 900,
        "How long a lookup provider must stay unusable (its breaker open or paused on core or every connected edge), counted \
         from when that began, before the alert is raised.";
    BUNDLE_COLD_SHARE = "bundle_cold_share", 0,
        "How long a bundle's cold part must keep answering more than 1 % of its blocks over 24 h, counted from when the share \
         first passed it, before the alert is raised.";
    CORE_DISK_LOW = "core_disk_low", 0,
        "How long the free space for core's data directory or its logs must stay low, counted from when core first saw it low since it \
         started, before the alert is raised.";
    LANCA_LISTENER_OTHER_ROOT = "lanca_listener_other_root", 600,
        "How long an online edge's DoT or DoH must keep serving no certificate from the current LAN CA root, counted \
         from when core first saw it so, before the alert is raised.";
}

/// Whether a stored delay changes when a kind is raised.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Delay {
    /// It waits for its delay.
    Waits(Delayed),
    /// It is raised when what it reports happens; a delay would change nothing. Why.
    Immediate(&'static str),
}

/// What a level's value is.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Level {
    /// A fixed number in `unit`.
    Fixed(f64),
    /// The larger of a number of bytes and a share of the data disk's size (`core_disk_low`,
    /// `crate::run::disk_low_level`).
    DiskLow,
    /// 80 % of `alerts.evidence_total_mib` ([`crate::logs::evidence::raised_at`]).
    EvidenceTotal,
}

/// The level a kind fires at, on a chart series where one is drawn (ui/API-NEEDS A-2).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Boundary {
    /// The `/metrics` series the level applies to; `None` when the measured value isn't charted.
    pub series: Option<&'static str>,
    /// What the value measures.
    pub measures: &'static str,
    /// The unhealthy side: `below` or `above`.
    pub direction: &'static str,
    pub level: Level,
    /// `bytes` or `ratio`.
    pub unit: &'static str,
    /// The level the value must pass back over to clear (hysteresis), if it differs.
    pub recovers_at: Option<f64>,
}

/// How a kind's alerts resolve without an admin. Any alert can also be resolved by hand
/// (`POST alerts/{id}/resolve`); a later raise of the same key reopens it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Resolves {
    /// Core resolves it when the condition it reports stops holding. The condition's name when
    /// an edge reports it (its hello's and heartbeats' `conditions[].kind`, api.md §3, also the
    /// alert's `details.condition`); `None` when core watches the condition itself. Then what
    /// clears it.
    Condition(Option<&'static str>, &'static str),
    /// A later event shows it is over (a build, an install, a run, a change): which.
    Event(&'static str),
    /// Only by hand: what it reports happened, and nothing later undoes it.
    ByHand,
}

/// What a kind has to do with the query records edges send (api.md §5: `q` records, and `check`
/// records for queries a profile's `query_log` doesn't keep, decision record 0042).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Records {
    /// Not raised from them: from hellos and heartbeats, events an edge reports, core's own
    /// checks, builds, feeds or sign-ins.
    NotRaised,
    /// Raised from them (what a profile's `query_log` keeps changes what it sees); keeps no copies.
    Raised,
    /// Raised from them, and its alerts keep copies of the records they concern as evidence
    /// (`GET alerts/{id}/evidence`) until deleted.
    KeepsEvidence,
}

/// One kind.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct KindDef {
    pub kind: &'static str,
    pub alert_type: AlertType,
    pub area: Area,
    pub title: &'static str,
    pub description: &'static str,
    pub delay: Delay,
    pub resolves: Resolves,
    pub records: Records,
    pub boundary: Option<Boundary>,
}

use AlertType::{Operational as O, Security as S};
use Area::{Health as H, Lists as L, Traffic as T};
use Delay::{Immediate as Now, Waits};
use Records::{KeepsEvidence, NotRaised, Raised};
use Resolves::{ByHand, Condition, Event};

#[expect(
    clippy::too_many_arguments,
    reason = "one catalogue row, every field named at its kind"
)]
const fn k(
    kind: &'static str,
    alert_type: AlertType,
    area: Area,
    title: &'static str,
    description: &'static str,
    delay: Delay,
    resolves: Resolves,
    records: Records,
) -> KindDef {
    KindDef {
        kind,
        alert_type,
        area,
        title,
        description,
        delay,
        resolves,
        records,
        boundary: None,
    }
}

const fn with(mut d: KindDef, b: Boundary) -> KindDef {
    d.boundary = Some(b);
    d
}

/// Raised when it happens (a report, a finding, a failed step): nothing holds for a while.
const EVENT: Delay = Now("Raised when it happens; there is no ongoing condition to wait on.");
/// Raised once per finding of a check that runs after the fact.
const FINDING: Delay = Now("Raised for each finding when the check that finds it runs.");
/// A bundle build's own finding.
const BUILD: Delay = Now("Raised by the bundle build that finds it, and resolved by a later build.");

/// An edge condition's alert ([`Resolves::Condition`] with the condition's name).
const fn edge(condition: &'static str) -> Resolves {
    Condition(
        Some(condition),
        "Resolved when the edge's hello or heartbeat no longer reports the condition.",
    )
}
/// A build finding's alert.
const REBUILT: Resolves = Event(
    "Resolved by a later build of the bundle that no longer finds it, or when what it found leaves the bundle or the bundle is deleted.",
);

/// MemAvailable under which an edge holds `memory_low`, and the level it clears at.
const MEMORY_LOW: f64 = picket_api::session::MEMORY_LOW_BYTES as f64;
const MEMORY_RECOVERS: f64 =
    (picket_api::session::MEMORY_LOW_BYTES + picket_api::session::MEMORY_LOW_HYSTERESIS) as f64;

/// Every alert kind (core.md §9's table).
pub const KINDS: &[KindDef] = &[
    k(
        "dnssec_bogus",
        S,
        T,
        "DNSSEC answer failed validation",
        "Core's DNSSEC audit found an answer a client received that doesn't validate (Bogus).",
        FINDING,
        ByHand,
        KeepsEvidence,
    ),
    k(
        "upstream_disagrees",
        S,
        T,
        "Upstream answer disagrees with the cross-check",
        "An answer differs from what independent resolvers return for the same question.",
        FINDING,
        ByHand,
        KeepsEvidence,
    ),
    k(
        "category_answered",
        S,
        T,
        "Answered name later found bad",
        "A name a device was answered was later marked bad by a feed entry or a lookup provider's Block. Each device on each edge gets its own alert; answers no query record holds share one that names no device.",
        Now("Raised when the later entry or Block is matched against answers already given."),
        ByHand,
        KeepsEvidence,
    ),
    k(
        "category_blocked",
        S,
        T,
        "Request blocked by an alerting category",
        "A device's request was blocked by a feed category or a lookup provider's Block that the profile alerts on. The alert's details name the feeds and providers that blocked it, with each provider's reason.",
        EVENT,
        ByHand,
        KeepsEvidence,
    ),
    k(
        "blocked_name_reached",
        S,
        T,
        "Device reached a blocked name",
        "A network sensor or the reader on the gateway saw that a device connected to a name Picket blocks for it, for example an app with a hard-coded address that an allowed name shares. After it is resolved, another connection opens it again, usually within an hour. Allowing the name ends it.",
        EVENT,
        ByHand,
        NotRaised,
    ),
    k(
        "broad_allow",
        S,
        L,
        "Broad allow rule",
        "An allow rule matches a large part of the namespace (for example a whole top-level domain).",
        BUILD,
        REBUILT,
        NotRaised,
    ),
    with(
        k(
            "upstream_invalid_spike",
            S,
            H,
            "Many invalid upstream answers",
            "More than 1 % of an edge's upstream answers were invalid between heartbeats.",
            Waits(delayed::UPSTREAM_INVALID_SPIKE),
            Condition(
                None,
                "Resolved once the edge's invalid upstream answers have stayed at or below 1 % of its cache misses for 5 min.",
            ),
            NotRaised,
        ),
        Boundary {
            series: None,
            measures: "invalid upstream answers as a share of cache misses between two heartbeats",
            direction: "above",
            level: Level::Fixed(0.01),
            unit: "ratio",
            recovers_at: None,
        },
    ),
    k(
        "edge_key_mismatch",
        S,
        H,
        "Edge key mismatch",
        "A connection presented a key that isn't the registered key of the edge it names.",
        EVENT,
        ByHand,
        NotRaised,
    ),
    k(
        "feed_rules_dropped",
        S,
        L,
        "Feed rules dropped",
        "A feed update carried rules Picket can't use; they were dropped.",
        EVENT,
        ByHand,
        NotRaised,
    ),
    k(
        "feed_redirect_added",
        S,
        L,
        "Feed added a redirect",
        "A feed update added rules that answer names with other addresses.",
        EVENT,
        ByHand,
        NotRaised,
    ),
    k(
        "ui_auth_failures",
        S,
        H,
        "Repeated sign-in failures",
        "Many failed sign-ins to the web UI came from one address.",
        EVENT,
        ByHand,
        NotRaised,
    ),
    k(
        "edge_offline",
        O,
        H,
        "Edge offline",
        "An edge has not been in contact with core. It keeps filtering with the configuration it last applied.",
        Waits(delayed::EDGE_OFFLINE),
        Condition(
            None,
            "Resolved when the edge is in contact again (a hello or a heartbeat).",
        ),
        NotRaised,
    ),
    k(
        "edge_update_failed",
        O,
        H,
        "Edge update failed",
        "An edge reported that installing a new release failed.",
        EVENT,
        Event("Resolved when the edge reports a later update that didn't fail."),
        NotRaised,
    ),
    k(
        "edge_activation_failed",
        O,
        H,
        "Edge activation failed",
        "An edge can't put a new configuration, bundle, verdict set version or UniFi assignment into service; the alert names it, the step that failed and the edge's reason. The settings before it stay in use, access that the change takes away included. If the change comes with another UniFi assignment, that lasts until the old one's lease ends, which the alert names; then DNS on the edge's UniFi networks is refused. Another UniFi controller ends the old assignment at once. What the edge serves now is in its rollout status: if part of the version was already live, the edge undoes it, which ends in an activation_reverted event or, when the undo can't finish, a recovery_unavailable warning.",
        Waits(delayed::EDGE_ACTIVATION_FAILED),
        Condition(
            None,
            "Resolved when the edge runs that version after all or fully runs the one core named instead, or when it no longer needs the bundle, verdict set or assignment.",
        ),
        NotRaised,
    ),
    k(
        "recovery_unavailable",
        O,
        H,
        "Edge can't undo a failed activation",
        "An edge couldn't take a failed activation back to the configuration it ran before: the undo failed for good, or three times. It keeps filtering with the part-old, part-new state the activation reached, tries the undo again before each later activation, and otherwise goes on from that state.",
        EVENT,
        Event(
            "One warning per edge. Resolved when the same run of the edge completes an activation or finishes the undo, or when the edge restarts and checks in again.",
        ),
        NotRaised,
    ),
    k(
        "edge_listener_failed",
        O,
        H,
        "Edge can't open a DNS port",
        "An edge can't open one of the ports it answers DNS on.",
        Waits(delayed::EDGE_LISTENER_FAILED),
        edge("listener_failed"),
        NotRaised,
    ),
    k(
        "edge_upstream_down",
        O,
        H,
        "Upstream group down",
        "Every upstream of a group is failing on an edge.",
        Waits(delayed::EDGE_UPSTREAM_DOWN),
        edge("upstream_down"),
        NotRaised,
    ),
    k(
        "edge_spool_evicting",
        O,
        H,
        "Edge discarding unsent records",
        "An edge's spool is full and it discards the oldest records core hasn't received.",
        Waits(delayed::EDGE_SPOOL_EVICTING),
        edge("spool_evicting"),
        NotRaised,
    ),
    with(
        k(
            "edge_memory_low",
            O,
            H,
            "Edge memory low",
            "An edge reports that available memory is low.",
            Waits(delayed::EDGE_MEMORY_LOW),
            edge("memory_low"),
            NotRaised,
        ),
        Boundary {
            series: Some("mem_available"),
            measures: "the edge's MemAvailable",
            direction: "below",
            level: Level::Fixed(MEMORY_LOW),
            unit: "bytes",
            recovers_at: Some(MEMORY_RECOVERS),
        },
    ),
    k(
        "edge_fw_set_full",
        O,
        H,
        "Firewall set nearly full",
        "An edge's firewall set of the destinations devices may connect to is at least 80% full. Once it is full, newly allowed addresses aren't let through.",
        Waits(delayed::EDGE_FW_SET_FULL),
        edge("fw_set_full"),
        NotRaised,
    ),
    k(
        "edge_fw_repairs",
        O,
        H,
        "Firewall rules repaired",
        "An edge found its firewall rules changed by something else and put them back.",
        Now("Raised from each repair the edge reports."),
        Condition(None, "Resolved when an hour passes with 10 repairs or fewer."),
        NotRaised,
    ),
    k(
        "edge_fw_ack_late",
        O,
        H,
        "Late firewall confirmations",
        "An edge repeatedly answered DNS queries before its firewall helper confirmed the temporary allow. A client may have tried to connect before the destination was reachable, though a late confirmation alone does not prove a connection failed.",
        Now(
            "Raised once at least 5 late firewall confirmations occur across at least 3 heartbeats spanning at least 30 s within 5 min.",
        ),
        Condition(
            None,
            "Resolved after 5 min of continuous heartbeat reporting with no late firewall confirmations.",
        ),
        NotRaised,
    ),
    k(
        "edge_fw_drift",
        O,
        H,
        "Firewall rules drifting",
        "An edge reports its firewall rules keep differing from what Picket set.",
        Waits(delayed::EDGE_FW_DRIFT),
        edge("fw_drift"),
        NotRaised,
    ),
    k(
        "edge_helper_unreachable",
        O,
        H,
        "Edge helper unreachable",
        "An edge can't reach picket-edge-helper, which manages the firewall.",
        Waits(delayed::EDGE_HELPER_UNREACHABLE),
        edge("helper_unreachable"),
        NotRaised,
    ),
    k(
        "edge_ssd_unavailable",
        O,
        H,
        "Edge SSD unavailable",
        "An edge's SSD storage is missing or unusable.",
        Waits(delayed::EDGE_SSD_UNAVAILABLE),
        edge("ssd_unavailable"),
        NotRaised,
    ),
    k(
        "edge_name_reader_down",
        O,
        H,
        "Reader of connection names isn't working",
        "Reading the names of connections is switched on for an edge, but it doesn't work, so nothing would tell if a device reached a blocked name by its address. DNS filtering isn't affected. The detail says why: UniFi doesn't count connections (switch on Traffic Identification), the firewall helper doesn't answer, or the reader doesn't run.",
        Waits(delayed::EDGE_NAME_READER_DOWN),
        edge("name_reader_down"),
        NotRaised,
    ),
    k(
        "edge_names_skipped",
        O,
        H,
        "Names of connections skipped",
        "More new connections came at once than an edge can check, so the reader of connection names skipped some. If a blocked name was among them, no alert told of it. DNS blocking and the firewall aren't affected. The alert counts the skipped names until you resolve it.",
        EVENT,
        ByHand,
        NotRaised,
    ),
    k(
        "edge_state_not_saved",
        O,
        H,
        "Edge can't store its state",
        "An edge can't write its state file in its data directory. Changes to clients, devices and groups in UniFi, new DNS redirect rules and updates wait until it can, and a restart would start with what the edge stored last. DNS goes on. After a restart on a disk that is read-only or fails, access that was taken away since may come back until the edge reaches core. The detail says why: no free space, a read-only disk, or writes that fail.",
        Waits(delayed::EDGE_STATE_NOT_SAVED),
        edge("state_not_saved"),
        NotRaised,
    ),
    k(
        "edge_update_result_unread",
        O,
        H,
        "Edge can't read its last update's result",
        "An edge can't read the file in which its updater says how the last updates ended. It installs no update until it can, since a release that failed before might be installed again. DNS isn't affected.",
        Waits(delayed::EDGE_UPDATE_RESULT_UNREAD),
        edge("update_result_unread"),
        NotRaised,
    ),
    k(
        "edge_diag_off_ssd",
        O,
        H,
        "Edge diagnostics off its SSD",
        "An edge's SSD passes its checks, but the edge can't write its diagnostics there, so they go to the gateway's own storage (the eMMC on UniFi) instead. The detail says why: the logs directory or file has the wrong owner or permissions, the SSD is down to its free-space floor, writes fail, or the SSD takes them more slowly than they come.",
        Waits(delayed::EDGE_DIAG_OFF_SSD),
        edge("diag_off_ssd"),
        NotRaised,
    ),
    k(
        "edge_spool_off_ssd",
        O,
        H,
        "Edge log spool off its SSD",
        "An edge's SSD passes its checks, but the edge's log spool writes its records to the gateway's own storage (the eMMC on UniFi) instead. The detail says why: the SSD is down to its free-space floor and evicting older records can't make room, or writes to it fail.",
        Waits(delayed::EDGE_SPOOL_OFF_SSD),
        edge("spool_off_ssd"),
        NotRaised,
    ),
    k(
        "edge_bundles_off_ssd",
        O,
        H,
        "Edge lists off its SSD",
        "An edge keeps its lists on the gateway's own storage instead of its SSD, and something needs attention: the SSD is down and the edge runs from a copy, the copy isn't complete, or a new configuration waits because it doesn't fit.",
        Waits(delayed::EDGE_BUNDLES_OFF_SSD),
        edge("bundles_off_ssd"),
        NotRaised,
    ),
    k(
        "edge_cold_unchecked",
        O,
        H,
        "Edge refuses unchecked names",
        "An edge can't check names against part of a bundle, so it refuses the names that nothing else decides (SERVFAIL) for the profiles that block with it. Names on lists in memory stay blocked, and allowed names work.",
        Waits(delayed::EDGE_COLD_UNCHECKED),
        edge("cold_unchecked"),
        NotRaised,
    ),
    k(
        "edge_crash_loop",
        O,
        H,
        "Edge restarting repeatedly",
        "An edge restarted many times in a short time.",
        EVENT,
        Condition(None, "Resolved after 10 min without a new start of the edge."),
        NotRaised,
    ),
    k(
        "edge_panic",
        O,
        H,
        "Edge internal error",
        "An edge reported an internal error (a panic) in one of its tasks; the alert's details name the task and its message. A query task's panic fails that query's answer; a background task is restarted, and a panic in a task the edge can't run without makes the edge exit. The edge's health and crash-loop alerts show whether it is running.",
        EVENT,
        ByHand,
        NotRaised,
    ),
    k(
        "edge_redirect_missing",
        O,
        H,
        "Port-53 redirect unverified",
        "An edge can't verify that every TCP and UDP port-53 flow is redirected to its DNS port at one of the gateway's own addresses, so some queries on monitor and off networks may be unfiltered.",
        Waits(delayed::EDGE_REDIRECT_MISSING),
        edge("redirect_missing"),
        NotRaised,
    ),
    k(
        "edge_unifi_conflict",
        O,
        H,
        "UniFi setting conflicts",
        "A UniFi setting on the gateway conflicts with Picket.",
        Waits(delayed::EDGE_UNIFI_CONFLICT),
        edge("unifi_conflict"),
        NotRaised,
    ),
    k(
        "edge_fw_layout_unknown",
        O,
        H,
        "Unknown firewall layout",
        "An edge finds no safe place for its firewall check on a network. DNS goes on answering, but where UniFi blocks the network by default, its clients may not be able to open new connections.",
        Waits(delayed::EDGE_FW_LAYOUT_UNKNOWN),
        edge("fw_layout_unknown"),
        NotRaised,
    ),
    k(
        "edge_fw_catch_all",
        O,
        H,
        "Destination block isn't a full Reject",
        "A network with Enforce has no UniFi Block All policy that rejects every connection. Without one, or with one for only some connection states, devices may reach destinations that Picket didn't let through. With the action Block it works, but refused connections time out. With other policies below it, it refuses everything, but Picket can't open anything.",
        Waits(delayed::EDGE_FW_CATCH_ALL),
        edge("fw_catch_all"),
        NotRaised,
    ),
    k(
        "edge_helper_disabled",
        O,
        H,
        "Edge helper disabled",
        "picket-edge-helper is disabled on an edge, so firewall enforcement is off.",
        Waits(delayed::EDGE_HELPER_DISABLED),
        edge("helper_disabled"),
        NotRaised,
    ),
    k(
        "edge_page_file_refetched",
        O,
        H,
        "Edge page file could not be verified",
        "An edge could not read or verify a page file used by a bundle or verdict set.",
        EVENT,
        ByHand,
        NotRaised,
    ),
    k(
        "edge_tls_version_refused",
        O,
        H,
        "Client refused for its TLS handshake",
        "An edge refused clients whose TLS handshakes it doesn't accept: no TLS 1.3, or no signature algorithms.",
        EVENT,
        Condition(
            None,
            "Resolved after 24 h without a refused handshake from the client.",
        ),
        NotRaised,
    ),
    k(
        "edge_firmware_unsupported",
        O,
        H,
        "Gateway firmware unsupported",
        "An edge runs on gateway firmware older than the minimum.",
        Now("Raised from the firmware version the edge reports when it connects."),
        Condition(
            None,
            "Resolved once the firmware the edge reported meets the minimum (its next hello).",
        ),
        NotRaised,
    ),
    k(
        "edge_firmware_check_failed",
        O,
        H,
        "Self-check after a firmware change failed",
        "An edge's self-checks failed after the gateway's firmware changed. It keeps running, but the new firmware may have broken part of its setup. It checks again every 10 minutes.",
        Waits(delayed::EDGE_FIRMWARE_CHECK_FAILED),
        edge("firmware_check_failed"),
        NotRaised,
    ),
    k(
        "edge_secrets_unavailable",
        O,
        H,
        "Edge can't use its secrets",
        "An edge can't open or fetch the secrets core sent it, so lookups that need them fail.",
        Waits(delayed::EDGE_SECRETS_UNAVAILABLE),
        edge("secrets_unavailable"),
        NotRaised,
    ),
    k(
        "edge_oom_killed",
        O,
        H,
        "Edge killed for lack of memory",
        "The kernel killed an edge's picket-edge process because memory ran out (its service's limit, or the whole gateway's), so the edge stopped filtering until it restarted. The edge reports it once it is running again, with the configuration it was activating if any. An edge killed during the activation of the same configuration and bundle versions three times stops trying them until core sends different ones; its rollout status shows it.",
        Waits(delayed::EDGE_OOM_KILLED),
        Condition(
            Some("oom_killed"),
            "Resolved when the edge has run for an hour since the kill, or reports without the condition.",
        ),
        NotRaised,
    ),
    k(
        "edge_start_fallback",
        O,
        H,
        "Edge can't start with its configuration",
        "An edge can't start with the configuration it had stored: starting with it crashed the edge at least three times in a row, or it can't run. So the edge answers no DNS: DNS is off on purpose because the filter can't be loaded. Meanwhile it tries the current configuration, and gives up on it after three attempts that crash too, until core sends a different one.",
        Waits(delayed::EDGE_START_FALLBACK),
        edge("start_fallback"),
        NotRaised,
    ),
    k(
        "edge_unifi_assignment",
        O,
        H,
        "Edge refuses UniFi-assigned access",
        "An edge has no UniFi assignment it can apply: none yet, its lease expired (no complete read of its controller within the maximum age, or core refuses the reads because its own clock isn't synchronised), its clock isn't synchronised so the lease can't be checked, or its clock is ahead so the lease seems to have ended. The edge refuses DNS until one applies; it never falls back to broader permissions.",
        Waits(delayed::EDGE_UNIFI_ASSIGNMENT),
        edge("unifi_assignment"),
        NotRaised,
    ),
    k(
        "edge_unifi_nat",
        O,
        H,
        "UniFi DNS redirect or firewall policy needs attention",
        "An edge's UniFi DNS redirection or managed DNS/DoT/DoH block firewall policy work didn't reach its goal: another NAT rule handles the same traffic (Picket writes nothing), a rule couldn't be removed yet, a write or ordering check failed, UniFi DPI is disabled, zone-based firewall policies are unavailable, or untracked PicketEdge: resources were found. The key says which; the detail names the intents or error.",
        Waits(delayed::EDGE_UNIFI_NAT),
        edge("unifi_nat"),
        NotRaised,
    ),
    k(
        "edge_unifi_controller",
        O,
        H,
        "UniFi controller request failed",
        "An edge's request to its UniFi controller failed: unreachable, an untrusted certificate, an API key that was refused or can only read (`unauthorized`, `forbidden`: set a new key of an admin), an endpoint this release can't read, or a controller with more than one site (`multi_site_unsupported`: only single-site controllers are supported). The detail names the error. The last complete snapshot stays in force until it expires.",
        Waits(delayed::EDGE_UNIFI_CONTROLLER),
        edge("unifi_controller"),
        NotRaised,
    ),
    k(
        "edge_unifi_assignment_conflict",
        O,
        H,
        "UniFi assignment conflict",
        "A client's mapped UniFi groups give several profiles, none of them its network's, or a UniFi device's tags give several profiles. The edge refuses its ordinary DNS until the memberships are fixed.",
        Waits(delayed::EDGE_UNIFI_ASSIGNMENT_CONFLICT),
        edge("unifi_assignment_conflict"),
        NotRaised,
    ),
    k(
        "unifi_read_failed",
        O,
        H,
        "UniFi controller read failed",
        "An edge sent a complete read of its controller that core didn't store: it lacks client groups, device tags or adoption state the last snapshot had (`capability_lost`), or lists no networks where the last snapshot had some (`empty_networks`). A read that failed with a controller error (unreachable, refused, a list over its bound, more than one site) raises `edge_unifi_controller` instead, after its delay, and leaves this alert as it is. Core keeps the edge's last complete snapshot; the detail names the reason.",
        Now("Raised, per edge, by each complete read core refuses to store for one of these reasons."),
        Event(
            "Resolved by a complete read core stores that is newer than every other complete read it holds, the refused one included.",
        ),
        NotRaised,
    ),
    k(
        "unifi_snapshot_stale",
        O,
        H,
        "UniFi reconciliation stopped",
        "No complete read of an edge's controller arrived within three refresh periods. Its snapshot is still in force until it reaches the maximum age.",
        Now("Raised by core's check every 15 seconds."),
        Condition(
            None,
            "Resolved when a complete read of the edge's controller arrives.",
        ),
        NotRaised,
    ),
    k(
        "unifi_snapshot_expired",
        O,
        H,
        "UniFi snapshot expired",
        "An edge's last complete read of its controller is older than the maximum age (or there is none): its assignment has expired and it refuses DNS.",
        Now("Raised by core's check every 15 seconds."),
        Condition(
            None,
            "Resolved when a complete read of the edge's controller arrives.",
        ),
        NotRaised,
    ),
    k(
        "unifi_profiles_lost",
        O,
        H,
        "UniFi networks lost their profiles",
        "An edge's UniFi controller, its API key or its certificate setting changed, so the profiles and the destination access set before don't apply any more. DNS is refused on those networks, and nothing is opened for them. The details name the networks and say what to do.",
        Now("Raised when a read shows another console, otherwise by core's check every 15 seconds."),
        Condition(
            None,
            "Resolved when each of these networks' settings was confirmed for the new controller or removed.",
        ),
        NotRaised,
    ),
    k(
        "unifi_version_unsupported",
        O,
        H,
        "UniFi Network version unsupported",
        "An edge's UniFi Network application is older than the oldest version this release supports. Picket goes on working with it as far as it can.",
        Now("Raised by core's check every 15 seconds, from the version in the last complete read."),
        Condition(None, "Resolved when a complete read shows a supported version."),
        NotRaised,
    ),
    k(
        "unifi_profile_object",
        O,
        H,
        "UniFi group or tag needs attention",
        "A client group or device tag on an edge's controller has one of Picket's name prefixes (Picket:Default: or Picket:Allow:) but not exactly a profile's ID (or Picket:Default:none) after it, so Picket leaves it alone; or Picket couldn't create, merge or delete one of its own. The detail says which.",
        Now("Raised by core's check every 15 seconds."),
        Condition(
            None,
            "Resolved when the group or tag is renamed or removed in UniFi, or the change goes through.",
        ),
        NotRaised,
    ),
    k(
        "unifi_member_without_client",
        O,
        H,
        "UniFi group member has no client record",
        "A UniFi client group lists a MAC address that is in neither the saved nor the active clients of the controller, such as a client that was forgotten. The group's policy still applies if the device reconnects. The details name the groups and the profiles they map to.",
        Now("Raised, per edge and MAC address, once two complete reads in a row find no record."),
        Condition(
            None,
            "Resolved when a complete read finds a client record again, or no client group lists the MAC address any more.",
        ),
        NotRaised,
    ),
    k(
        "edge_proxy_unreachable",
        O,
        H,
        "Edge can't reach a proxy",
        "An edge can't connect to a proxy its upstream groups or lookup providers route through, so they fail there; nothing connects directly instead. A wrong reachable_from on the proxy shows here.",
        Waits(delayed::EDGE_PROXY_UNREACHABLE),
        edge("proxy_unreachable"),
        NotRaised,
    ),
    k(
        "edge_external_health_failed",
        O,
        H,
        "External health check failed",
        "A local health check drop-in reported a failure, became stale, could not be read, or sent no report on an edge.",
        Waits(delayed::EDGE_EXTERNAL_HEALTH_FAILED),
        edge("external_health_failed"),
        NotRaised,
    ),
    k(
        "edge_external_health_repaired",
        O,
        H,
        "External health check repaired drift",
        "A local health check drop-in on an edge detected drift and automatically repaired it.",
        Waits(delayed::EDGE_EXTERNAL_HEALTH_REPAIRED),
        edge("external_health_repaired"),
        NotRaised,
    ),
    k(
        "edge_ap_guard_deploy_failed",
        O,
        H,
        "AP guard deployment failed",
        "An edge could not deploy or update picket-unifi-guard on a supported UniFi access point.",
        Waits(delayed::EDGE_AP_GUARD_DEPLOY_FAILED),
        edge("ap_guard_deploy_failed"),
        NotRaised,
    ),
    k(
        "edge_ap_guard_left_behind",
        O,
        H,
        "AP guard left on an access point",
        "An access point that is no longer a target for picket-unifi-guard may still have it: the edge couldn't remove it, or can't tell.",
        Waits(delayed::EDGE_AP_GUARD_LEFT_BEHIND),
        edge("ap_guard_left_behind"),
        NotRaised,
    ),
    k(
        "guard_missing",
        O,
        H,
        "Picket Guard not installed",
        "An edge confirmed locally that Picket Guard is not installed on the gateway.",
        Now("Raised when the edge's independent local check confirms Picket Guard is absent."),
        Condition(
            None,
            "Resolved when Picket Guard installation is verified on the gateway or the gateway is removed.",
        ),
        NotRaised,
    ),
    k(
        "network_cleanup_failed",
        O,
        H,
        "Obsolete UniFi redirect cleanup failed",
        "An edge could not remove an obsolete Picket-owned UniFi DNS redirect rule after a network was deleted or unassigned.",
        Now("Raised when a controller cleanup write or verification fails."),
        Condition(
            None,
            "Resolved when the obsolete rule is verified removed or dismissed, when the network needs it again, or when the edge is removed.",
        ),
        NotRaised,
    ),
    k(
        "dns_redirect_repaired",
        O,
        H,
        "DNS redirect restored with uninterrupted protection",
        "An unexpected DNS redirect gap was repaired and verified while UniFi gateway firewall policies blocked direct DNS throughout the repair.",
        Now("Recorded when full repair and uninterrupted gateway firewall protection are verified."),
        Condition(
            None,
            "Cleared automatically once uninterrupted protection is verified.",
        ),
        NotRaised,
    ),
    k(
        "temporary_allow_refused",
        O,
        H,
        "Temporary allow refused",
        "A requested temporary allow was refused because a governing profile no longer permits temporary allows, the device moved, or the edge reached its temporary-allow capacity.",
        Now("Raised when a requested temporary allow is refused by an edge or by a profile change."),
        ByHand,
        NotRaised,
    ),
    k(
        "dns_redirect_exposure",
        S,
        H,
        "Possible DNS exposure during redirect gap",
        "A managed DNS redirect was missing or unverified without confirmed uninterrupted gateway firewall protection. Review UniFi logs for the affected interval before resolving.",
        Now("Raised when an unexpected redirect gap had confirmed or possible DNS exposure."),
        ByHand,
        NotRaised,
    ),
    k(
        "proxy_unreachable",
        O,
        H,
        "Core can't reach a proxy",
        "A connection core's resolver, the cross-check, the DNSSEC audit or a dns lookup provider opened through a proxy couldn't reach or verify the proxy itself, so it failed; nothing connects directly instead.",
        Now("Raised when such a connection fails to reach the proxy."),
        Condition(
            None,
            "Resolved when a connection through the proxy reaches it again, the proxy is deleted, or core restarts.",
        ),
        NotRaised,
    ),
    k(
        "release_invalid",
        O,
        H,
        "Bundled edge release invalid",
        "The edge release bundled with core failed verification, so no edge is offered it.",
        EVENT,
        Event("Resolved when core's check of its bundled edge release, at start, passes."),
        NotRaised,
    ),
    k(
        "feed_provider_down",
        O,
        H,
        "Feed provider failing",
        "A feed provider's checks keep failing.",
        Waits(delayed::FEED_PROVIDER_DOWN),
        Condition(
            None,
            "Resolved by the provider's next successful check, or when the provider is deleted.",
        ),
        NotRaised,
    ),
    k(
        "feed_provider_on_backup",
        O,
        H,
        "Feed provider reads its backup source",
        "A bundled feed preset's first source can't be read. Picket reads the same lists from the preset's other source.",
        Now(
            "Raised once the first source has failed for a day, or for an hour if it isn't there or has another owner, and the backup works.",
        ),
        Condition(
            None,
            "Resolved once the first source works again, or when the provider is disabled, deleted or has another source.",
        ),
        NotRaised,
    ),
    k(
        "feed_provider_other_account",
        O,
        H,
        "Feed provider's source has another owner",
        "The account behind a bundled feed preset's source isn't the one that Picket knows. Picket takes no list from it, and the lists in place stay.",
        Now("Raised by the first check that finds another account."),
        Condition(
            None,
            "Resolved by the provider's next check that reads its source, or when the provider is disabled or deleted.",
        ),
        NotRaised,
    ),
    k(
        "built_in_module",
        O,
        H,
        "Built-in module or plugin",
        "At a start, Picket's own version of a module took the place of a plugin with the same name, or couldn't, so that the plugin stays.",
        Now("Raised at a start, as one alert for each module."),
        ByHand,
        NotRaised,
    ),
    k(
        "plugin_missing",
        O,
        H,
        "Plugin can't run",
        "Feed or lookup providers wait for a plugin that isn't there or doesn't work. Feeds keep their last version. New names aren't looked up.",
        Now("Raised at once, as one alert for each plugin."),
        Condition(
            None,
            "Resolved when the plugin runs again, or when no provider in use needs it.",
        ),
        NotRaised,
    ),
    k(
        "plugin_crashing",
        O,
        H,
        "Plugin keeps crashing",
        "A lookup plugin crashed ten times in a row, each time within ten minutes of its start. Picket now waits five minutes after each crash before it asks the plugin again, so new names wait for their lookups. A plugin that crashes before it answers anything raises \"Lookup provider down\" instead.",
        Now("Raised at the tenth crash in a row, as one alert for each plugin."),
        Condition(
            None,
            "Resolved once the plugin has run for ten minutes, or when it is replaced, switched off or removed, or no provider uses it. When Picket restarts, it counts the crashes from zero.",
        ),
        NotRaised,
    ),
    k(
        "feed_down",
        O,
        H,
        "Feed failing",
        "A feed's checks keep failing, or its file is over the download limit; its last good content stays in use.",
        Waits(delayed::FEED_DOWN),
        Condition(
            None,
            "Resolved by the feed's next successful check, or when the feed is deleted.",
        ),
        NotRaised,
    ),
    k(
        "feed_files_failing",
        O,
        H,
        "Selected feed files unreadable",
        "Files a feed provider selects can't be read to detect their format, so they have no feed and block nothing.",
        Waits(delayed::FEED_FILES_FAILING),
        Condition(
            None,
            "Resolved by the first check after which no selected file is unreadable, or when the provider is disabled or deleted.",
        ),
        NotRaised,
    ),
    k(
        "feed_stale",
        O,
        H,
        "Feed not updated",
        "A feed hasn't changed for longer than its history says it should.",
        Now("Raised when the feed is later than its own update history allows (alerts.feed_stale_days)."),
        Event("Resolved when the feed changes, or when it is deleted or its provider retargeted."),
        NotRaised,
    ),
    k(
        "feed_added",
        O,
        L,
        "Feed added",
        "A feed provider's listing gained a feed, and Picket added it.",
        EVENT,
        Event(
            "Resolved once the feed joins a bundle, is disabled or is deleted; a provider's alert for files skipped past the cap once none is skipped.",
        ),
        NotRaised,
    ),
    k(
        "sqs_queue_down",
        O,
        H,
        "SQS queue failing",
        "An SQS queue that feed providers subscribe to keeps failing to be read; each subscriber's status shows it.",
        Waits(delayed::SQS_QUEUE_DOWN),
        Condition(
            None,
            "Resolved when the queue's receives and deletes work again, or the queue is deleted or no enabled feed provider subscribes to it.",
        ),
        NotRaised,
    ),
    k(
        "feed_provider_listing_incomplete",
        O,
        L,
        "Feed provider listing incomplete",
        "A feed provider's listing was cut short, so feeds past the cut weren't seen.",
        EVENT,
        Event("Resolved when a listing of the provider finishes."),
        NotRaised,
    ),
    k(
        "feed_limit_reached",
        O,
        L,
        "Feed limit reached",
        "A feed provider lists more feeds than Picket keeps for it.",
        EVENT,
        Condition(
            None,
            "Resolved once no selected file of the provider is skipped for lack of room.",
        ),
        NotRaised,
    ),
    k(
        "feed_held",
        O,
        L,
        "Feed update held",
        "A feed update was held back by a safety gate and waits for a decision.",
        EVENT,
        Event(
            "Resolved when a later run of the feed is applied, or when its source serves the earlier version again.",
        ),
        NotRaised,
    ),
    k(
        "feed_parser_replay",
        O,
        L,
        "Feed not re-read",
        "After an update, Picket reads a feed's lines differently. Reading its current file again would let more through and waits for approval, or could not be applied. The feed keeps its entries as they were.",
        EVENT,
        Event("Resolved when the file is read again, or a later update of the feed is applied."),
        NotRaised,
    ),
    k(
        "feed_rebuilt",
        O,
        H,
        "Feed entries rebuilt",
        "A feed's stored entries were damaged on disk. They were rebuilt from what could still be read and the feed's kept downloads.",
        EVENT,
        ByHand,
        NotRaised,
    ),
    k(
        "bundle_build_failed",
        O,
        H,
        "Bundle build failed",
        "A bundle failed to build; its previous build, if any, is retained.",
        BUILD,
        Event("Resolved by the bundle's next successful build."),
        NotRaised,
    ),
    with(
        k(
            "bundle_over_budget",
            O,
            H,
            "Bundle over its memory budget",
            "A bundle's built version, or the verdict sets an edge needs, don't fit the memory budget.",
            BUILD,
            Event("Resolved by a build that fits the budget, or when the bundle fits the edge's budget."),
            NotRaised,
        ),
        Boundary {
            series: None,
            measures: "the bundle's hot part against its memory budget (hot_max_mib, or the edge's budget)",
            direction: "above",
            level: Level::Fixed(1.0),
            unit: "ratio",
            recovers_at: None,
        },
    ),
    with(
        k(
            "bundle_cold_share",
            O,
            H,
            "Bundle relies on its cold part",
            "A bundle's cold part answered more than 1 % of its blocks over 24 h.",
            Waits(delayed::BUNDLE_COLD_SHARE),
            Condition(
                None,
                "Resolved once the share has stayed at or below 1 % for the kind's delay, or when the bundle is deleted or has no cold part.",
            ),
            Raised,
        ),
        Boundary {
            series: None,
            measures: "the cold part's share of the bundle's blocks over 24 h",
            direction: "above",
            level: Level::Fixed(crate::logs::cold_share::SHARE_LIMIT),
            unit: "ratio",
            recovers_at: None,
        },
    ),
    k(
        "broad_block",
        O,
        L,
        "Broad block rule",
        "A block rule matches a large part of the namespace.",
        BUILD,
        REBUILT,
        NotRaised,
    ),
    k(
        "allow_override",
        O,
        L,
        "Block overridden by an allow bundle",
        "An allow bundle overrides blocks of a block bundle where a profile uses both.",
        BUILD,
        REBUILT,
        NotRaised,
    ),
    k(
        "bundle_guardrail",
        O,
        L,
        "Bundle warning",
        "A bundle build or browser list found something to review.",
        BUILD,
        REBUILT,
        NotRaised,
    ),
    k(
        "picket_rules_off",
        O,
        L,
        "New Picket rule is off",
        "An update brought a rule that allows a name you block, or Core can't tell whether you do, so the rule starts off.",
        Now("Raised at the first start of the release that brings the rule."),
        Event("Resolved when the rules are switched on. Resolve it by hand to keep them off."),
        NotRaised,
    ),
    k(
        "safety_finding",
        O,
        L,
        "Entry also on a reference list",
        "A block feed's entries are also on a reference list; they still block.",
        BUILD,
        REBUILT,
        NotRaised,
    ),
    k(
        "safety_check_incomplete",
        O,
        L,
        "Safety check could not run",
        "A reference or allow bundle passed the safety checker's in-memory limit, so checks against it were skipped.",
        Now("Raised when a safety check skips a bundle that exceeds the matcher limit."),
        Event(
            "Resolved when a later check loads the bundle, or when the bundle is no longer used by safety checks.",
        ),
        NotRaised,
    ),
    k(
        "lookup_provider_down",
        O,
        H,
        "Lookup provider down",
        "A lookup provider can't be used: its breaker is open, it is paused after rate-limiting or repeated refusals on core or an edge, or its plugin keeps crashing before it answers anything.",
        Waits(delayed::LOOKUP_PROVIDER_DOWN),
        Condition(None, "Resolved when the provider is usable again."),
        NotRaised,
    ),
    k(
        "lookup_provider_auth_failed",
        O,
        H,
        "Lookup provider credentials failed",
        "A lookup provider rejected credentials (HTTP 401) or is missing a referenced secret. Cached verdicts remain usable, and automatic retries are throttled until credentials recover.",
        Now(
            "Raised as soon as a lookup provider fails authentication or cannot resolve a referenced secret.",
        ),
        Condition(
            None,
            "Resolved automatically when the provider answers or its credentials or configuration are updated.",
        ),
        NotRaised,
    ),
    k(
        "lookup_self_test_failed",
        O,
        H,
        "Lookup provider self-test failed",
        "A lookup provider's self-test failed twice in a row: it gave the wrong verdict, or the call failed.",
        Now("Raised when a confirmation self-test fails again; the confirmation is its own delay."),
        Event("Resolved by a self-test of the provider that passes, or when the test is removed."),
        NotRaised,
    ),
    k(
        "dnssec_unavailable",
        O,
        H,
        "DNSSEC validation stalled",
        "Answers wait for DNSSEC validation and none is validated.",
        Waits(delayed::DNSSEC_UNAVAILABLE),
        Condition(None, "Resolved when DNSSEC validation runs again."),
        NotRaised,
    ),
    k(
        "crosscheck_paused",
        O,
        H,
        "Independent DNS checks paused",
        "Independent DNS checks are paused because the configured group shares an upstream, provider, address or TLS domain with device DNS forwarding. Ordinary DNS and DNSSEC validation continue.",
        Now(
            "Raised as soon as a configuration change creates provider overlap while independent DNS checks are enabled.",
        ),
        Condition(
            None,
            "Resolved automatically when the provider overlap ends or independent DNS checks are turned off.",
        ),
        NotRaised,
    ),
    k(
        "lanca_listener_other_root",
        O,
        H,
        "Edge certificate not from the current LAN CA root",
        "An online edge's DoT or DoH serves a certificate from another root, or none, after a rotation: devices \
         trusting the current root reject it. Often core's clock isn't synchronised (certificate requests are refused \
         until it is).",
        Waits(delayed::LANCA_LISTENER_OTHER_ROOT),
        Condition(
            None,
            "Resolved when neither has served a certificate from another root, or none, for the delay, or the edge goes offline (edge_offline covers that).",
        ),
        NotRaised,
    ),
    k(
        "trust_store_certificate_expiring",
        O,
        H,
        "Trust store certificate expires soon",
        "A certificate in a trust store that an upstream, a provider or an HTTPS proxy uses expires within 30 days. A trust anchor's own \
         dates aren't checked, so servers it vouches for stay accepted while their certificates are valid; replace it before it \
         expires. The alert names the store, the certificate and what uses the store.",
        Now(
            "Checked when core starts, after each configuration change and daily; a certificate's expiry date is its own delay.",
        ),
        Condition(
            None,
            "Resolved when the certificate leaves the store (replaced), the store is deleted or nothing uses it any more, or the \
             certificate has expired (trust_store_certificate_expired follows).",
        ),
        NotRaised,
    ),
    k(
        "trust_store_certificate_expired",
        O,
        H,
        "Trust store certificate expired",
        "A certificate in a trust store that an upstream, a provider or an HTTPS proxy uses has expired. A trust anchor's own dates \
         aren't checked, so servers it vouches for are still accepted while their certificates are valid: replace it, as an \
         expired authority is no longer maintained. The alert names the store, the certificate and what uses the store.",
        Now("Checked when core starts, after each configuration change and daily."),
        Condition(
            None,
            "Resolved when the certificate leaves the store (replaced), or the store is deleted or nothing uses it any more.",
        ),
        NotRaised,
    ),
    k(
        "attribution_mismatch",
        O,
        H,
        "Block attribution mismatch",
        "Core attributed a block to other rules than the edge reported.",
        FINDING,
        ByHand,
        Raised,
    ),
    k(
        "attribution_unavailable",
        O,
        H,
        "Block attribution unavailable",
        "Core couldn't attribute blocks because the bundle version they used is gone.",
        FINDING,
        ByHand,
        Raised,
    ),
    k(
        "possible_overblock",
        O,
        L,
        "Block that a feed's own exception would prevent",
        "Logged queries were blocked by a feed whose own exception covers them. Either the shared bundle can't apply the exception, and the answer or name would otherwise pass; or the feed exempts the query name and its rules still blocked the answer, which is expected. The alert's details say which, with the rules, the deciding hop and example queries.",
        Now(
            "Raised when the analysis of logged queries finds the first such block; later ones add to its count.",
        ),
        ByHand,
        Raised,
    ),
    k(
        "wire_mismatch",
        O,
        H,
        "Logged answer doesn't match",
        "A reply core rebuilt from the logged answer differs from what the edge reported.",
        FINDING,
        ByHand,
        KeepsEvidence,
    ),
    k(
        "transition_false_block",
        O,
        H,
        "Blocked during activation transition",
        "An edge blocked a query during an activation window that neither the previous nor the target manifest blocks. Core checks the window's queries whatever each profile's query log keeps, about 100,000 per window of those the log doesn't keep (the alert counts the rest as not kept), and counts indeterminate results separately. The alert keeps copies of the records it concerns, including those the query log doesn't keep, until the alert is deleted.",
        FINDING,
        ByHand,
        KeepsEvidence,
    ),
    k(
        "transition_false_allow",
        S,
        H,
        "Allowed or wrongly rewritten during activation transition",
        "An edge allowed or answered a query that both manifests block, or returned a rewrite neither manifest gives during activation. Core checks the window's queries whatever each profile's query log keeps, about 100,000 per window of those the log doesn't keep (the alert counts the rest as not kept), and counts indeterminate results separately. The alert keeps copies of the records it concerns, including those the query log doesn't keep, until the alert is deleted.",
        FINDING,
        ByHand,
        KeepsEvidence,
    ),
    with(
        k(
            "core_disk_low",
            O,
            H,
            "Core disk space low",
            "The disk holding core's data directory or its logs is low on free space. While less than 512 MiB is free, core takes no new logs and doesn't check those it has, so alerts from them wait too. Edges keep their logs, up to their own limits, and send them once there is space again. Blocking goes on. Free some space, enlarge the disk, or keep logs for a shorter time.",
            Waits(delayed::CORE_DISK_LOW),
            Condition(None, "Resolved when the free space is back above the level."),
            NotRaised,
        ),
        Boundary {
            series: Some("core_disk_free"),
            measures: "free space on the data directory's filesystem",
            direction: "below",
            level: Level::DiskLow,
            unit: "bytes",
            recovers_at: None,
        },
    ),
    with(
        k(
            "alert_evidence_full",
            O,
            H,
            "Alert evidence storage full",
            "Alert evidence uses 80 % of its storage limit. Critical once new evidence didn't fit and wasn't kept. The last 10 % is kept for the first 20 records of each alert.",
            EVENT,
            Condition(
                None,
                "Resolved when alert evidence uses less than 80 % of its limit and what didn't fit would.",
            ),
            NotRaised,
        ),
        Boundary {
            series: Some("evidence_bytes"),
            measures: "the bytes alert evidence uses",
            direction: "above",
            level: Level::EvidenceTotal,
            unit: "bytes",
            recovers_at: None,
        },
    ),
];

/// A kind by name.
pub fn get(kind: &str) -> Option<&'static KindDef> {
    KINDS.iter().find(|d| d.kind == kind)
}

// ---------------------------------------------------------------------------------------------
// GET alert-kinds

/// One alert kind (`GET alert-kinds`).
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct AlertKindView {
    pub kind: String,
    pub title: String,
    pub description: String,
    pub area: Area,
    /// `security` or `operational` (an alert's `type`).
    #[serde(rename = "type")]
    pub alert_type: AlertType,
    pub delay: DelayView,
    /// The level the kind is raised at, for a kind that fires when a measured value passes one;
    /// null for every other kind. Today's configuration, not historical.
    pub boundary: Option<BoundaryView>,
    /// How its alerts resolve without an admin.
    pub resolves: ResolvesView,
    /// Raised from the query records edges send (`q` records; `check` records for queries a
    /// profile's `query_log` doesn't keep; `transition` records, the queries of an activation it
    /// doesn't keep): what profiles log changes what it sees, except for the transition replay's
    /// kinds, which see every query of an activation (decision record 0043). False for kinds
    /// raised from hellos and heartbeats, events an edge reports, core's own checks, builds,
    /// feeds or sign-ins.
    pub from_query_records: bool,
    /// Its alerts keep copies of the records they concern as evidence (`GET
    /// alerts/{id}/evidence`: the copied records with their answers, or `wire_mismatch`'s
    /// examples) until the alert is deleted. A provider's `category_answered` alert keeps none
    /// for answers no query record holds (its `details.evidence_retained` is false).
    pub keeps_evidence: bool,
}

/// How a kind's alerts resolve. Any alert can also be resolved by hand (`POST
/// alerts/{id}/resolve`); a later raise of the same key reopens it.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct ResolvesView {
    pub how: ResolveHow,
    /// For `condition`: the condition's name when an edge reports it (its heartbeats'
    /// `conditions[].kind`, also the alert's `details.condition`); null when core watches the
    /// condition itself, and for `event` and `by_hand`.
    pub condition: Option<String>,
    /// What resolves it; null for `by_hand`.
    pub when: Option<String>,
}

/// `condition`: core resolves it when the condition it reports stops holding; `event`: a later
/// event resolves it (a build, an install, a run, a change); `by_hand`: only an admin does.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ResolveHow {
    Condition,
    Event,
    ByHand,
}

impl From<Resolves> for ResolvesView {
    fn from(r: Resolves) -> Self {
        match r {
            Condition(name, when) => Self {
                how: ResolveHow::Condition,
                condition: name.map(Into::into),
                when: Some(when.into()),
            },
            Event(when) => Self {
                how: ResolveHow::Event,
                condition: None,
                when: Some(when.into()),
            },
            ByHand => Self {
                how: ResolveHow::ByHand,
                condition: None,
                when: None,
            },
        }
    }
}

/// Whether a delay applies to a kind, and its values.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct DelayView {
    /// Whether a delay in `alerts.delays` changes when this kind is raised. When false,
    /// `PUT settings` refuses one for it (422, naming the kind).
    pub applicable: bool,
    /// Seconds the condition must hold before the alert is raised when `alerts.delays`
    /// names none; 0 raises at once. Null when not applicable.
    pub default_s: Option<u64>,
    /// The delay in force: the stored one, else the default. 0 means "raise at once", never
    /// "disabled". Null when not applicable.
    pub effective_s: Option<u64>,
    /// `alerts.delays` names this kind. The map is one setting: to restore the default,
    /// send the map without the kind.
    pub overridden: bool,
    /// The smallest and largest delay `PUT settings` accepts, in seconds. Null when not
    /// applicable.
    pub min_s: Option<u64>,
    pub max_s: Option<u64>,
    /// What the delay counts, when applicable.
    pub measures: Option<String>,
    /// Why a delay changes nothing, when not applicable.
    pub reason: Option<String>,
}

/// The level a kind is raised at.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct BoundaryView {
    /// The `GET metrics` series the measured value is charted as (the same level on every
    /// edge for an edge series); null when the value isn't charted.
    pub series: Option<String>,
    /// What the value measures.
    pub measures: String,
    /// The unhealthy side of the level: `below` or `above`.
    pub direction: String,
    /// The level, in `unit`. Null when core can't tell it now (`core_disk_low` when the data
    /// disk's size can't be read).
    pub value: Option<f64>,
    /// `bytes` or `ratio`.
    pub unit: String,
    /// The level the value must pass back over to clear the condition, when it differs.
    pub recovers_at: Option<f64>,
    /// Where the level comes from: `fixed` (built in), `disk_size` (the larger of 2 GiB and
    /// 10 % of the data disk), or `settings.alerts.evidence_total_mib`.
    pub source: String,
}

/// The catalogue with today's settings (`GET alert-kinds`).
pub fn views(settings: &crate::settings::Settings, disk_total: Option<u64>) -> Vec<AlertKindView> {
    KINDS
        .iter()
        .map(|d| AlertKindView {
            kind: d.kind.into(),
            title: d.title.into(),
            description: d.description.into(),
            area: d.area,
            alert_type: d.alert_type,
            delay: match d.delay {
                Delay::Waits(w) => DelayView {
                    applicable: true,
                    default_s: Some(w.default_s()),
                    effective_s: Some(settings.alerts.threshold(w).as_secs()),
                    overridden: settings.alerts.overridden(d.kind),
                    min_s: Some(0),
                    max_s: Some(MAX_DELAY_S),
                    measures: Some(w.measures().into()),
                    reason: None,
                },
                Delay::Immediate(why) => DelayView {
                    applicable: false,
                    default_s: None,
                    effective_s: None,
                    overridden: settings.alerts.overridden(d.kind),
                    min_s: None,
                    max_s: None,
                    measures: None,
                    reason: Some(why.into()),
                },
            },
            boundary: d.boundary.map(|b| {
                let (value, source) = match b.level {
                    Level::Fixed(v) => (Some(v), "fixed"),
                    Level::DiskLow => (
                        disk_total.map(|t| crate::run::disk_low_level(t) as f64),
                        "disk_size",
                    ),
                    Level::EvidenceTotal => (
                        Some(crate::logs::evidence::raised_at(
                            u64::from(settings.alerts.evidence_total_mib) * 1024 * 1024,
                        ) as f64),
                        "settings.alerts.evidence_total_mib",
                    ),
                };
                BoundaryView {
                    series: b.series.map(Into::into),
                    measures: b.measures.into(),
                    direction: b.direction.into(),
                    value,
                    unit: b.unit.into(),
                    recovers_at: b.recovers_at,
                    source: source.into(),
                }
            }),
            resolves: d.resolves.into(),
            from_query_records: d.records != NotRaised,
            keeps_evidence: d.records == KeepsEvidence,
        })
        .collect()
}

async fn list(
    axum::extract::State(s): axum::extract::State<crate::state::SharedState>,
) -> crate::web::error::ApiResult<axum::Json<Vec<AlertKindView>>> {
    let dir = s.data_dir.clone();
    let disk_total = tokio::task::spawn_blocking(move || crate::run::disk_space(&dir))
        .await
        .ok()
        .and_then(Result::ok)
        .map(|(_, total)| total);
    Ok(axum::Json(views(&s.settings(), disk_total)))
}

/// `GET alert-kinds`.
pub fn routes() -> crate::web::openapi::Routes {
    use crate::web::openapi::{Op, Routes};
    Routes::new().route(
        Op::get(
            "/alert-kinds",
            "listAlertKinds",
            "Every alert kind: its title, area and type, whether a delay (alerts.delays) applies to it with its default and \
             effective value, the level it is raised at where it has one, how its alerts resolve, and whether it is raised from \
             query records and keeps them as evidence (one list, no cursor or limit)",
            "alerts",
        )
        .ok_with(crate::web::openapi::list::<AlertKindView>),
        list,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn the_catalogue_and_the_delayed_kinds_agree() {
        let names: HashSet<&str> = KINDS.iter().map(|d| d.kind).collect();
        assert_eq!(names.len(), KINDS.len(), "no kind twice");
        for d in KINDS {
            if let Delay::Waits(w) = d.delay {
                assert_eq!(w.kind(), d.kind, "{} waits on another kind's delay", d.kind);
                assert!(delayed::ALL.contains(&w), "{}", d.kind);
            }
        }
        for w in delayed::ALL {
            let d = get(w.kind()).unwrap_or_else(|| panic!("{} isn't in the catalogue", w.kind()));
            assert_eq!(d.delay, Delay::Waits(*w), "{}", w.kind());
            assert!(w.default_s() <= MAX_DELAY_S, "{}", w.kind());
        }
        // #127: the 14 kinds with a stated default and the 10 that default to at once, #160's
        // `lanca_listener_other_root` (10 min), #122's `edge_secrets_unavailable` and #56's
        // `edge_oom_killed` (at once), #2304's `edge_start_fallback` (at once), #248's `edge_diag_off_ssd` and `edge_spool_off_ssd`
        // (10 min), #66's `edge_proxy_unreachable` (1 min), #729's `edge_unifi_controller` and
        // `edge_unifi_nat` (1 min), #1410's `edge_unifi_assignment` (1 min), #729's
        // `edge_unifi_assignment_conflict` (at once), #735's `edge_external_health_failed` and
        // `edge_external_health_repaired` (at once), #991's `edge_ap_guard_deploy_failed`
        // and #1895's `edge_ap_guard_left_behind` (at once), #2152's `feed_files_failing` (60 min), and
        // #2337's `edge_bundles_off_ssd` (10 min), #2465's `edge_name_reader_down` (2 min) and
        // #2587's `edge_state_not_saved` and `edge_update_result_unread` (1 min), and #2870's
        // `edge_activation_failed` (1 min).
        let (stated, immediate): (Vec<&Delayed>, Vec<&Delayed>) =
            delayed::ALL.iter().partition(|w| w.default_s() > 0);
        assert_eq!((stated.len(), immediate.len()), (27, 18));
    }

    /// A kind resolves by its condition exactly when an edge's condition or core's watch raises
    /// it: every kind with a delay (a delay is how long a condition must hold) and the
    /// conditions core holds at once; an edge condition's alert names the condition, as
    /// `edges::status::condition_alert` maps it. A kind resolved only by hand is raised at once.
    /// Evidence is kept only by kinds raised from records, security ones or `wire_mismatch`.
    #[test]
    fn resolution_and_records_agree_with_the_raises() {
        let mut named = HashSet::new();
        for d in KINDS {
            match d.resolves {
                Condition(Some(name), _) => {
                    let (w, _) = crate::edges::status::condition_alert(name)
                        .unwrap_or_else(|| panic!("{}: {name} isn't an edge condition", d.kind));
                    assert_eq!(w.kind(), d.kind, "{name}");
                    assert!(named.insert(name), "{name} twice");
                }
                Condition(None, _) => {}
                Event(_) | ByHand => {
                    assert!(
                        !matches!(d.delay, Delay::Waits(_)),
                        "{} waits for a delay, so it resolves by its condition",
                        d.kind
                    );
                }
            }
            if d.records == KeepsEvidence {
                assert!(
                    d.alert_type == AlertType::Security
                        || d.kind == "wire_mismatch"
                        || d.kind == "transition_false_block",
                    "{}",
                    d.kind
                );
            }
        }
        assert_eq!(named.len(), crate::edges::status::CONDITION_ALERT_KINDS.len());
        let by_hand: Vec<&str> = KINDS
            .iter()
            .filter(|d| d.resolves == ByHand)
            .map(|d| d.kind)
            .collect();
        assert_eq!(by_hand.len(), 22, "{by_hand:?}");
    }

    /// Every edge condition's alert waits for its delay (`edges::status::condition_alerts`
    /// passes each one's [`Delayed`]).
    #[test]
    fn every_edge_condition_kind_waits() {
        for kind in crate::edges::status::CONDITION_ALERT_KINDS {
            assert!(
                matches!(get(kind).map(|d| d.delay), Some(Delay::Waits(_))),
                "{kind}"
            );
        }
    }

    /// The catalogue says a kind waits only where its code reads the delay: each [`delayed`]
    /// constant is used outside this file and outside test code (`#[cfg(test)]` modules), and a
    /// `Delayed` has no other use than `AlertsSettings::threshold` (#127: a delay accepted that
    /// changes nothing). That a reader keeps its condition's start across evaluations, rather
    /// than counting from each one, is `clock::Starts`' to hold (its tests).
    #[test]
    fn every_delayed_kind_is_read() {
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut text = String::new();
        let mut stack = vec![src];
        while let Some(dir) = stack.pop() {
            for e in std::fs::read_dir(&dir).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    stack.push(p);
                } else if p.extension().is_some_and(|x| x == "rs") && !p.ends_with("alerts/kinds.rs") {
                    text.push_str(&without_test_modules(&std::fs::read_to_string(&p).unwrap()));
                }
            }
        }
        for name in delayed::NAMES {
            assert!(
                text.contains(&format!("delayed::{name}")),
                "nothing outside tests reads the delay of {name}: say it is raised at once, or read it"
            );
        }
    }

    /// `text` without its `#[cfg(test)]` modules: a rough reader of Rust, enough for this crate
    /// (string and char literals and line comments don't count their braces).
    fn without_test_modules(text: &str) -> String {
        let mut out = String::new();
        let mut rest = text;
        while let Some(i) = rest.find("#[cfg(test)]") {
            let after = &rest[i + "#[cfg(test)]".len()..];
            let body = after.trim_start();
            if !body.starts_with("mod ") && !body.starts_with("pub(crate) mod ") {
                out.push_str(&rest[..i + "#[cfg(test)]".len()]);
                rest = after;
                continue;
            }
            out.push_str(&rest[..i]);
            let Some(open) = body.find('{') else {
                return out;
            };
            rest = &body[matching_brace(body.as_bytes(), open)..];
        }
        out.push_str(rest);
        out
    }

    /// The index just past the brace that closes the one at `open`.
    fn matching_brace(b: &[u8], open: usize) -> usize {
        let (mut depth, mut i) = (0usize, open);
        while i < b.len() {
            match b[i] {
                b'"' => {
                    i += 1;
                    while i < b.len() && b[i] != b'"' {
                        i += if b[i] == b'\\' { 2 } else { 1 };
                    }
                }
                b'\'' if b.get(i + 2) == Some(&b'\'') => i += 2,
                b'/' if b.get(i + 1) == Some(&b'/') => {
                    while i < b.len() && b[i] != b'\n' {
                        i += 1;
                    }
                }
                b'{' => depth += 1,
                b'}' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        return i + 1;
                    }
                }
                _ => {}
            }
            i += 1;
        }
        b.len()
    }

    #[test]
    fn test_modules_are_left_out() {
        let src = "fn a() { delayed::X }\n#[cfg(test)]\nmod tests {\n    fn b() { let s = \"}\"; delayed::Y }\n}\nfn c() {}\n#[cfg(test)]\nfn d() {}\n";
        let t = without_test_modules(src);
        assert!(
            t.contains("delayed::X") && t.contains("fn c()") && t.contains("fn d()"),
            "{t}"
        );
        assert!(!t.contains("delayed::Y"), "{t}");
    }
}
