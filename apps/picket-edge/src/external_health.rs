//! Generic local external health drop-in reader.
//!
//! External host tools (kept outside `picket-edge`) can atomically write a small JSON report into
//! [`DEFAULT_DIR`] (`/run/picket-health/*.json`, mode `0644`). When the directory does not exist
//! or holds no `*.json` files, this check is completely silent and raises no conditions.
//!
//! Each report uses schema `version: 1`:
//! ```json
//! {
//!   "version": 1,
//!   "name": "example-guard",
//!   "status": "ok" | "repaired" | "failed",
//!   "checked_at_unix": 1700000000,
//!   "max_age_secs": 1800,
//!   "summary": "...",
//!   "last_repair_at_unix": null,
//!   "repair_count": 0,
//!   "repaired_issues": [],
//!   "failures": []
//! }
//! ```
//!
//! Reads are bounded (at most [`MAX_DIR_ENTRIES`] files and [`MAX_FILE_BYTES`] per file) and
//! symlinks are refused.

use std::collections::{BTreeMap, HashSet};
use std::ffi::OsStr;
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use arc_swap::{ArcSwap, ArcSwapOption};
use picket_api::session::condition_kind::{EXTERNAL_HEALTH_FAILED, EXTERNAL_HEALTH_REPAIRED};
use picket_api::session::{
    ExternalHealthEntry, ExternalHealthStatus, GuardState, GuardStatus, MAX_EXTERNAL_HEALTH,
};
use picket_api::time::Timestamp;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::Notify;

use crate::clock::Clock;
use crate::conditions::{Conditions, Source};

/// Default drop-in directory for external health reports.
pub const DEFAULT_DIR: &str = "/run/picket-health";
/// Canonical health check name used by `picket-unifi-guard`.
pub const GUARD_CHECK_NAME: &str = "picket-unifi-guard";
/// Default systemd unit directory probed for an independent Guard installation check.
pub const DEFAULT_GUARD_SYSTEMD_DIR: &str = "/etc/systemd/system";
/// The guard's unit that makes it report every few minutes. `uninstall` removes it, but not the
/// binary.
const GUARD_CHECK_TIMER: &str = "picket-unifi-guard-check.timer";
/// How long an installed guard may stay without a report. Its first check runs 2 to 3 minutes after
/// the gateway's start, and a check that hangs is given up on after 10.
const GUARD_SILENCE: Duration = Duration::from_secs(15 * 60);
/// Systemd units installed by `picket-unifi-guard`.
pub const GUARD_UNITS: [&str; 3] = [
    "picket-unifi-guard.service",
    GUARD_CHECK_TIMER,
    "picket-unifi-guard-files.service",
];
/// Standard binary install locations probed independently of the health report and controller.
pub const DEFAULT_GUARD_BINARIES: [&str; 3] = [
    "/data/picket-unifi-guard/picket-unifi-guard",
    "/usr/local/sbin/picket-unifi-guard",
    "/usr/local/bin/picket-unifi-guard",
];
/// Supported report schema version.
pub const SCHEMA_VERSION: u32 = 1;
/// Most JSON report files inspected across all drop-in directories per scan.
pub const MAX_DIR_ENTRIES: usize = MAX_EXTERNAL_HEALTH;
/// Upper bound on total raw directory entries scanned before filtering `*.json`.
const MAX_RAW_DIR_ENTRIES: usize = 1024;
/// Maximum byte length of a single drop-in JSON file.
pub const MAX_FILE_BYTES: u64 = 64 * 1024;
const MAX_NAME_CHARS: usize = 64;
const MAX_VERSION_CHARS: usize = 64;
const MAX_SUMMARY_BYTES: usize = 256;
const MAX_DETAIL_ITEMS: usize = 8;
const MAX_ITEM_BYTES: usize = 200;
const MAX_VERSION_BYTES: usize = 64;
const MAX_MODE_BYTES: usize = 32;
/// Reject report timestamps more than 5 minutes ahead once the edge clock is synchronized.
pub(crate) const MAX_FUTURE_SKEW_SECS: u64 = 300;

/// Live positive external health entries shared between the watcher and session heartbeats.
#[derive(Default)]
pub struct ExternalHealthStore {
    entries: ArcSwap<Vec<ExternalHealthEntry>>,
    wake: Notify,
}

impl ExternalHealthStore {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn snapshot(&self) -> Vec<ExternalHealthEntry> {
        (**self.entries.load()).clone()
    }

    pub fn get(&self, name: &str) -> Option<ExternalHealthEntry> {
        self.entries.load().iter().find(|e| e.name == name).cloned()
    }

    /// Stores `entries` and returns `true` if the positive health snapshot changed.
    pub fn update(&self, entries: Vec<ExternalHealthEntry>) -> bool {
        let prev = self.entries.load();
        if **prev == entries {
            return false;
        }
        self.entries.store(Arc::new(entries));
        true
    }

    pub fn wake(&self) {
        self.wake.notify_one();
    }

    pub async fn notified(&self) {
        self.wake.notified().await;
    }
}

/// Paths used to check independently whether `picket-unifi-guard` is installed on the host.
#[derive(Clone, Debug)]
pub struct GuardProbePaths {
    pub systemd_dir: PathBuf,
    pub binary_paths: Vec<PathBuf>,
    /// Optional marker file (defaults to `/usr/lib/version`, present on UniFi OS gateways)
    /// required before confirming Guard is absent so non-UniFi test/dev hosts report `unknown`.
    pub host_marker: Option<PathBuf>,
}

impl Default for GuardProbePaths {
    fn default() -> Self {
        Self {
            systemd_dir: PathBuf::from(DEFAULT_GUARD_SYSTEMD_DIR),
            binary_paths: DEFAULT_GUARD_BINARIES.iter().map(PathBuf::from).collect(),
            host_marker: Some(PathBuf::from(crate::firmware::VERSION_FILE)),
        }
    }
}

/// Where the watcher reads external health reports, and how often.
#[derive(Clone, Debug)]
pub struct ExternalHealthTuning {
    pub dir: PathBuf,
    /// Additional drop-in directories (such as `<data_dir>/ap-guards/reports`).
    pub extra_dirs: Vec<PathBuf>,
    pub every: Duration,
    pub guard_probe: GuardProbePaths,
}

impl Default for ExternalHealthTuning {
    fn default() -> Self {
        Self {
            dir: PathBuf::from(DEFAULT_DIR),
            extra_dirs: Vec::new(),
            every: Duration::from_secs(60),
            guard_probe: GuardProbePaths::default(),
        }
    }
}

#[derive(Debug, Deserialize)]
struct ReportFile {
    version: u32,
    #[serde(default)]
    name: Option<String>,
    status: String,
    checked_at_unix: u64,
    #[serde(default)]
    max_age_secs: Option<u64>,
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    guard_version: Option<String>,
    #[serde(default)]
    summary: Option<String>,
    #[serde(default)]
    last_repair_at_unix: Option<u64>,
    #[serde(default)]
    repair_count: Option<u64>,
    #[serde(default)]
    repaired_issues: Vec<String>,
    #[serde(default)]
    failures: Vec<String>,
    #[serde(default)]
    startup: bool,
}

fn absent(e: &std::io::Error) -> bool {
    matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory)
}

fn sanitize_name(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        .take(MAX_NAME_CHARS)
        .collect();
    if cleaned.is_empty() {
        "unknown".to_owned()
    } else {
        cleaned
    }
}

pub(crate) fn cap_text(raw: &str, max_bytes: usize) -> String {
    let mut out = String::new();
    for ch in raw.chars().map(|c| if c.is_control() { ' ' } else { c }) {
        if out.len() + ch.len_utf8() > max_bytes {
            break;
        }
        out.push(ch);
    }
    out.trim().to_owned()
}

fn cap_list(items: &[String]) -> Vec<String> {
    items
        .iter()
        .take(MAX_DETAIL_ITEMS)
        .map(|s| cap_text(s, MAX_ITEM_BYTES))
        .filter(|s| !s.is_empty())
        .collect()
}

type Finding = (String, Option<String>, Option<Value>);

fn insert_finding(
    by_key: &mut BTreeMap<String, (&'static str, Value)>,
    name: String,
    kind: &'static str,
    detail: Value,
) {
    match by_key.get(&name) {
        // Never let a repaired entry overwrite a failure for the same check name.
        Some((existing_kind, _)) if *existing_kind == EXTERNAL_HEALTH_FAILED => {}
        _ => {
            by_key.insert(name, (kind, detail));
        }
    }
}

enum ReadReport {
    Skip,
    Invalid(String),
    Bytes(Vec<u8>),
}

fn collect_json_entries(dir: &Path, warnings: &mut Vec<(PathBuf, String)>) -> Option<Vec<PathBuf>> {
    let rd = match std::fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if absent(&e) => return Some(Vec::new()),
        Err(e) => {
            warnings.push((dir.to_path_buf(), e.to_string()));
            return None;
        }
    };

    let mut entries: Vec<PathBuf> = Vec::new();
    let mut raw_count = 0_usize;
    for entry in rd {
        raw_count += 1;
        if raw_count > MAX_RAW_DIR_ENTRIES {
            warnings.push((
                dir.to_path_buf(),
                format!("external health dir exceeds {MAX_RAW_DIR_ENTRIES} entries; preserving prior state"),
            ));
            return None;
        }
        let ent = match entry {
            Ok(ent) => ent,
            Err(e) => {
                warnings.push((dir.to_path_buf(), e.to_string()));
                return None;
            }
        };
        let p = ent.path();
        if p.extension().and_then(OsStr::to_str) != Some("json") {
            continue;
        }
        if entries.len() >= MAX_DIR_ENTRIES {
            warnings.push((
                dir.to_path_buf(),
                format!("external health dir exceeds {MAX_DIR_ENTRIES} JSON reports; preserving prior state"),
            ));
            return None;
        }
        entries.push(p);
    }
    entries.sort();
    Some(entries)
}

fn read_report_bytes(path: &Path, warnings: &mut Vec<(PathBuf, String)>) -> ReadReport {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if absent(&e) => return ReadReport::Skip,
        Err(e) => {
            warnings.push((path.to_path_buf(), e.to_string()));
            return ReadReport::Skip;
        }
    };
    if meta.file_type().is_symlink() {
        warnings.push((
            path.to_path_buf(),
            "ignoring symlink in external health dir".to_owned(),
        ));
        return ReadReport::Skip;
    }
    if !meta.file_type().is_file() {
        return ReadReport::Skip;
    }
    if meta.len() > MAX_FILE_BYTES {
        return ReadReport::Invalid("health report exceeds size limit".to_owned());
    }

    let mut bytes = Vec::new();
    let read = std::fs::File::open(path).and_then(|f| f.take(MAX_FILE_BYTES + 1).read_to_end(&mut bytes));
    match read {
        Ok(_) => {}
        Err(e) if absent(&e) => return ReadReport::Skip,
        Err(e) => {
            warnings.push((path.to_path_buf(), e.to_string()));
            return ReadReport::Invalid(cap_text(
                &format!("cannot read health report: {e}"),
                MAX_SUMMARY_BYTES,
            ));
        }
    }
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_FILE_BYTES {
        return ReadReport::Invalid("health report exceeds size limit".to_owned());
    }
    ReadReport::Bytes(bytes)
}

fn report_summary_or(report: &ReportFile, fallback: &str) -> String {
    report
        .summary
        .as_deref()
        .map(|s| cap_text(s, MAX_SUMMARY_BYTES))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| fallback.to_owned())
}

fn clean_version(raw: Option<&str>) -> Option<String> {
    let cleaned: String = raw?
        .trim()
        .chars()
        .filter(char::is_ascii_graphic)
        .take(MAX_VERSION_CHARS)
        .collect();
    (!cleaned.is_empty()).then_some(cleaned)
}

/// The age `report` may have, if it is older. `synced_for` is how long this edge has run with the
/// time set, `None` while it isn't: a report made before that shows no silence until its next one
/// had as long to come.
fn overdue(report: &ReportFile, now_unix: u64, synced_for: Option<Duration>) -> Option<u64> {
    report.max_age_secs.filter(|&age| {
        age > 0
            && now_unix > report.checked_at_unix.saturating_add(age)
            && synced_for.is_some_and(|d| d.as_secs() >= age)
    })
}

fn classify_report(
    report: ReportFile,
    stem: String,
    now_unix: u64,
    synced_for: Option<Duration>,
) -> (ExternalHealthEntry, Option<(String, &'static str, Value)>) {
    let name = report
        .name
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(sanitize_name)
        .unwrap_or(stem);
    let version = clean_version(report.guard_version.as_deref());

    if report.version != SCHEMA_VERSION {
        let summary = format!("unsupported health report version {}", report.version);
        let entry = ExternalHealthEntry {
            name: name.clone(),
            status: ExternalHealthStatus::Invalid,
            version,
            summary: Some(summary.clone()),
            checked_at_unix: report.checked_at_unix,
            max_age_secs: report.max_age_secs,
        };
        return (
            entry,
            Some((
                name,
                EXTERNAL_HEALTH_FAILED,
                json!({
                    "status": "invalid",
                    "summary": summary,
                }),
            )),
        );
    }

    if synced_for.is_some() && report.checked_at_unix > now_unix.saturating_add(MAX_FUTURE_SKEW_SECS) {
        let summary = "health check report timestamp is in the future".to_owned();
        let entry = ExternalHealthEntry {
            name: name.clone(),
            status: ExternalHealthStatus::Invalid,
            version,
            summary: Some(summary.clone()),
            checked_at_unix: report.checked_at_unix,
            max_age_secs: report.max_age_secs,
        };
        return (
            entry,
            Some((
                name,
                EXTERNAL_HEALTH_FAILED,
                json!({
                    "status": "invalid",
                    "summary": summary,
                }),
            )),
        );
    }

    if let Some(max_age) = overdue(&report, now_unix, synced_for) {
        let summary = format!("health check report is stale (max age {max_age}s)");
        let entry = ExternalHealthEntry {
            name: name.clone(),
            status: ExternalHealthStatus::Stale,
            version,
            summary: Some(summary.clone()),
            checked_at_unix: report.checked_at_unix,
            max_age_secs: report.max_age_secs,
        };
        // Keep detail stable across scans (no ticking age_secs) so Conditions::set does not
        // emit a fresh `appeared` record on every minute tick while a report remains stale.
        return (
            entry,
            Some((
                name,
                EXTERNAL_HEALTH_FAILED,
                json!({
                    "status": "stale",
                    "summary": summary,
                    "max_age_secs": max_age,
                }),
            )),
        );
    }

    match report.status.as_str() {
        "ok" => {
            let entry = ExternalHealthEntry {
                name,
                status: ExternalHealthStatus::Ok,
                version,
                summary: report
                    .summary
                    .as_deref()
                    .map(|s| cap_text(s, MAX_SUMMARY_BYTES))
                    .filter(|s| !s.is_empty()),
                checked_at_unix: report.checked_at_unix,
                max_age_secs: report.max_age_secs,
            };
            (entry, None)
        }
        "repaired" => {
            let summary = report_summary_or(&report, "external health check repaired drift");
            let entry = ExternalHealthEntry {
                name: name.clone(),
                status: ExternalHealthStatus::Repaired,
                version,
                summary: Some(summary.clone()),
                checked_at_unix: report.checked_at_unix,
                max_age_secs: report.max_age_secs,
            };
            (
                entry,
                Some((
                    name,
                    EXTERNAL_HEALTH_REPAIRED,
                    json!({
                        "summary": summary,
                        "repaired_issues": cap_list(&report.repaired_issues),
                        "repair_count": report.repair_count.unwrap_or(1),
                        "last_repair_at_unix": report.last_repair_at_unix.unwrap_or(report.checked_at_unix),
                    }),
                )),
            )
        }
        "failed" => {
            let summary = report_summary_or(&report, "external health check failed");
            let entry = ExternalHealthEntry {
                name: name.clone(),
                status: ExternalHealthStatus::Failed,
                version,
                summary: Some(summary.clone()),
                checked_at_unix: report.checked_at_unix,
                max_age_secs: report.max_age_secs,
            };
            // Omit checked_at_unix so repeated failing runs with identical failures do not
            // churn condition records on every check interval.
            (
                entry,
                Some((
                    name,
                    EXTERNAL_HEALTH_FAILED,
                    json!({
                        "status": "failed",
                        "summary": summary,
                        "failures": cap_list(&report.failures),
                    }),
                )),
            )
        }
        other => {
            let summary = cap_text(&format!("unknown health status {other:?}"), MAX_SUMMARY_BYTES);
            let entry = ExternalHealthEntry {
                name: name.clone(),
                status: ExternalHealthStatus::Invalid,
                version,
                summary: Some(summary.clone()),
                checked_at_unix: report.checked_at_unix,
                max_age_secs: report.max_age_secs,
            };
            (
                entry,
                Some((
                    name,
                    EXTERNAL_HEALTH_FAILED,
                    json!({
                        "status": "invalid",
                        "summary": summary,
                    }),
                )),
            )
        }
    }
}

/// Scans `t.dir` and `t.extra_dirs` for `*.json` health reports, returning both alert findings
/// and positive status/version entries when directories were absent or readable.
pub fn scan_all(
    t: &ExternalHealthTuning,
    now_unix: u64,
    synced_for: Option<Duration>,
    warnings: &mut Vec<(PathBuf, String)>,
) -> Option<(Vec<Finding>, Vec<ExternalHealthEntry>)> {
    let mut entries = Vec::new();
    for dir in std::iter::once(&t.dir).chain(t.extra_dirs.iter()) {
        // Each directory enforces its own MAX_DIR_ENTRIES cap inside collect_json_entries so
        // 64 AP guard reports never crowd out the gateway's own /run/picket-health reports.
        let dir_entries = collect_json_entries(dir, warnings)?;
        entries.extend(dir_entries);
    }

    let mut by_key: BTreeMap<String, (&'static str, Value)> = BTreeMap::new();
    let mut summaries: BTreeMap<String, ExternalHealthEntry> = BTreeMap::new();
    for path in entries {
        let stem = path
            .file_stem()
            .and_then(OsStr::to_str)
            .map(sanitize_name)
            .unwrap_or_else(|| "unknown".to_owned());

        let bytes = match read_report_bytes(&path, warnings) {
            ReadReport::Skip => continue,
            ReadReport::Invalid(summary) => {
                summaries.insert(
                    stem.clone(),
                    ExternalHealthEntry {
                        name: stem.clone(),
                        status: ExternalHealthStatus::Invalid,
                        version: None,
                        summary: Some(summary.clone()),
                        checked_at_unix: 0,
                        max_age_secs: None,
                    },
                );
                insert_finding(
                    &mut by_key,
                    stem,
                    EXTERNAL_HEALTH_FAILED,
                    json!({ "status": "invalid", "summary": summary }),
                );
                continue;
            }
            ReadReport::Bytes(bytes) => bytes,
        };

        let report: ReportFile = match serde_json::from_slice(&bytes) {
            Ok(r) => r,
            Err(e) => {
                let summary = cap_text(&format!("invalid health report JSON: {e}"), MAX_SUMMARY_BYTES);
                summaries.insert(
                    stem.clone(),
                    ExternalHealthEntry {
                        name: stem.clone(),
                        status: ExternalHealthStatus::Invalid,
                        version: None,
                        summary: Some(summary.clone()),
                        checked_at_unix: 0,
                        max_age_secs: None,
                    },
                );
                insert_finding(
                    &mut by_key,
                    stem,
                    EXTERNAL_HEALTH_FAILED,
                    json!({
                        "status": "invalid",
                        "summary": summary,
                    }),
                );
                continue;
            }
        };

        let (entry, finding) = classify_report(report, stem, now_unix, synced_for);
        let name_key = entry.name.clone();
        match summaries.get(&name_key) {
            Some(prev)
                if matches!(
                    prev.status,
                    ExternalHealthStatus::Failed
                        | ExternalHealthStatus::Invalid
                        | ExternalHealthStatus::Stale
                ) => {}
            _ => {
                summaries.insert(name_key, entry);
            }
        }
        if let Some((name, kind, detail)) = finding {
            insert_finding(&mut by_key, name, kind, detail);
        }
    }

    let findings = by_key
        .into_iter()
        .map(|(name, (kind, detail))| (kind.to_owned(), Some(name), Some(detail)))
        .collect();
    let entries_out = summaries.into_values().take(MAX_EXTERNAL_HEALTH).collect();
    Some((findings, entries_out))
}

#[cfg(test)]
fn findings(
    t: &ExternalHealthTuning,
    now_unix: u64,
    synced_for: Option<Duration>,
    warnings: &mut Vec<(PathBuf, String)>,
) -> Option<Vec<Finding>> {
    scan_all(t, now_unix, synced_for, warnings).map(|(f, _)| f)
}

/// Outcome of the independent local host probe for `picket-unifi-guard`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InstallProbe {
    Installed,
    Absent,
    Unknown,
}

/// Checks whether `picket-unifi-guard` is installed on the gateway independently of any health
/// report file or UniFi controller access.
pub fn probe_guard_installation(paths: &GuardProbePaths) -> InstallProbe {
    let mut saw_error = false;

    for bin in &paths.binary_paths {
        match std::fs::metadata(bin) {
            Ok(meta) if meta.is_file() => return InstallProbe::Installed,
            Ok(_) => {}
            Err(e) if absent(&e) => {}
            Err(_) => saw_error = true,
        }
    }

    let unit_dir_ok = match std::fs::metadata(&paths.systemd_dir) {
        Ok(meta) if meta.is_dir() => true,
        Ok(_) => return InstallProbe::Unknown,
        Err(_) => return InstallProbe::Unknown,
    };

    if unit_dir_ok {
        for unit in GUARD_UNITS {
            let p = paths.systemd_dir.join(unit);
            match std::fs::symlink_metadata(&p) {
                Ok(_) => return InstallProbe::Installed,
                Err(e) if absent(&e) => {}
                Err(_) => saw_error = true,
            }
        }
    }

    if saw_error {
        return InstallProbe::Unknown;
    }

    if let Some(marker) = &paths.host_marker {
        match std::fs::metadata(marker) {
            Ok(_) => {}
            Err(_) => return InstallProbe::Unknown,
        }
    }

    InstallProbe::Absent
}

fn format_unix_rfc3339(secs: u64) -> Option<String> {
    let s = i64::try_from(secs).ok()?;
    let ts = Timestamp::from_second(s).ok()?;
    Some(picket_api::time::format_micros(&ts))
}

fn guard_status_from_report(
    report: &ReportFile,
    probe: InstallProbe,
    now_unix: u64,
    synced_for: Option<Duration>,
) -> GuardStatus {
    // Independently confirmed absence on a UniFi OS gateway always takes precedence over any
    // leftover, stale, or corrupt status file left behind after uninstall.
    if probe == InstallProbe::Absent {
        return GuardStatus {
            state: GuardState::NotInstalled,
            installed: Some(false),
            ..Default::default()
        };
    }
    let installed_from_probe = match probe {
        InstallProbe::Installed => Some(true),
        InstallProbe::Absent => Some(false),
        InstallProbe::Unknown => None,
    };

    // Missing, stale, unreadable, invalid, or startup reports alone mean unknown.
    if report.version != SCHEMA_VERSION
        || report.startup
        || (synced_for.is_some() && report.checked_at_unix > now_unix.saturating_add(MAX_FUTURE_SKEW_SECS))
    {
        return GuardStatus {
            state: GuardState::Unknown,
            installed: installed_from_probe,
            mode: report
                .mode
                .as_deref()
                .map(|m| cap_text(m, MAX_MODE_BYTES))
                .filter(|m| !m.is_empty()),
            version: report
                .guard_version
                .as_deref()
                .map(|v| cap_text(v, MAX_VERSION_BYTES))
                .filter(|v| !v.is_empty()),
            summary: report
                .summary
                .as_deref()
                .map(|s| cap_text(s, MAX_SUMMARY_BYTES))
                .filter(|s| !s.is_empty()),
            ..Default::default()
        };
    }

    if overdue(report, now_unix, synced_for).is_some() {
        return GuardStatus {
            state: GuardState::Unknown,
            installed: installed_from_probe,
            ..Default::default()
        };
    }

    let state = match report.status.as_str() {
        "ok" => GuardState::Ok,
        "repaired" => GuardState::Repaired,
        "failed" => GuardState::Failed,
        _ => {
            return GuardStatus {
                state: GuardState::Unknown,
                installed: installed_from_probe,
                ..Default::default()
            };
        }
    };

    GuardStatus {
        state,
        installed: Some(true),
        mode: report
            .mode
            .as_deref()
            .map(|m| cap_text(m, MAX_MODE_BYTES))
            .filter(|m| !m.is_empty()),
        version: report
            .guard_version
            .as_deref()
            .map(|v| cap_text(v, MAX_VERSION_BYTES))
            .filter(|v| !v.is_empty()),
        checked_at: format_unix_rfc3339(report.checked_at_unix),
        summary: report
            .summary
            .as_deref()
            .map(|s| cap_text(s, MAX_SUMMARY_BYTES))
            .filter(|s| !s.is_empty()),
        repair_count: report.repair_count,
        last_repair_at: report.last_repair_at_unix.and_then(format_unix_rfc3339),
        repaired_issues: cap_list(&report.repaired_issues),
        failures: cap_list(&report.failures),
    }
}

/// Evaluates `GuardStatus` independently of controller access and stale/unreadable reports.
pub fn scan_guard(t: &ExternalHealthTuning, now_unix: u64, synced_for: Option<Duration>) -> GuardStatus {
    let probe = probe_guard_installation(&t.guard_probe);
    if probe == InstallProbe::Absent {
        return GuardStatus {
            state: GuardState::NotInstalled,
            installed: Some(false),
            ..Default::default()
        };
    }
    let report_path = t.dir.join(format!("{GUARD_CHECK_NAME}.json"));

    let meta = match std::fs::symlink_metadata(&report_path) {
        Ok(m) => m,
        Err(e) if absent(&e) => {
            return match probe {
                InstallProbe::Absent => GuardStatus {
                    state: GuardState::NotInstalled,
                    installed: Some(false),
                    ..Default::default()
                },
                InstallProbe::Installed => GuardStatus {
                    state: GuardState::Unknown,
                    installed: Some(true),
                    ..Default::default()
                },
                InstallProbe::Unknown => GuardStatus {
                    state: GuardState::Unknown,
                    installed: None,
                    ..Default::default()
                },
            };
        }
        Err(_) => {
            return GuardStatus {
                state: GuardState::Unknown,
                installed: (probe == InstallProbe::Installed).then_some(true),
                ..Default::default()
            };
        }
    };

    if meta.file_type().is_symlink() || !meta.file_type().is_file() || meta.len() > MAX_FILE_BYTES {
        return GuardStatus {
            state: GuardState::Unknown,
            installed: (probe == InstallProbe::Installed).then_some(true),
            ..Default::default()
        };
    }

    let mut bytes = Vec::new();
    let read =
        std::fs::File::open(&report_path).and_then(|f| f.take(MAX_FILE_BYTES + 1).read_to_end(&mut bytes));
    if read.is_err() || u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_FILE_BYTES {
        return GuardStatus {
            state: GuardState::Unknown,
            installed: (probe == InstallProbe::Installed).then_some(true),
            ..Default::default()
        };
    }

    let report: ReportFile = match serde_json::from_slice(&bytes) {
        Ok(r) => r,
        Err(_) => {
            return GuardStatus {
                state: GuardState::Unknown,
                installed: (probe == InstallProbe::Installed).then_some(true),
                ..Default::default()
            };
        }
    };

    guard_status_from_report(&report, probe, now_unix, synced_for)
}

/// What the watcher remembers from one scan to the next.
#[derive(Default)]
pub struct Seen {
    /// Paths already warned about.
    warned: HashSet<PathBuf>,
    silent_since: Option<Instant>,
    /// The first scan with the time set.
    synced_since: Option<Instant>,
}

/// The finding for a guard that should report but hasn't since `silent_since`, the first scan that
/// saw it so. The report lies in `/run`, so there is none after a restart until the guard writes one.
///
/// It counts from the edge's own scans, not from the gateway's start: an edge that starts later, or a
/// guard installed meanwhile, gets the same time.
fn guard_silence(
    t: &ExternalHealthTuning,
    reports: &[ExternalHealthEntry],
    now: Instant,
    silent_since: &mut Option<Instant>,
) -> Option<Finding> {
    let reported = reports.iter().any(|entry| entry.name == GUARD_CHECK_NAME);
    let should_report = std::fs::symlink_metadata(t.guard_probe.systemd_dir.join(GUARD_CHECK_TIMER)).is_ok();
    if reported || !should_report {
        *silent_since = None;
        return None;
    }
    let since = *silent_since.get_or_insert(now);
    (now.duration_since(since) >= GUARD_SILENCE).then(|| {
        (
            EXTERNAL_HEALTH_FAILED.to_owned(),
            Some(GUARD_CHECK_NAME.to_owned()),
            Some(json!({
                "status": "missing",
                "summary": "the guard is installed but there is no report from it",
            })),
        )
    })
}

/// Runs one scan, syncing conditions, updating the positive external health store, and returning
/// whether the positive health snapshot changed alongside the independent Guard status.
pub fn check_with_store(
    conditions: &Conditions,
    store: &ExternalHealthStore,
    t: &ExternalHealthTuning,
    now_unix: u64,
    clock_synced: bool,
    now: Instant,
    seen: &mut Seen,
) -> (bool, GuardStatus) {
    let Seen {
        warned,
        silent_since,
        synced_since,
    } = seen;
    let synced_for = clock_synced.then(|| now.duration_since(*synced_since.get_or_insert(now)));
    let mut warnings = Vec::new();
    let mut changed = false;
    if let Some((mut current, summaries)) = scan_all(t, now_unix, synced_for, &mut warnings) {
        current.extend(guard_silence(t, &summaries, now, silent_since));
        conditions.sync_kinds(
            Source::ExternalHealth,
            &[EXTERNAL_HEALTH_FAILED, EXTERNAL_HEALTH_REPAIRED],
            &current,
        );
        changed = store.update(summaries);
    }
    warned.retain(|p| warnings.iter().any(|(w, _)| w == p));
    for (path, msg) in warnings {
        if warned.insert(path.clone()) {
            tracing::warn!("external health check ({}): {msg}", path.display());
        }
    }
    (changed, scan_guard(t, now_unix, synced_for))
}

#[cfg(test)]
fn check(
    conditions: &Conditions,
    t: &ExternalHealthTuning,
    now_unix: u64,
    clock_synced: bool,
    warned: &mut HashSet<PathBuf>,
) {
    let store = ExternalHealthStore::new();
    let start = Instant::now();
    let mut seen = Seen {
        warned: std::mem::take(warned),
        silent_since: None,
        synced_since: Some(start),
    };
    let _ = check_with_store(
        conditions,
        &store,
        t,
        now_unix,
        clock_synced,
        start + Duration::from_secs(86_400),
        &mut seen,
    );
    *warned = seen.warned;
}

/// Scans at start, on store wakeups, and every `t.every`, invoking `on_change` after the
/// positive health store or local Guard status updates so outbound heartbeats carry fresh status.
pub async fn run(
    conditions: Arc<Conditions>,
    store: Arc<ExternalHealthStore>,
    guard: Arc<ArcSwapOption<GuardStatus>>,
    clock: Arc<Clock>,
    on_change: Arc<dyn Fn() + Send + Sync>,
    t: ExternalHealthTuning,
) -> anyhow::Result<()> {
    let mut seen = Seen::default();
    loop {
        let now_unix = u64::try_from(Timestamp::now().as_second()).unwrap_or(0);
        let synced = clock.synced();
        let (c, s, tt) = (Arc::clone(&conditions), Arc::clone(&store), t.clone());
        let (next_seen, store_changed, next_guard) = tokio::task::spawn_blocking(move || {
            let (changed, status) =
                check_with_store(&c, &s, &tt, now_unix, synced, Instant::now(), &mut seen);
            (seen, changed, status)
        })
        .await?;
        seen = next_seen;
        let prev_guard = guard.load_full();
        let guard_changed = prev_guard.as_deref() != Some(&next_guard);
        guard.store(Some(Arc::new(next_guard)));
        if store_changed || guard_changed {
            on_change();
        }
        tokio::select! {
            () = tokio::time::sleep(t.every) => {}
            () = store.notified() => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::logs::LogProducer;

    fn test_conditions() -> Arc<Conditions> {
        Conditions::new(LogProducer::new("b".into(), Arc::default()).0)
    }

    fn tuning(dir: &Path) -> ExternalHealthTuning {
        ExternalHealthTuning {
            dir: dir.to_path_buf(),
            extra_dirs: Vec::new(),
            every: Duration::from_secs(60),
            guard_probe: GuardProbePaths {
                systemd_dir: dir.join("no-systemd"),
                binary_paths: vec![dir.join("no-bin")],
                host_marker: None,
            },
        }
    }

    #[test]
    fn an_installed_guard_without_a_report_is_a_failure_after_a_while() {
        let tmp = tempfile::tempdir().unwrap();
        let mut t = tuning(&tmp.path().join("run"));
        t.guard_probe.systemd_dir = tmp.path().join("systemd");
        t.guard_probe.binary_paths = vec![tmp.path().join("guard")];
        std::fs::create_dir_all(&t.guard_probe.systemd_dir).unwrap();
        std::fs::write(tmp.path().join("guard"), "").unwrap();
        let timer = t.guard_probe.systemd_dir.join(GUARD_CHECK_TIMER);
        // `check.status_file` may name another file; what counts is the name in the report.
        let report = t.dir.join("guard.json");
        let c = test_conditions();
        let store = ExternalHealthStore::new();
        let mut seen = Seen::default();
        let start = Instant::now();
        let mut failed_at = |mins: u64| {
            let now = start + Duration::from_secs(mins * 60);
            let _ = check_with_store(&c, &store, &t, 2_000, true, now, &mut seen);
            c.is_set(EXTERNAL_HEALTH_FAILED, Some(GUARD_CHECK_NAME))
        };

        // Only the binary: `uninstall` leaves it.
        assert!(!failed_at(0));
        assert!(!failed_at(60));
        std::fs::write(&timer, "").unwrap();
        assert!(!failed_at(61));
        assert!(!failed_at(75));
        assert!(failed_at(76));
        // Not a report, but in its place.
        std::fs::create_dir_all(t.dir.join("picket-unifi-guard.json")).unwrap();
        assert!(failed_at(90));

        // Its first report clears it, and the time starts anew without one.
        std::fs::write(
            &report,
            r#"{"version":1,"name":"picket-unifi-guard","status":"ok","checked_at_unix":2000}"#,
        )
        .unwrap();
        assert!(!failed_at(91));
        std::fs::remove_file(&report).unwrap();
        assert!(!failed_at(92));
        assert!(!failed_at(106));
        assert!(failed_at(107));
        std::fs::remove_file(&timer).unwrap();
        assert!(!failed_at(108));
    }

    #[test]
    fn missing_or_empty_dir_is_silent_and_clears_prior_conditions() {
        let tmp = tempfile::tempdir().unwrap();
        let missing = tmp.path().join("does-not-exist");
        let c = test_conditions();
        let mut warned = HashSet::new();

        check(&c, &tuning(&missing), 2_000, true, &mut warned);
        assert!(c.snapshot().is_empty());

        // Create a failing drop-in, verify alert appears, then remove file (uninstall) -> clears
        std::fs::create_dir_all(&missing).unwrap();
        let file = missing.join("guard.json");
        std::fs::write(
            &file,
            r#"{"version":1,"name":"guard","status":"failed","checked_at_unix":1990,"max_age_secs":1800,"summary":"probe leaked","failures":["LEAK DETECTED"]}"#,
        )
        .unwrap();
        check(&c, &tuning(&missing), 2_000, true, &mut warned);
        assert!(c.is_set(EXTERNAL_HEALTH_FAILED, Some("guard")));
        assert!(!c.is_set(EXTERNAL_HEALTH_REPAIRED, Some("guard")));

        std::fs::remove_file(&file).unwrap();
        check(&c, &tuning(&missing), 2_010, true, &mut warned);
        assert!(c.snapshot().is_empty());
    }

    /// A report from before the edge's start, or before the time was set, is stale only once the next
    /// one had its time to come (#2504).
    #[test]
    fn an_old_report_gets_one_interval_after_the_start_and_the_first_time_set() {
        for set_at in [0, 40] {
            let tmp = tempfile::tempdir().unwrap();
            let mut t = tuning(tmp.path());
            t.guard_probe.binary_paths = vec![tmp.path().join("guard")];
            std::fs::write(tmp.path().join("guard"), "").unwrap();
            let c = test_conditions();
            let store = ExternalHealthStore::new();
            let mut seen = Seen::default();
            let start = Instant::now();
            let write = |at: u64| {
                let report = json!({"version": 1, "name": GUARD_CHECK_NAME, "status": "ok",
                    "checked_at_unix": at, "max_age_secs": 1800});
                std::fs::write(
                    tmp.path().join(format!("{GUARD_CHECK_NAME}.json")),
                    report.to_string(),
                )
                .unwrap();
            };
            let mut stale_at = |mins: u64, synced: bool| {
                let now = start + Duration::from_secs(mins * 60);
                let (_, guard) =
                    check_with_store(&c, &store, &t, 100_000 + mins * 60, synced, now, &mut seen);
                let stale = c.is_set(EXTERNAL_HEALTH_FAILED, Some(GUARD_CHECK_NAME));
                // The access points' guards are installed again by this one.
                let entry = store.get(GUARD_CHECK_NAME).unwrap().status;
                assert_eq!(entry == ExternalHealthStatus::Stale, stale);
                assert_eq!(guard.state == GuardState::Unknown, stale);
                stale
            };

            write(90_000);
            for mins in 0..set_at {
                assert!(!stale_at(mins, false));
            }
            assert!(!stale_at(set_at, true));
            assert!(!stale_at(set_at + 29, true));
            assert!(stale_at(set_at + 30, true), "it did stop");

            // From then on only the report's age counts, also after the time was lost for a while.
            write(100_000 + (set_at + 31) * 60);
            assert!(!stale_at(set_at + 31, true));
            assert!(!stale_at(set_at + 60, false));
            assert!(!stale_at(set_at + 61, true));
            assert!(stale_at(set_at + 62, true));
        }
    }

    #[test]
    fn ok_repaired_stale_and_invalid_reports() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let c = test_conditions();
        let mut warned = HashSet::new();

        // OK report produces no conditions
        std::fs::write(
            dir.join("a.json"),
            r#"{"version":1,"name":"svc-ok","status":"ok","checked_at_unix":1900,"max_age_secs":1800,"summary":"all good"}"#,
        )
        .unwrap();
        // Repaired report sets EXTERNAL_HEALTH_REPAIRED
        std::fs::write(
            dir.join("b.json"),
            r#"{"version":1,"name":"svc-rep","status":"repaired","checked_at_unix":1950,"max_age_secs":1800,"summary":"repaired hook","repaired_issues":["hook displaced"],"repair_count":2}"#,
        )
        .unwrap();
        // Stale OK report sets EXTERNAL_HEALTH_FAILED when clock is synced
        std::fs::write(
            dir.join("c.json"),
            r#"{"version":1,"name":"svc-stale","status":"ok","checked_at_unix":100,"max_age_secs":600}"#,
        )
        .unwrap();
        // Corrupt JSON sets EXTERNAL_HEALTH_FAILED keyed by file stem
        std::fs::write(dir.join("bad.json"), "{not-json").unwrap();
        // Atomic .tmp files must be ignored
        std::fs::write(dir.join("ignored.json.tmp"), "{not-json").unwrap();

        check(&c, &tuning(dir), 2_000, true, &mut warned);
        assert!(!c.is_set(EXTERNAL_HEALTH_FAILED, Some("svc-ok")));
        assert!(!c.is_set(EXTERNAL_HEALTH_REPAIRED, Some("svc-ok")));
        assert!(c.is_set(EXTERNAL_HEALTH_REPAIRED, Some("svc-rep")));
        assert!(c.is_set(EXTERNAL_HEALTH_FAILED, Some("svc-stale")));
        assert!(c.is_set(EXTERNAL_HEALTH_FAILED, Some("bad")));
        assert!(!c.is_set(EXTERNAL_HEALTH_FAILED, Some("ignored")));

        // When clock is NOT yet synced, staleness is not flagged
        check(&c, &tuning(dir), 2_000, false, &mut warned);
        assert!(!c.is_set(EXTERNAL_HEALTH_FAILED, Some("svc-stale")));

        // Symlinks are ignored cleanly
        let target = dir.join("a.json");
        std::os::unix::fs::symlink(&target, dir.join("link.json")).unwrap();
        check(&c, &tuning(dir), 2_000, true, &mut warned);
        assert!(!c.is_set(EXTERNAL_HEALTH_FAILED, Some("link")));
        assert!(warned.contains(&dir.join("link.json")));

        // Repeated scans while stale must keep identical detail (no churn)
        let mut w1 = Vec::new();
        let mut w2 = Vec::new();
        let f1 = findings(&tuning(dir), 2_000, Some(Duration::MAX), &mut w1).unwrap();
        let f2 = findings(&tuning(dir), 2_060, Some(Duration::MAX), &mut w2).unwrap();
        assert_eq!(f1, f2);
    }

    #[test]
    fn rejects_future_timestamp_caps_multibyte_utf8_and_preserves_on_overflow() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let c = test_conditions();
        let mut warned = HashSet::new();

        // Future timestamp (beyond skew) must fail once clock is synced, but not before sync
        std::fs::write(
            dir.join("future.json"),
            r#"{"version":1,"name":"svc-future","status":"ok","checked_at_unix":50000,"max_age_secs":1800}"#,
        )
        .unwrap();
        // Multi-byte UTF-8 failures must stay well below core's 4096-byte detail cap
        let long_jp = "あ".repeat(200);
        let payload = json!({
            "version": 1,
            "name": "svc-utf8",
            "status": "failed",
            "checked_at_unix": 2000,
            "summary": long_jp,
            "failures": vec![long_jp; 8],
        });
        std::fs::write(dir.join("utf8.json"), payload.to_string()).unwrap();

        check(&c, &tuning(dir), 2_000, false, &mut warned);
        assert!(!c.is_set(EXTERNAL_HEALTH_FAILED, Some("svc-future")));
        assert!(c.is_set(EXTERNAL_HEALTH_FAILED, Some("svc-utf8")));

        let mut w = Vec::new();
        let found = findings(&tuning(dir), 2_000, Some(Duration::MAX), &mut w).unwrap();
        let utf8_detail = found
            .iter()
            .find(|(_, k, _)| k.as_deref() == Some("svc-utf8"))
            .and_then(|(_, _, d)| d.as_ref())
            .unwrap();
        assert!(
            serde_json::to_vec(utf8_detail).unwrap().len() <= 4096,
            "serialized detail must stay within core's 4096-byte budget"
        );

        check(&c, &tuning(dir), 2_000, true, &mut warned);
        assert!(c.is_set(EXTERNAL_HEALTH_FAILED, Some("svc-future")));

        // Exceeding MAX_DIR_ENTRIES returns None so existing conditions are preserved, not cleared
        for i in 0..=MAX_DIR_ENTRIES {
            std::fs::write(
                dir.join(format!("extra-{i:03}.json")),
                r#"{"version":1,"status":"ok","checked_at_unix":2000}"#,
            )
            .unwrap();
        }
        let mut overflow_w = Vec::new();
        assert!(findings(&tuning(dir), 2_000, Some(Duration::MAX), &mut overflow_w).is_none());
        check(&c, &tuning(dir), 2_000, true, &mut warned);
        assert!(c.is_set(EXTERNAL_HEALTH_FAILED, Some("svc-utf8")));
    }

    #[test]
    fn check_with_store_tracks_positive_status_and_version_across_extra_dirs() {
        let tmp = tempfile::tempdir().unwrap();
        let gw_dir = tmp.path().join("gw");
        let ap_dir = tmp.path().join("ap");
        std::fs::create_dir_all(&gw_dir).unwrap();
        std::fs::create_dir_all(&ap_dir).unwrap();
        std::fs::write(
            gw_dir.join("picket-unifi-guard.json"),
            r#"{"version":1,"name":"picket-unifi-guard","status":"ok","guard_version":"0.1.0","checked_at_unix":1990,"max_age_secs":1800,"summary":"guard check passed"}"#,
        )
        .unwrap();
        std::fs::write(
            ap_dir.join("picket-unifi-guard-ap-020000000053.json"),
            r#"{"version":1,"name":"picket-unifi-guard-ap-020000000053","status":"ok","guard_version":"0.1.1","checked_at_unix":1995,"max_age_secs":1800,"summary":"AP guard check passed"}"#,
        )
        .unwrap();

        let c = test_conditions();
        let store = ExternalHealthStore::new();
        let t = ExternalHealthTuning {
            dir: gw_dir,
            extra_dirs: vec![ap_dir],
            every: Duration::from_secs(60),
            guard_probe: GuardProbePaths::default(),
        };
        let _ = check_with_store(&c, &store, &t, 2_000, true, Instant::now(), &mut Seen::default());
        assert!(c.snapshot().is_empty(), "ok reports raise no alert conditions");

        let snap = store.snapshot();
        assert_eq!(snap.len(), 2);
        let gw = store.get("picket-unifi-guard").unwrap();
        assert_eq!(gw.status, ExternalHealthStatus::Ok);
        assert_eq!(gw.version.as_deref(), Some("0.1.0"));
        let ap = store.get("picket-unifi-guard-ap-020000000053").unwrap();
        assert_eq!(ap.status, ExternalHealthStatus::Ok);
        assert_eq!(ap.version.as_deref(), Some("0.1.1"));
    }

    #[test]
    fn guard_installation_and_report_classification() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("health");
        let systemd = tmp.path().join("systemd");
        let bin = tmp.path().join("picket-unifi-guard");
        let marker = tmp.path().join("version");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::create_dir_all(&systemd).unwrap();
        std::fs::write(&marker, "4.0.0\n").unwrap();

        let make_tuning = |host_marker: Option<PathBuf>| ExternalHealthTuning {
            dir: dir.clone(),
            extra_dirs: Vec::new(),
            every: Duration::from_secs(60),
            guard_probe: GuardProbePaths {
                systemd_dir: systemd.clone(),
                binary_paths: vec![bin.clone()],
                host_marker,
            },
        };

        // 1. Confirmed absent on a UniFi host -> NotInstalled.
        let t = make_tuning(Some(marker.clone()));
        let st = scan_guard(&t, 2_000, Some(Duration::MAX));
        assert_eq!(st.state, GuardState::NotInstalled);
        assert_eq!(st.installed, Some(false));

        // Without the UniFi host marker, missing files mean Unknown (not NotInstalled).
        let non_unifi = make_tuning(Some(tmp.path().join("missing-version")));
        let st = scan_guard(&non_unifi, 2_000, Some(Duration::MAX));
        assert_eq!(st.state, GuardState::Unknown);
        assert_eq!(st.installed, None);

        // 2. Installed via systemd unit, report missing -> Unknown with installed=Some(true).
        let unit = systemd.join("picket-unifi-guard.service");
        std::fs::write(&unit, "[Unit]\n").unwrap();
        let st = scan_guard(&t, 2_000, Some(Duration::MAX));
        assert_eq!(st.state, GuardState::Unknown);
        assert_eq!(st.installed, Some(true));

        // 3. Stale report alone means Unknown.
        let report = dir.join("picket-unifi-guard.json");
        std::fs::write(
            &report,
            r#"{"version":1,"name":"picket-unifi-guard","status":"ok","checked_at_unix":100,"max_age_secs":600,"mode":"enforce","guard_version":"0.2.0"}"#,
        )
        .unwrap();
        let st = scan_guard(&t, 2_000, Some(Duration::MAX));
        assert_eq!(st.state, GuardState::Unknown);
        assert_eq!(st.installed, Some(true));

        // 4. Corrupt/unreadable report alone means Unknown.
        std::fs::write(&report, "{not-json").unwrap();
        let st = scan_guard(&t, 2_000, Some(Duration::MAX));
        assert_eq!(st.state, GuardState::Unknown);
        assert_eq!(st.installed, Some(true));

        // 5. Startup failure report alone means Unknown (even when fresh).
        std::fs::write(
            &report,
            r#"{"version":1,"name":"picket-unifi-guard","status":"failed","checked_at_unix":1995,"max_age_secs":1800,"mode":"enforce","guard_version":"0.2.0","summary":"bad config","failures":["bad config"],"startup":true}"#,
        )
        .unwrap();
        let st = scan_guard(&t, 2_000, Some(Duration::MAX));
        assert_eq!(st.state, GuardState::Unknown);
        assert_eq!(st.installed, Some(true));
        assert_eq!(st.mode.as_deref(), Some("enforce"));

        // 6. Fresh passing / repaired / failed reports populate mode, version, self-test, repairs.
        std::fs::write(
            &report,
            r#"{"version":1,"name":"picket-unifi-guard","status":"repaired","checked_at_unix":1990,"max_age_secs":1800,"mode":"enforce","guard_version":"0.2.1","summary":"repaired hook","repair_count":3,"last_repair_at_unix":1980,"repaired_issues":["snat restored"]}"#,
        )
        .unwrap();
        let st = scan_guard(&t, 2_000, Some(Duration::MAX));
        assert_eq!(st.state, GuardState::Repaired);
        assert_eq!(st.installed, Some(true));
        assert_eq!(st.mode.as_deref(), Some("enforce"));
        assert_eq!(st.version.as_deref(), Some("0.2.1"));
        assert!(st.checked_at.is_some());
        assert_eq!(st.repair_count, Some(3));
        assert!(st.last_repair_at.is_some());
        assert_eq!(st.repaired_issues, vec!["snat restored"]);

        // 7. Confirmed absence (unit removed) takes precedence over any leftover fresh, stale,
        // or corrupt report file so uninstalling Guard is never masked.
        std::fs::remove_file(&unit).unwrap();
        let st = scan_guard(&t, 2_000, Some(Duration::MAX));
        assert_eq!(st.state, GuardState::NotInstalled);
        assert_eq!(st.installed, Some(false));

        std::fs::write(
            &report,
            r#"{"version":1,"name":"picket-unifi-guard","status":"ok","checked_at_unix":100,"max_age_secs":600}"#,
        )
        .unwrap();
        let st = scan_guard(&t, 2_000, Some(Duration::MAX));
        assert_eq!(st.state, GuardState::NotInstalled);
        assert_eq!(st.installed, Some(false));

        std::fs::write(&report, "{corrupt json").unwrap();
        let st = scan_guard(&t, 2_000, Some(Duration::MAX));
        assert_eq!(st.state, GuardState::NotInstalled);
        assert_eq!(st.installed, Some(false));

        std::fs::remove_file(&report).unwrap();
        let st = scan_guard(&t, 2_000, Some(Duration::MAX));
        assert_eq!(st.state, GuardState::NotInstalled);
        assert_eq!(st.installed, Some(false));
    }
}
