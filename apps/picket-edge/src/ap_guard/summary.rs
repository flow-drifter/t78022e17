//! `<data_dir>/ap-guards/summary.json`: how the access points' guards are, for the guard on the gateway,
//! which shows it in the UniFi console. Only the edge judges them, from what it also reports to Core: its
//! `ap_guard_deploy_failed` conditions and the external health entries.
//!
//! The reader (`AccessPoints` in `apps/picket-unifi-guard/src/check.rs`) may be older or newer than this edge.
//! It takes any other [`VERSION`] as "unknown", and a reason that it doesn't know as "not OK".

use std::collections::BTreeSet;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result};
use picket_api::edge_config::ApGuardTarget;
use picket_api::session::{
    ExternalHealthEntry, ExternalHealthStatus, condition_kind::AP_GUARD_DEPLOY_FAILED,
};
use picket_api::time::Timestamp;
use picket_api::unifi::ap_guard_report_name;
use serde::Serialize;

use super::{ApGuardDesired, DIR_NAME, RECEIVER_KEY, RELEASE_KEY, eligible_targets};
use crate::edge::Edge;
use crate::external_health::{MAX_FUTURE_SKEW_SECS, cap_text};
use crate::fsutil::{self, WriteOpts, blocking};

const FILE: &str = "summary.json";
const VERSION: u32 = 1;
const EVERY: Duration = Duration::from_secs(60);
/// An unchanged file is written again after this long, so that its reader can tell that the edge still looks.
const REWRITE_SECS: i64 = 10 * 60;
/// Leaves time for the guard's check every 10 minutes and for the console, which shows what that check read.
const MAX_AGE_SECS: i64 = 30 * 60;
const MAX_NAME_BYTES: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Reason {
    DeploymentFailed,
    SelfTestFailed,
    ReportTooOld,
    ReportInvalid,
    /// No current report, but no failure is known either.
    Waiting,
    /// Fine as far as it goes, but it doesn't run the offered version yet. An edge that has just started
    /// doesn't know whether the update failed before.
    UpdatePending,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
struct NotOk {
    name: String,
    reason: Reason,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
struct AccessPoints {
    /// How many are meant to have a guard.
    targets: usize,
    ok: usize,
    /// All the others.
    not_ok: Vec<NotOk>,
}

#[derive(Serialize)]
struct SummaryFile<'a> {
    version: u32,
    written_at_unix: i64,
    max_age_secs: i64,
    #[serde(flatten)]
    access_points: &'a AccessPoints,
}

/// Why the guard on `target` isn't OK. `failed` holds the keys of `ap_guard_deploy_failed`.
fn not_ok(
    target: &ApGuardTarget,
    offered_version: Option<&str>,
    failed: &BTreeSet<String>,
    health: Option<&ExternalHealthEntry>,
    now_unix: i64,
) -> Option<Reason> {
    // Without the release or the receiver no access point can be brought to the offered version, but one that
    // has it is fine until its report runs out.
    let outdated = offered_version.is_some_and(|v| health.and_then(|h| h.version.as_deref()) != Some(v));
    let held_up = outdated && (failed.contains(RELEASE_KEY) || failed.contains(RECEIVER_KEY));
    if held_up || failed.contains(&target.mac) {
        return Some(Reason::DeploymentFailed);
    }
    let Some(health) = health else {
        return Some(Reason::Waiting);
    };
    match health.status {
        ExternalHealthStatus::Failed => Some(Reason::SelfTestFailed),
        ExternalHealthStatus::Stale => Some(Reason::ReportTooOld),
        ExternalHealthStatus::Invalid => Some(Reason::ReportInvalid),
        // An edge that has just started doesn't call a report stale yet, as none could come while it was off.
        ExternalHealthStatus::Ok | ExternalHealthStatus::Repaired if !is_current(health, now_unix) => {
            Some(Reason::Waiting)
        }
        ExternalHealthStatus::Ok | ExternalHealthStatus::Repaired => {
            outdated.then_some(Reason::UpdatePending)
        }
    }
}

/// Also while the clock isn't set yet, when a report from before seems to be from the future.
fn is_current(health: &ExternalHealthEntry, now_unix: i64) -> bool {
    let now = u64::try_from(now_unix).unwrap_or(0);
    let until = health
        .checked_at_unix
        .saturating_add(health.max_age_secs.unwrap_or(u64::MAX));
    health.checked_at_unix <= now.saturating_add(MAX_FUTURE_SKEW_SECS) && now <= until
}

/// `None` while Core names no current targets: then the file runs out, and its reader says "unknown".
fn judge(
    desired: &ApGuardDesired,
    failed: &BTreeSet<String>,
    health: &[ExternalHealthEntry],
    now_unix: i64,
) -> Option<AccessPoints> {
    desired.targets.as_ref()?;
    let offered = desired.guard_release.as_ref().map(|o| o.version.as_str());
    let targets = eligible_targets(desired);
    let not_ok: Vec<NotOk> = targets
        .iter()
        .filter_map(|target| {
            let report_name = ap_guard_report_name(&target.mac);
            let health = health.iter().find(|h| h.name == report_name);
            let name = cap_text(&target.name, MAX_NAME_BYTES);
            not_ok(target, offered, failed, health, now_unix).map(|reason| NotOk {
                name: if name.is_empty() { target.mac.clone() } else { name },
                reason,
            })
        })
        .collect();
    Some(AccessPoints {
        targets: targets.len(),
        ok: targets.len() - not_ok.len(),
        not_ok,
    })
}

/// What this edge wrote last, and when.
type Written = Option<(i64, AccessPoints)>;

fn update(dir: &Path, next: AccessPoints, now_unix: i64, written: &mut Written) -> Result<()> {
    if next.targets == 0 {
        *written = None;
        return remove(dir);
    }
    // A clock that was set back or forward counts as a change too.
    if written
        .as_ref()
        .is_some_and(|(at, last)| *last == next && (0..REWRITE_SECS).contains(&now_unix.saturating_sub(*at)))
    {
        return Ok(());
    }
    let bytes = serde_json::to_vec(&SummaryFile {
        version: VERSION,
        written_at_unix: now_unix,
        max_age_secs: MAX_AGE_SECS,
        access_points: &next,
    })?;
    let path = dir.join(FILE);
    std::fs::create_dir_all(dir)
        .map_err(anyhow::Error::from)
        .and_then(|()| Ok(fsutil::atomic_write(&path, &bytes, WriteOpts::mode(0o600))?))
        .with_context(|| format!("writing {}", path.display()))?;
    *written = Some((now_unix, next));
    Ok(())
}

fn remove(dir: &Path) -> Result<()> {
    let path = dir.join(FILE);
    match std::fs::remove_file(&path) {
        Err(e) if !matches!(e.kind(), std::io::ErrorKind::NotFound) => {
            Err(e).with_context(|| format!("deleting {}", path.display()))
        }
        _ => Ok(()),
    }
}

/// For an edge that looks after no access points.
pub fn clear(data_dir: &Path) {
    if let Err(e) = blocking(|| remove(&data_dir.join(DIR_NAME))) {
        tracing::warn!(error = %crate::diag::cap_chain(&e), "deleting the access points' summary failed");
    }
}

/// Writes what is known now, if that is due.
fn refresh(edge: &Edge, written: &mut Written) -> Result<()> {
    let failed = edge
        .conditions
        .snapshot()
        .into_iter()
        .filter(|c| c.kind == AP_GUARD_DEPLOY_FAILED)
        .filter_map(|c| c.key)
        .collect();
    let now = Timestamp::now().as_second();
    let health = edge.external_health.snapshot();
    match judge(&edge.ap_guard.desired(), &failed, &health, now) {
        Some(next) => update(&edge.layout.root.join(DIR_NAME), next, now, written),
        None => Ok(()),
    }
}

/// Keeps the file up to date.
pub(super) async fn run(edge: &Edge) {
    let mut written = None;
    loop {
        // First, as the reports are read and Core's targets arrive only after the start.
        tokio::time::sleep(EVERY).await;
        if let Err(e) = blocking(|| refresh(edge, &mut written)) {
            tracing::warn!(error = %crate::diag::cap_chain(&e), "writing the access points' summary failed");
        }
    }
}

#[cfg(test)]
mod tests {
    use picket_api::edge_config::GuardReleaseOffer;

    use super::super::tests::sample_target;
    use super::*;

    const NOW: i64 = 1_700_000_000;
    const VERSION_OFFERED: &str = "1.0.5";

    fn target(n: u8, name: &str) -> ApGuardTarget {
        ApGuardTarget {
            mac: format!("02:00:00:00:00:{n:02x}"),
            name: name.into(),
            ..sample_target(None)
        }
    }

    fn desired(targets: Vec<ApGuardTarget>) -> ApGuardDesired {
        ApGuardDesired {
            guard_release: Some(GuardReleaseOffer {
                version: VERSION_OFFERED.into(),
                arch: "aarch64".into(),
                manifest_blake3: "m".into(),
                binary_blake3: "b".into(),
                size: 1,
            }),
            targets: Some(targets),
        }
    }

    fn report(target: &ApGuardTarget, status: ExternalHealthStatus) -> ExternalHealthEntry {
        ExternalHealthEntry {
            name: ap_guard_report_name(&target.mac),
            status,
            version: Some(VERSION_OFFERED.into()),
            summary: None,
            checked_at_unix: u64::try_from(NOW).unwrap() - 60,
            max_age_secs: Some(1800),
        }
    }

    fn reasons(
        targets: &[ApGuardTarget],
        failed: &[&str],
        health: &[ExternalHealthEntry],
    ) -> Vec<(String, Reason)> {
        let failed = failed.iter().map(|k| (*k).to_owned()).collect();
        let judged = judge(&desired(targets.to_vec()), &failed, health, NOW).unwrap();
        assert_eq!(judged.targets, targets.len());
        assert_eq!(judged.ok + judged.not_ok.len(), judged.targets);
        judged.not_ok.into_iter().map(|n| (n.name, n.reason)).collect()
    }

    #[test]
    fn the_first_failure_known_of_an_access_point_is_its_reason() {
        let aps = [target(1, "Hall"), target(2, "Lobby")];
        let [hall, lobby] = &aps;
        let ok = |t| report(t, ExternalHealthStatus::Ok);
        assert_eq!(reasons(&aps, &[], &[ok(hall), ok(lobby)]), []);
        let repaired = report(lobby, ExternalHealthStatus::Repaired);
        assert_eq!(reasons(&aps, &[], &[ok(hall), repaired]), []);

        let lobby_is = |reason| vec![("Lobby".to_owned(), reason)];
        for (status, reason) in [
            (ExternalHealthStatus::Failed, Reason::SelfTestFailed),
            (ExternalHealthStatus::Stale, Reason::ReportTooOld),
            (ExternalHealthStatus::Invalid, Reason::ReportInvalid),
        ] {
            let health = [ok(hall), report(lobby, status)];
            assert_eq!(reasons(&aps, &[], &health), lobby_is(reason));
            assert_eq!(
                reasons(&aps, &[&lobby.mac], &health),
                lobby_is(Reason::DeploymentFailed)
            );
        }
        assert_eq!(
            reasons(&aps, &[&lobby.mac], &[ok(hall), ok(lobby)]),
            lobby_is(Reason::DeploymentFailed)
        );
        // Another check of the same host is none of theirs.
        let other = ExternalHealthEntry {
            name: "picket-unifi-guard".into(),
            ..report(lobby, ExternalHealthStatus::Failed)
        };
        assert_eq!(reasons(&aps, &[], &[ok(hall), ok(lobby), other]), []);
    }

    #[test]
    fn without_a_current_report_an_access_point_is_neither_ok_nor_failed() {
        let ap = target(1, "Hall");
        let waiting = vec![("Hall".to_owned(), Reason::Waiting)];
        assert_eq!(reasons(std::slice::from_ref(&ap), &[], &[]), waiting);
        // What an edge that has just started makes of a report from before, and one whose clock isn't set.
        let now = u64::try_from(NOW).unwrap();
        for checked_at_unix in [now - 1801, now + 301] {
            let report = ExternalHealthEntry {
                checked_at_unix,
                ..report(&ap, ExternalHealthStatus::Ok)
            };
            assert_eq!(reasons(std::slice::from_ref(&ap), &[], &[report]), waiting);
        }
    }

    #[test]
    fn a_failure_for_all_counts_only_where_the_offered_version_is_missing() {
        let aps = [target(1, "Hall"), target(2, "Lobby"), target(3, "Attic")];
        let health = [
            report(&aps[0], ExternalHealthStatus::Ok),
            ExternalHealthEntry {
                version: Some("1.0.4".into()),
                ..report(&aps[1], ExternalHealthStatus::Ok)
            },
        ];
        // An edge that has just started has no failure yet, though the update failed before.
        assert_eq!(
            reasons(&aps, &[], &health),
            [
                ("Lobby".to_owned(), Reason::UpdatePending),
                ("Attic".to_owned(), Reason::Waiting)
            ]
        );
        for key in [RELEASE_KEY, RECEIVER_KEY] {
            assert_eq!(
                reasons(&aps, &[key], &health),
                [
                    ("Lobby".to_owned(), Reason::DeploymentFailed),
                    ("Attic".to_owned(), Reason::DeploymentFailed)
                ]
            );
        }
    }

    #[test]
    fn names_are_short_and_plain_and_never_empty() {
        let long = "\u{e9}".repeat(200);
        let aps = [target(1, &long), target(2, "a\nb\u{7}"), target(3, " ")];
        let names: Vec<String> = reasons(&aps, &[], &[]).into_iter().map(|(n, _)| n).collect();
        assert_eq!(names, ["\u{e9}".repeat(32).as_str(), "a b", "02:00:00:00:00:03"]);
    }

    #[test]
    fn only_targets_that_get_a_guard_count_and_unknown_ones_are_not_none() {
        let untested = ApGuardTarget {
            model: "U7PRO".into(),
            ..target(1, "Hall")
        };
        let judged = judge(&desired(vec![untested]), &BTreeSet::new(), &[], NOW).unwrap();
        assert_eq!(judged.targets, 0);
        assert!(judge(&ApGuardDesired::default(), &BTreeSet::new(), &[], NOW).is_none());
    }

    #[test]
    fn the_file_is_written_on_a_change_and_every_ten_minutes_and_goes_with_the_last_target() {
        let data = tempfile::tempdir().unwrap();
        let dir = data.path().join(DIR_NAME);
        let path = dir.join(FILE);
        let state = |failed: bool| AccessPoints {
            targets: 2,
            ok: if failed { 1 } else { 2 },
            not_ok: failed
                .then(|| NotOk {
                    name: "Lobby".into(),
                    reason: Reason::SelfTestFailed,
                })
                .into_iter()
                .collect(),
        };
        let read =
            || -> serde_json::Value { serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap() };
        let mut written = None;
        update(&dir, state(true), NOW, &mut written).unwrap();
        // The form that the guard reads (`reads_the_edges_summary` there).
        assert_eq!(
            read(),
            serde_json::json!({
                "version": 1,
                "written_at_unix": NOW,
                "max_age_secs": 1800,
                "targets": 2,
                "ok": 1,
                "not_ok": [{ "name": "Lobby", "reason": "self_test_failed" }]
            })
        );
        let mut at = |failed, now| {
            update(&dir, state(failed), now, &mut written).unwrap();
            read()["written_at_unix"].as_i64().unwrap()
        };
        assert_eq!(at(true, NOW + 599), NOW);
        assert_eq!(at(true, NOW + 600), NOW + 600);
        assert_eq!(at(false, NOW + 601), NOW + 601);
        assert_eq!(at(false, NOW - 5), NOW - 5, "the clock was set back");

        let none = || AccessPoints {
            targets: 0,
            ok: 0,
            not_ok: Vec::new(),
        };
        update(&dir, none(), NOW, &mut written).unwrap();
        assert!(!path.try_exists().unwrap());
        update(&dir, none(), NOW, &mut written).unwrap();
        // A target again: what was written before counts no more.
        update(&dir, state(false), NOW, &mut written).unwrap();
        assert!(path.try_exists().unwrap());
        clear(data.path());
        assert!(!path.try_exists().unwrap());
    }

    #[tokio::test]
    async fn it_says_what_this_edge_reports_to_core() {
        let h = super::super::tests::Harness::start().await;
        let edge = h.edge();
        let path = edge.layout.root.join(DIR_NAME).join(FILE);
        let mut written = None;
        refresh(edge, &mut written).unwrap();
        assert!(!path.try_exists().unwrap(), "Core has named no targets yet");

        let aps = [target(1, "Hall"), target(2, "Lobby")];
        edge.ap_guard.set_desired(desired(aps.to_vec()));
        edge.conditions.sync_kinds(
            crate::conditions::Source::ApGuard,
            &[AP_GUARD_DEPLOY_FAILED],
            &[(AP_GUARD_DEPLOY_FAILED.to_owned(), Some(aps[1].mac.clone()), None)],
        );
        refresh(edge, &mut written).unwrap();
        let file: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(
            file["not_ok"],
            serde_json::json!([
                { "name": "Hall", "reason": "waiting" },
                { "name": "Lobby", "reason": "deployment_failed" }
            ])
        );
    }
}
