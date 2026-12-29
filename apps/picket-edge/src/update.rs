//! Decide which install requests to honor, remember completed handoffs across restarts,
//! and import the updater result. [`crate::release`] handles the transfer.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, Result};

use picket_api::edge_config::{InstallNow, ReleaseOffer};
use picket_api::logs::event_kind;
use picket_api::session::{Outcome, UpdateOutcome, condition_kind};
use picket_api::time::Timestamp;
use picket_api::update::{UpdateResult, compare_versions, is_release_version, retryable};

use crate::edge::Edge;
use crate::fsutil;
use crate::logs::{Delivery, DropReason, event_record, fields};
use crate::state::{State, StateStore};

const MAX_RESULT: u64 = 64 << 10;
const MAX_RESULTS_READ: usize = 64;

/// What to do about the config object's `release.install_now`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InstallDecision {
    /// No request, the id was applied already, or it doesn't match the offer: nothing to do.
    Ignore,
    /// The edge installs nothing (already on that release, a rule forbids it, or updates are
    /// disabled): the id counts as applied at once.
    AppliedNothing(String),
    /// Hand the release to the updater; the id counts as applied once that succeeded.
    HandOff(InstallNow),
}

/// Decides an `install_now` request (edge.md §14 When): acted on only when its id differs from
/// the last applied one and its version and blake3 match the offered release; never a downgrade
/// unless the request's `downgrade_from` names the release this edge runs (an operator asked
/// for it as a downgrade, from this release: #184); never the version last rolled back from
/// while core still offers it; nothing with `updates_enabled: false`.
pub fn decide_install(
    offer: Option<&ReleaseOffer>,
    applied: Option<&str>,
    updates_enabled: bool,
    rollback_from: Option<&str>,
    running: &str,
) -> InstallDecision {
    let Some(offer) = offer else {
        return InstallDecision::Ignore;
    };
    let Some(req) = offer.install_now.as_ref() else {
        return InstallDecision::Ignore;
    };
    if !picket_api::ids::is_id64(&req.id) || applied == Some(req.id.as_str()) {
        return InstallDecision::Ignore;
    }
    if req.version != offer.version || req.blake3 != offer.blake3 {
        return InstallDecision::Ignore;
    }
    let installs_nothing = !updates_enabled
        || !is_release_version(&req.version)
        || req.version == running
        || rollback_from == Some(req.version.as_str())
        || (compare_versions(&req.version, running) == Some(std::cmp::Ordering::Less)
            && !is_downgrade_from(req, running));
    if installs_nothing {
        InstallDecision::AppliedNothing(req.id.clone())
    } else {
        InstallDecision::HandOff(req.clone())
    }
}

/// True when `req` is an operator's downgrade from the release `running`.
pub fn is_downgrade_from(req: &InstallNow, running: &str) -> bool {
    req.downgrade_from.as_deref() == Some(running)
}

/// Reads every retained result in `bin/update-result.json` leniently, in chronological order
/// (oldest first, deduplicated by `result_id`). Returns an empty vec when there is no file or it
/// carries no usable result.
pub fn read_results(path: &Path) -> Result<Vec<UpdateResult>> {
    let (bytes, mtime) = match std::fs::metadata(path) {
        Ok(m) => match fsutil::read_bounded(path, MAX_RESULT) {
            Ok(b) => (b, m.modified().ok()),
            // Too large to be the updater's: no more a result than one that doesn't parse.
            Err(e) if e.kind() == std::io::ErrorKind::InvalidData => {
                tracing::warn!("{}", crate::diag::cap(e));
                return Ok(Vec::new());
            }
            Err(e) => return Err(e.into()),
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.into()),
    };
    let v: serde_json::Value = match serde_json::from_slice(&bytes) {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!("{} isn't valid JSON: {}", path.display(), crate::diag::cap(e));
            return Ok(Vec::new());
        }
    };
    Ok(parse_results(&v, mtime.and_then(|t| Timestamp::try_from(t).ok())))
}

fn clean(s: &str, max: usize) -> String {
    let t: String = s.chars().filter(|c| c.is_ascii_graphic() || *c == ' ').collect();
    crate::diag::truncate(t.trim(), max)
}

pub fn parse_results(v: &serde_json::Value, mtime: Option<Timestamp>) -> Vec<UpdateResult> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    if let Some(prev) = v.get("previous").and_then(serde_json::Value::as_array) {
        for item in prev.iter().take(MAX_RESULTS_READ) {
            if let Some(r) = parse_result(item, mtime)
                && seen.insert(r.result_id.clone())
            {
                out.push(r);
            }
        }
    }
    if let Some(latest) = parse_result(v, mtime)
        && seen.insert(latest.result_id.clone())
    {
        out.push(latest);
    }
    out
}

pub fn parse_result(v: &serde_json::Value, mtime: Option<Timestamp>) -> Option<UpdateResult> {
    let result_id = v
        .get("result_id")?
        .as_str()
        .map(|s| clean(s, 64))
        .filter(|s| !s.is_empty())?;
    let outcome = match v.get("outcome")?.as_str()? {
        "ok" => Outcome::Ok,
        "failed" => Outcome::Failed,
        _ => return None,
    };
    let version = v
        .get("version")
        .and_then(|x| x.as_str())
        .map(|s| clean(s, 64))
        .unwrap_or_default();
    let stage = v
        .get("stage")
        .and_then(|x| x.as_str())
        .map(|s| clean(s, 64))
        .filter(|s| !s.is_empty());
    let request_id = v
        .get("request_id")
        .and_then(|x| x.as_str())
        .filter(|s| picket_api::ids::is_id64(s))
        .map(str::to_owned);
    let transfer_id = v
        .get("transfer_id")
        .and_then(serde_json::Value::as_u64)
        .filter(|&id| id != 0);
    let now = Timestamp::now();
    let at = v
        .get("at")
        .and_then(|x| x.as_str())
        .and_then(|s| picket_api::time::parse(s).ok())
        .or(mtime)
        .unwrap_or(now);
    Some(UpdateResult {
        result_id,
        request_id,
        transfer_id,
        outcome,
        stage,
        version,
        at: picket_api::time::clamp_to_now(at, now),
    })
}

/// Block repeated attempts after rollback, repeated interruption or failed manifest authentication.
/// Transport and storage failures can succeed on a later attempt.
fn blocks_reinstall(r: &UpdateResult) -> bool {
    picket_api::update::blocks_reinstall(r.outcome, r.stage.as_deref(), &r.version)
}

/// True when `version` is blocked either by persisted `rollback_from` or by an unimported
/// terminal failure still waiting in `bin/update-result.json`. An error while that can't be read:
/// nothing is installed then, and the caller asks again later.
pub fn blocks_version(state: &State, result_path: Option<&Path>, version: &str) -> Result<bool> {
    if state.rollback_from.as_deref() == Some(version) {
        return Ok(true);
    }
    let Some(path) = result_path else {
        return Ok(false);
    };
    let results = read_results(path).with_context(|| format!("can't read {}", path.display()))?;
    Ok(results
        .iter()
        .any(|r| !state.has_seen_result(&r.result_id) && blocks_reinstall(r) && r.version == version))
}

/// Why nothing is installed while [`blocks_version`] can't tell.
pub const RESULT_UNREAD: &str = "the last update's result can't be read; trying again later";

/// Async wrapper around [`blocks_version`] so callers do not block tokio workers on flash I/O.
pub async fn blocks_version_async(edge: &Arc<Edge>, version: &str) -> Result<bool> {
    let state = edge.state.get();
    if state.rollback_from.as_deref() == Some(version) {
        return Ok(true);
    }
    let Some(path) = edge.update_result.clone() else {
        return Ok(false);
    };
    let version = version.to_owned();
    tokio::task::spawn_blocking(move || blocks_version(&state, Some(&path), &version)).await?
}

/// Record unimported terminal install IDs and release blocks at startup before any handoff,
/// leaving `results_seen` unchanged for unimported results so `import_loop` still emits their log
/// events, while pruning stale `results_seen` IDs no longer present in `bin/update-result.json`.
pub fn record_startup_results(state: &StateStore, result_path: Option<&Path>) -> Result<()> {
    let Some(results) = result_path.and_then(|p| read_results(p).ok()) else {
        return Ok(());
    };
    if results.is_empty() {
        return Ok(());
    }
    let cur = state.get();
    let present: HashSet<String> = results.iter().map(|r| r.result_id.clone()).collect();
    let needs_prune = cur.results_seen.iter().any(|id| !present.contains(id));
    let pending: Vec<UpdateResult> = results
        .into_iter()
        .filter(|r| !cur.has_seen_result(&r.result_id))
        .collect();
    if pending.is_empty() && !needs_prune {
        return Ok(());
    }
    state.update(|s| {
        for r in pending {
            if blocks_reinstall(&r) {
                s.rollback_from = Some(r.version.clone());
            }
            if !retryable(r.stage.as_deref())
                && let Some(id) = r.request_id
            {
                s.record_install_result(id);
            }
        }
        s.retain_results_seen(|id| present.contains(id));
    })
}

/// Re-acknowledge a completed request without another install. Core can
/// offer one again after a restore or while its result is being imported.
pub fn replayed(offer: Option<&ReleaseOffer>, seen: &[String]) -> Option<String> {
    let id = &offer?.install_now.as_ref()?.id;
    (picket_api::ids::is_id64(id) && seen.contains(id)).then(|| id.clone())
}

/// Imports updater results: at start and every few seconds (the updater writes its result once
/// the new edge is up, so it appears shortly after start), every retained result whose `result_id`
/// has not yet been seen is logged oldest-first as `update_ok` / `update_failed` with `ts` = its
/// `at` (so a re-import past the retention window is dropped as too old). Once an event is acked
/// or fsynced into the spool, the outcome and `result_id` are saved in `state.json`; a stop in
/// between imports it again under a new `(boot, seq)` and core drops the repeat by its `result_id`.
pub async fn import_loop(edge: Arc<Edge>, result_path: PathBuf, every: Duration) -> Result<()> {
    loop {
        if let Err(e) = import_once(&edge, &result_path).await {
            tracing::warn!("update result import: {}", crate::diag::cap_chain(&e));
        }
        tokio::time::sleep(every).await;
    }
}

async fn deliver_result_event(edge: &Arc<Edge>, r: &UpdateResult) -> Delivery {
    let kind = match r.outcome {
        Outcome::Ok => event_kind::UPDATE_OK,
        Outcome::Failed => event_kind::UPDATE_FAILED,
    };
    let mut f = fields(&[
        ("result_id", r.result_id.clone().into()),
        ("version", r.version.clone().into()),
    ]);
    if let Some(s) = &r.stage {
        f.insert("stage".into(), s.clone().into());
    }
    let receipt = edge.logs.emit_at_with_receipt(event_record(kind, f), r.at);
    // Bounded: if the record can't leave the buffer (the spool can't be written), stop here
    // and try again in a later round; core drops a repeat by its result_id.
    tokio::time::timeout(Duration::from_secs(300), receipt)
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or(Delivery::Dropped(DropReason::BufferFull))
}

fn delivery_settled(delivery: Delivery) -> bool {
    match delivery {
        Delivery::Acked | Delivery::Spooled => true,
        // Core refused it, or it is past retention: importing again can't help. Save it, so
        // `hello`/heartbeats carry the outcome and the import doesn't loop.
        Delivery::Dropped(DropReason::Rejected | DropReason::TooOld) => true,
        // Not delivered (buffer full, shutdown): stop to preserve order and retry next round.
        Delivery::Dropped(_) => false,
    }
}

fn apply_imported_result(s: &mut State, r: &UpdateResult, present: &HashSet<String>) -> bool {
    if let Some(prev) = &s.update
        && present.contains(&prev.result_id)
    {
        s.record_result_seen(prev.result_id.clone(), None);
    }
    s.update = Some(UpdateOutcome {
        result_id: r.result_id.clone(),
        outcome: r.outcome,
        version: r.version.clone(),
        stage: r.stage.clone(),
        at: r.at,
    });
    s.record_result_seen(r.result_id.clone(), r.transfer_id);
    s.retain_results_seen(|id| present.contains(id));
    if blocks_reinstall(r) {
        s.rollback_from = Some(r.version.clone());
    }
    let Some(id) = &r.request_id else {
        return false;
    };
    if !retryable(r.stage.as_deref()) {
        s.record_install_result(id.clone());
        return false;
    }
    // Reopen only if this retryable failure belongs to the transfer that earned the current
    // acknowledgement; an older delayed result must leave a newer transfer's acknowledgement intact.
    if s.applied.install_now.as_deref() == Some(id.as_str())
        && r.transfer_id.is_some()
        && s.install_transfer_id == r.transfer_id
    {
        s.applied.install_now = None;
        s.install_transfer_id = None;
        return true;
    }
    false
}

/// One import pass over all unimported results in `result_path` (oldest first). Returns the last
/// delivery when it logged at least one event.
pub async fn import_once(edge: &Arc<Edge>, result_path: &Path) -> Result<Option<Delivery>> {
    let p = result_path.to_path_buf();
    let results = tokio::task::spawn_blocking(move || read_results(&p)).await?;
    edge.conditions
        .set_if(results.is_err(), condition_kind::UPDATE_RESULT_UNREAD, None, None);
    let results = results?;
    if results.is_empty() {
        return Ok(None);
    }
    let present: Arc<HashSet<String>> = Arc::new(results.iter().map(|r| r.result_id.clone()).collect());
    let mut last_delivery = None;
    let mut any_reopened = false;
    for r in results {
        if edge.state.get().has_seen_result(&r.result_id) {
            continue;
        }
        let delivery = deliver_result_event(edge, &r).await;
        last_delivery = Some(delivery);
        if !delivery_settled(delivery) {
            break;
        }
        let present_for_update = Arc::clone(&present);
        any_reopened |= edge
            .state
            .update_async(move |s| apply_imported_result(s, &r, &present_for_update))
            .await?;
    }
    if edge
        .state
        .get()
        .results_seen
        .iter()
        .any(|id| !present.contains(id))
    {
        edge.state
            .update_async(move |s| s.retain_results_seen(|id| present.contains(id)))
            .await?;
    }
    if any_reopened {
        edge.fetch_now.notify_one();
    }
    Ok(last_delivery)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn offer(version: &str, id: Option<&str>) -> ReleaseOffer {
        ReleaseOffer {
            auto_update: false,
            version: version.into(),
            blake3: "b3".into(),
            install_now: id.map(|i| InstallNow {
                id: i.into(),
                version: version.into(),
                blake3: "b3".into(),
                downgrade_from: None,
            }),
        }
    }

    const ID: &str = "0123456789abcdef";

    #[test]
    fn install_rules() {
        use InstallDecision::*;
        assert_eq!(decide_install(None, None, true, None, "1.0.0"), Ignore);
        assert_eq!(
            decide_install(Some(&offer("1.1.0", None)), None, true, None, "1.0.0"),
            Ignore
        );
        assert!(matches!(
            decide_install(Some(&offer("1.1.0", Some(ID))), None, true, None, "1.0.0"),
            HandOff(_)
        ));
        // Compared by equality only: an older-looking id is still new.
        assert!(matches!(
            decide_install(
                Some(&offer("1.1.0", Some(ID))),
                Some("ffffffffffffffff"),
                true,
                None,
                "1.0.0"
            ),
            HandOff(_)
        ));
        assert_eq!(
            decide_install(Some(&offer("1.1.0", Some(ID))), Some(ID), true, None, "1.0.0"),
            Ignore
        );
        assert_eq!(
            decide_install(Some(&offer("1.1.0", Some(ID))), None, false, None, "1.0.0"),
            AppliedNothing(ID.into()),
            "updates disabled"
        );
        assert_eq!(
            decide_install(Some(&offer("1.0.0", Some(ID))), None, true, None, "1.0.0"),
            AppliedNothing(ID.into())
        );
        assert_eq!(
            decide_install(Some(&offer("0.9.0", Some(ID))), None, true, None, "1.0.0"),
            AppliedNothing(ID.into())
        );
        // A downgrade is handed over only when the request names the release this edge runs.
        let mut rb = offer("0.9.0", Some(ID));
        rb.install_now.as_mut().unwrap().downgrade_from = Some("1.0.0".into());
        assert!(matches!(
            decide_install(Some(&rb), None, true, None, "1.0.0"),
            HandOff(_)
        ));
        assert_eq!(
            decide_install(Some(&rb), None, true, None, "1.0.1"),
            AppliedNothing(ID.into()),
            "asked for against another release"
        );
        // Builds of one release have an order too.
        for (offered, running, installs) in [
            ("1.0.2-build.4", "1.0.2-build.3", true),
            ("1.0.2", "1.0.2-build.10", true),
            ("1.0.2-build.2", "1.0.2-build.3", false),
            ("1.0.2-build.3", "1.0.2", false),
            ("1.0.2-", "1.0.1", false),
        ] {
            let decision = decide_install(Some(&offer(offered, Some(ID))), None, true, None, running);
            assert_eq!(
                matches!(decision, HandOff(_)),
                installs,
                "{offered} over {running}"
            );
        }
        assert_eq!(
            decide_install(
                Some(&offer("1.1.0", Some(ID))),
                None,
                true,
                Some("1.1.0"),
                "1.0.0"
            ),
            AppliedNothing(ID.into())
        );
        let mut mismatch = offer("1.1.0", Some(ID));
        mismatch.install_now.as_mut().unwrap().blake3 = "other".into();
        assert_eq!(decide_install(Some(&mismatch), None, true, None, "1.0.0"), Ignore);
    }

    #[test]
    fn lenient_result_parsing() {
        let v = serde_json::json!({"result_id": "a1b2c3d4e5f60718", "request_id": ID, "outcome": "failed",
            "stage": "readiness", "version": "", "at": "2026-11-20T10:00:00.000000Z"});
        let r = parse_result(&v, None).unwrap();
        assert_eq!(r.version, "");
        assert_eq!(r.outcome, Outcome::Failed);
        assert_eq!(r.request_id.as_deref(), Some(ID));
        let v = serde_json::json!({"result_id": "x", "outcome": "failed", "version": "../../etc\n1.2", "at": "garbage"});
        let r = parse_result(&v, None).unwrap();
        assert!(!r.version.contains('\n'));
        assert!(r.at <= Timestamp::now());
        let v = serde_json::json!({"result_id": "x", "outcome": "ok", "version": 7, "at": "2999-01-01T00:00:00Z"});
        let r = parse_result(&v, None).unwrap();
        assert_eq!(r.version, "");
        assert!(r.at <= Timestamp::now(), "clamped to our clock");
        assert!(parse_result(&serde_json::json!({"outcome": "ok"}), None).is_none());
        assert!(parse_result(&serde_json::json!({"result_id": "x", "outcome": "maybe"}), None).is_none());
        assert!(blocks_reinstall(&parse_result(&serde_json::json!({"result_id": "x", "outcome": "failed", "stage": "readiness", "version": "1.2.3"}), None).unwrap()));
        let failed_at = |stage: &str| {
            parse_result(
                &serde_json::json!({"result_id": "x", "outcome": "failed", "stage": stage, "version": "1.2.3"}),
                None,
            )
            .unwrap()
        };
        // A rollback, a second interruption and a release that fails verification block it.
        for st in ["readiness", "units", "rollback", "verify", "interrupted"] {
            assert!(blocks_reinstall(&failed_at(st)), "{st}");
        }
        // Anything else (no space to stage, superseded) may succeed
        // next time.
        for st in ["stage", "superseded", "pending"] {
            assert!(!blocks_reinstall(&failed_at(st)), "{st}");
        }
    }

    #[test]
    fn startup_requires_a_terminal_result_to_acknowledge_a_request() {
        let d = tempfile::tempdir().unwrap();
        let state = StateStore::load(&d.path().join("state.json")).unwrap();
        let releases = d.path().join("releases");
        std::fs::create_dir_all(&releases).unwrap();
        let result = d.path().join("update-result.json");
        std::fs::write(
            &result,
            serde_json::json!({"result_id": "r1", "request_id": "1111111111111111", "outcome": "ok", "version": "1.1.0",
                "at": "2026-11-20T10:00:00Z"})
            .to_string(),
        )
        .unwrap();
        record_startup_results(&state, Some(&result)).unwrap();
        assert_eq!(
            state.get().applied.install_now.as_deref(),
            Some("1111111111111111")
        );
        std::fs::write(
            releases.join("pending.json"),
            r#"{"version":"1.2.0","request_id":"2222222222222222"}"#,
        )
        .unwrap();
        for stage in ["stage", "readiness"] {
            std::fs::write(
                &result,
                serde_json::json!({
                    "result_id": "r2", "request_id": "2222222222222222", "outcome": "failed",
                    "stage": stage, "version": "1.2.0",
                })
                .to_string(),
            )
            .unwrap();
            record_startup_results(&state, Some(&result)).unwrap();
            assert_eq!(
                state.get().applied.install_now.as_deref(),
                Some("1111111111111111")
            );
            assert_eq!(state.get().installs_seen.is_empty(), stage != "readiness");
            assert_eq!(
                state.get().rollback_from.as_deref(),
                (stage == "readiness").then_some("1.2.0")
            );
        }
        record_startup_results(&state, Some(&result)).unwrap();
        assert_eq!(state.get().installs_seen, ["2222222222222222"]);
        // Core still offers the completed request. Acknowledge it without another handoff.
        let id = replayed(
            Some(&offer("1.2.0", Some("2222222222222222"))),
            &state.get().installs_seen,
        )
        .unwrap();
        state.update(|s| s.set_install(id)).unwrap();
        // A delayed result for the first request cannot displace the second.
        std::fs::write(
            &result,
            r#"{"result_id":"r1","request_id":"1111111111111111","outcome":"ok","version":"1.1.0"}"#,
        )
        .unwrap();
        record_startup_results(&state, Some(&result)).unwrap();
        assert_eq!(
            state.get().applied.install_now.as_deref(),
            Some("2222222222222222")
        );
        // The id it replaced is remembered: offered again, it is a replay.
        assert_eq!(state.get().installs_seen, ["1111111111111111"]);
        assert_eq!(
            replayed(
                Some(&offer("1.3.0", Some("1111111111111111"))),
                &state.get().installs_seen
            )
            .as_deref(),
            Some("1111111111111111")
        );
        assert_eq!(
            replayed(
                Some(&offer("1.3.0", Some("3333333333333333"))),
                &state.get().installs_seen
            ),
            None
        );
        assert_eq!(
            replayed(Some(&offer("1.3.0", None)), &state.get().installs_seen),
            None
        );
    }

    #[test]
    fn earlier_install_ids_are_remembered_up_to_a_bound() {
        let mut s = crate::state::State::default();
        for i in 0..12u32 {
            s.set_install(format!("{i:016x}"));
        }
        assert_eq!(s.applied.install_now.as_deref(), Some("000000000000000b"));
        assert_eq!(s.installs_seen.len(), crate::state::KEEP_INSTALL_IDS);
        assert_eq!(s.installs_seen[0], "000000000000000a");
        // Answering a replay makes it the applied one and remembers the one it replaced, once.
        s.set_install("000000000000000a".into());
        assert_eq!(s.installs_seen[0], "000000000000000b");
        assert!(!s.installs_seen.contains(&"000000000000000a".to_owned()));
        // Other request ids change nothing here.
        let mut applied = s.applied.clone();
        applied.flush_dns = Some("f".into());
        let seen = s.installs_seen.clone();
        s.set_applied(applied);
        assert_eq!(s.installs_seen, seen);
    }
}
