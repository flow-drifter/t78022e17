//! Mirror the local update files from `picket_api::update` without linking the full API.
//! `tests::mirror` checks that both sides write and read the same JSON.

use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

/// `<data_dir>/releases/pending.json`, written by the unprivileged edge. Untrusted.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Pending {
    /// Fresh for each local handoff, including automatic ones with no install_now ID.
    pub transfer_id: u64,
    pub version: String,
    pub blake3: String,
    pub manifest: String,
    pub minisig: String,
    /// The `install_now` id the edge acts on, or `None`.
    pub request_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub downgrade_from: Option<String>,
}

/// `ok` or `failed`, as in `picket_api::session::Outcome`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Outcome {
    #[default]
    Ok,
    Failed,
}

/// One updater outcome in `bin/update-result.json`, written by the updater (`root:picket`, 0640).
///
/// `at` is kept as the RFC 3339 string (microseconds, `Z`) that `picket_api::time::micros`
/// writes and reads.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct UpdateResult {
    pub result_id: String,
    pub request_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transfer_id: Option<u64>,
    pub outcome: Outcome,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stage: Option<String>,
    pub version: String,
    pub at: String,
}

/// The edge service's diagnostics relay socket (`picket_api::diag_relay::DEFAULT_SOCKET`).
pub const DIAG_SOCKET: &str = "/run/picket/diag.sock";
/// The longest datagram it reads (`picket_api::diag_relay::MAX_DATAGRAM`).
pub const MAX_DIAG_DATAGRAM: usize = 16 << 10;
/// Mode bits it refuses on `<ssd_dir>/logs` (`picket_api::diag_relay::LOOSE_BITS`).
pub const DIAG_LOOSE_BITS: u32 = 0o027;

/// Update failure stages (`picket_api::update::stage`).
pub mod stage {
    pub const STAGE: &str = "stage";
    pub const VERIFY: &str = "verify";
    pub const UNITS: &str = "units";
    pub const READINESS: &str = "readiness";
    pub const ROLLBACK: &str = "rollback";
    pub const INTERRUPTED: &str = "interrupted";
    pub const SUPERSEDED: &str = "superseded";
    pub const PENDING: &str = "pending";
}

/// No durable handoff took place. The same request may try again.
pub fn retryable(stage: Option<&str>) -> bool {
    stage == Some(stage::STAGE)
}

/// Block repeated attempts after rollback, repeated interruption or failed manifest authentication.
/// Transport and storage failures can succeed on a later attempt.
pub fn blocks_reinstall(outcome: Outcome, stage: Option<&str>, version: &str) -> bool {
    outcome == Outcome::Failed
        && matches!(
            stage,
            Some(stage::READINESS | stage::UNITS | stage::ROLLBACK | stage::VERIFY | stage::INTERRUPTED)
        )
        && is_release_version(version)
}

/// Output of `picket-edge-update units`: `{"format": 1, "units": {"<file name>": "<text>"}}`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct UnitsOutput {
    pub format: u32,
    pub units: BTreeMap<String, String>,
}

/// The only `units` format this updater knows (edge-unifi.md §2).
pub const UNITS_FORMAT: u32 = 1;

pub use picket_release::is_release_version;

/// Compares two release versions numerically; `None` if either is malformed (or a part
/// overflows `u64`).
pub fn compare_versions(a: &str, b: &str) -> Option<std::cmp::Ordering> {
    fn parse(v: &str) -> Option<[u64; 3]> {
        if !is_release_version(v) {
            return None;
        }
        let mut out = [0u64; 3];
        for (slot, p) in out.iter_mut().zip(v.split('.')) {
            *slot = p.parse().ok()?;
        }
        Some(out)
    }
    Some(parse(a)?.cmp(&parse(b)?))
}

/// Formats a wall-clock time as RFC 3339 UTC with microseconds and a `Z` suffix, as
/// `picket_api::time::format_micros` does (api.md §5). Times before 1970 clamp to the epoch.
pub fn format_rfc3339_micros(t: SystemTime) -> String {
    let d = t.duration_since(UNIX_EPOCH).unwrap_or_default();
    let secs = d.as_secs();
    let micros = d.subsec_micros();
    let days = secs / 86_400;
    let rem = secs % 86_400;
    let (y, m, day) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{day:02}T{:02}:{:02}:{:02}.{micros:06}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

/// Days since 1970-01-01 to (year, month, day), proleptic Gregorian (H. Hinnant's algorithm,
/// for non-negative day counts).
fn civil_from_days(days: u64) -> (u64, u64, u64) {
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + u64::from(m <= 2);
    (y, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn versions() {
        assert!(is_release_version("1.4.0"));
        assert!(is_release_version("10.0.123"));
        assert!(!is_release_version("1.4"));
        assert!(!is_release_version("1.4.0.1"));
        assert!(!is_release_version("1.4.0-rc1"));
        assert!(!is_release_version("../1.2.3"));
        assert!(!is_release_version("1..3"));
        assert!(!is_release_version(""));
        assert!(!is_release_version("1.2.3\n"));
        assert_eq!(
            compare_versions("1.10.0", "1.9.9"),
            Some(std::cmp::Ordering::Greater)
        );
        assert_eq!(
            compare_versions("1.2.3", "1.2.3"),
            Some(std::cmp::Ordering::Equal)
        );
        assert_eq!(compare_versions("1.2", "1.2.3"), None);
        assert_eq!(compare_versions("99999999999999999999.0.0", "1.0.0"), None);
    }

    #[test]
    fn rfc3339() {
        assert_eq!(format_rfc3339_micros(UNIX_EPOCH), "1970-01-01T00:00:00.000000Z");
        let t = UNIX_EPOCH + Duration::new(1_763_034_121, 123_456_789);
        assert_eq!(format_rfc3339_micros(t), "2025-11-13T11:42:01.123456Z");
        // A leap day and the end of a century year.
        let t = UNIX_EPOCH + Duration::from_secs(951_782_400);
        assert_eq!(format_rfc3339_micros(t), "2000-02-29T00:00:00.000000Z");
        let t = UNIX_EPOCH + Duration::from_secs(4_102_444_799);
        assert_eq!(format_rfc3339_micros(t), "2099-12-31T23:59:59.000000Z");
    }

    /// The mirrored types serialise exactly as picket-api's and read each other's output.
    mod mirror {
        use super::super::*;
        use picket_api::update as api;

        fn at() -> (String, picket_api::time::Timestamp) {
            let t = UNIX_EPOCH + std::time::Duration::new(1_763_034_121, 123_456_000);
            let s = format_rfc3339_micros(t);
            let ts = picket_api::time::Timestamp::new(1_763_034_121, 123_456_000).expect("valid timestamp");
            assert_eq!(picket_api::time::format_micros(&ts), s);
            (s, ts)
        }

        #[test]
        fn diag_relay_matches_picket_api() {
            assert_eq!(DIAG_SOCKET, picket_api::diag_relay::DEFAULT_SOCKET);
            assert_eq!(MAX_DIAG_DATAGRAM, picket_api::diag_relay::MAX_DATAGRAM);
            assert_eq!(DIAG_LOOSE_BITS, picket_api::diag_relay::LOOSE_BITS);
        }

        /// The release-name checks agree with picket-api's, which picket-edge uses on the same
        /// files and signatures.
        #[test]
        fn release_names_match_picket_api() {
            for v in [
                "1.4.0",
                "10.0.123",
                "1.4",
                "1.4.0.1",
                "1.4.0-rc1",
                "../1.2.3",
                "1..3",
                "",
                "1.2.3\n",
                "99999999999999999999.0.0",
                " 1.2.3",
                "1.2.3 ",
            ] {
                assert_eq!(is_release_version(v), api::is_release_version(v), "{v:?}");
                for w in ["1.2.3", "1.10.0", "1.9.9", "1.2"] {
                    assert_eq!(
                        compare_versions(v, w),
                        api::compare_versions(v, w),
                        "{v:?} vs {w:?}"
                    );
                }
            }
        }

        /// The hand-written formatter writes what picket-api's does, leap days and the far
        /// future (the latest instant jiff holds, 9999-12-30T22:00:00.999999999Z) included.
        #[test]
        fn timestamps_match_picket_api() {
            for (secs, nanos) in [
                (0i64, 0u32),
                (951_782_400, 999_999_000),
                (1_709_208_000, 0),
                (1_763_634_121, 123_456_789),
                (4_102_444_800, 1_000),
                (253_402_207_200, 999_999_999),
            ] {
                let st = UNIX_EPOCH + std::time::Duration::new(u64::try_from(secs).unwrap(), nanos);
                let ts = picket_api::time::Timestamp::new(secs, i32::try_from(nanos).unwrap()).unwrap();
                assert_eq!(
                    format_rfc3339_micros(st),
                    picket_api::time::format_micros(&ts),
                    "{secs}.{nanos}"
                );
            }
        }

        #[test]
        fn pending() {
            for (version, request_id, rollback) in [
                ("1.5.0", Some("req-1"), true),
                ("1.5.0", None, false),
                ("", Some(""), false),
            ] {
                let ours = Pending {
                    transfer_id: u64::MAX,
                    version: version.into(),
                    request_id: request_id.map(Into::into),
                    blake3: "aa".repeat(32),
                    manifest: "{}".into(),
                    minisig: "sig".into(),
                    downgrade_from: rollback.then(|| "1.6.0".into()),
                };
                let theirs = api::Pending {
                    transfer_id: u64::MAX,
                    version: version.into(),
                    request_id: request_id.map(Into::into),
                    blake3: "aa".repeat(32),
                    manifest: "{}".into(),
                    minisig: "sig".into(),
                    downgrade_from: rollback.then(|| "1.6.0".into()),
                };
                let a = serde_json::to_string(&ours).unwrap();
                let b = serde_json::to_string(&theirs).unwrap();
                assert_eq!(a, b);
                let back: Pending = serde_json::from_str(&b).unwrap();
                assert_eq!(back, ours);
            }
            // Defaults for missing fields, unknown fields ignored, on both sides.
            let ours: Pending = serde_json::from_str(r#"{"future": 1}"#).unwrap();
            let theirs: api::Pending = serde_json::from_str(r#"{"future": 1}"#).unwrap();
            assert_eq!(
                serde_json::to_string(&ours).unwrap(),
                serde_json::to_string(&theirs).unwrap()
            );
        }

        #[test]
        fn update_result() {
            let (s, ts) = at();
            for (outcome, stage, transfer_id) in [
                (Outcome::Ok, None, Some(42)),
                (Outcome::Failed, Some(stage::ROLLBACK), None),
            ] {
                let ours = UpdateResult {
                    result_id: "00f1e2d3c4b5a697".into(),
                    request_id: Some("req-7".into()),
                    transfer_id,
                    outcome,
                    stage: stage.map(Into::into),
                    version: "1.5.0".into(),
                    at: s.clone(),
                };
                let theirs = api::UpdateResult {
                    result_id: "00f1e2d3c4b5a697".into(),
                    request_id: Some("req-7".into()),
                    transfer_id,
                    outcome: match outcome {
                        Outcome::Ok => picket_api::session::Outcome::Ok,
                        Outcome::Failed => picket_api::session::Outcome::Failed,
                    },
                    stage: stage.map(Into::into),
                    version: "1.5.0".into(),
                    at: ts,
                };
                let a = serde_json::to_string(&ours).unwrap();
                let b = serde_json::to_string(&theirs).unwrap();
                assert_eq!(a, b);
                let back: api::UpdateResult = serde_json::from_str(&a).unwrap();
                assert_eq!(back, theirs);
                let back: UpdateResult = serde_json::from_str(&b).unwrap();
                assert_eq!(back, ours);
            }
            for st in [
                None,
                Some(stage::STAGE),
                Some(stage::VERIFY),
                Some(stage::UNITS),
                Some(stage::READINESS),
                Some(stage::ROLLBACK),
                Some(stage::INTERRUPTED),
                Some(stage::SUPERSEDED),
                Some(stage::PENDING),
            ] {
                for (o, ao) in [
                    (Outcome::Ok, picket_api::session::Outcome::Ok),
                    (Outcome::Failed, picket_api::session::Outcome::Failed),
                ] {
                    for v in ["1.5.0", "", "bad"] {
                        assert_eq!(blocks_reinstall(o, st, v), api::blocks_reinstall(ao, st, v));
                    }
                }
            }
        }

        #[test]
        fn units_output_and_helpers() {
            let mut ours = UnitsOutput {
                format: UNITS_FORMAT,
                ..Default::default()
            };
            ours.units.insert("picket-edge.service".into(), "[Unit]\n".into());
            let mut theirs = api::UnitsOutput {
                format: api::UNITS_FORMAT,
                ..Default::default()
            };
            theirs
                .units
                .insert("picket-edge.service".into(), "[Unit]\n".into());
            assert_eq!(
                serde_json::to_string(&ours).unwrap(),
                serde_json::to_string(&theirs).unwrap()
            );
            assert_eq!(UNITS_FORMAT, api::UNITS_FORMAT);
            for (a, b) in [
                (stage::STAGE, api::stage::STAGE),
                (stage::VERIFY, api::stage::VERIFY),
                (stage::UNITS, api::stage::UNITS),
                (stage::READINESS, api::stage::READINESS),
                (stage::ROLLBACK, api::stage::ROLLBACK),
                (stage::INTERRUPTED, api::stage::INTERRUPTED),
                (stage::SUPERSEDED, api::stage::SUPERSEDED),
                (stage::PENDING, api::stage::PENDING),
            ] {
                assert_eq!(a, b);
                assert_eq!(retryable(Some(a)), api::retryable(Some(b)));
            }
            for v in ["1.4.0", "1.4", "../1.2.3", "1.2.3.4", "01.2.3", ""] {
                assert_eq!(is_release_version(v), api::is_release_version(v), "{v}");
            }
            for (a, b) in [
                ("1.10.0", "1.9.9"),
                ("1.0.0", "1.0.0"),
                ("0.9.1", "1.0.0"),
                ("x", "1.0.0"),
            ] {
                assert_eq!(compare_versions(a, b), api::compare_versions(a, b));
            }
        }
    }
}
