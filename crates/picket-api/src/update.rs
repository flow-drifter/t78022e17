//! Files exchanged between picket-edge and picket-edge-update (edge.md §14, edge-unifi.md §2).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::session::Outcome;
use crate::time::Timestamp;

/// `<data_dir>/releases/pending.json`, written by the unprivileged edge.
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

/// One updater outcome in `bin/update-result.json` (`root:picket`, 0640).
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
    #[serde(with = "crate::time::micros")]
    pub at: Timestamp,
}

/// Update failure stages.
pub mod stage {
    /// The host couldn't stage the release (no space, an I/O error, the files not there): about
    /// this host, not the release, so the same release may be handed over again.
    pub const STAGE: &str = "stage";
    /// The staged release fails its size, signature or trusted-comment check.
    pub const VERIFY: &str = "verify";
    pub const UNITS: &str = "units";
    pub const READINESS: &str = "readiness";
    pub const ROLLBACK: &str = "rollback";
    /// The release was cut off after the switch in two attempts (see `blocks_reinstall`).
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

pub const UNITS_FORMAT: u32 = 1;

pub use picket_helper_api::is_release_version;

/// Compares two release versions numerically; `None` if either is malformed.
pub fn compare_versions(a: &str, b: &str) -> Option<std::cmp::Ordering> {
    if !is_release_version(a) || !is_release_version(b) {
        return None;
    }
    let pa: Vec<u64> = a.split('.').filter_map(|p| p.parse().ok()).collect();
    let pb: Vec<u64> = b.split('.').filter_map(|p| p.parse().ok()).collect();
    if pa.len() != 3 || pb.len() != 3 {
        return None;
    }
    Some(pa.cmp(&pb))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions() {
        assert!(is_release_version("1.4.0"));
        assert!(!is_release_version("1.4"));
        assert!(!is_release_version("1.4.0-rc1"));
        assert!(!is_release_version("../1.2.3"));
        assert_eq!(
            compare_versions("1.10.0", "1.9.9"),
            Some(std::cmp::Ordering::Greater)
        );
    }
}
