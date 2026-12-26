//! `bin/update-result.json`, the updater's results, which the edge imports:
//! `{result_id, request_id, transfer_id?, outcome, stage?, version, at, previous?}`,
//! `root:picket` 0640, written atomically under the install directory, never under `data_dir`.
//!
//! Earlier outcomes are retained in `previous` (oldest first, bounded to [`MAX_PREVIOUS_RESULTS`])
//! so a later request completing before the edge finishes importing cannot hide an earlier
//! rollback or verification failure.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};

use crate::api::{UpdateResult, blocks_reinstall};
use crate::fsx::{Dir, ReadError};
use crate::system::System;

pub const NAME: &str = "update-result.json";
const MAX: u64 = 64 * 1024;
/// Maximum number of earlier results retained alongside `latest` in `bin/update-result.json`.
pub const MAX_PREVIOUS_RESULTS: usize = 15;

/// `bin/update-result.json`, written atomically by the updater (`root:picket`, 0640).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ResultFile {
    #[serde(flatten)]
    pub latest: UpdateResult,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub previous: Vec<UpdateResult>,
}

/// Every readable result in `bin/update-result.json`, in chronological order (oldest first). None if
/// the file is missing or damaged; a failed read is an error, as the results may still be there.
pub fn read_all(bin: &Dir) -> std::io::Result<Vec<UpdateResult>> {
    let bytes = match bin.read_bounded(NAME, MAX, false) {
        Ok(bytes) => bytes,
        Err(ReadError::Io(e)) => return Err(e),
        Err(_) => return Ok(Vec::new()),
    };
    let Some(file) = parse_file(&bytes) else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for r in file.previous.into_iter().chain(std::iter::once(file.latest)) {
        if !r.result_id.is_empty() && seen.insert(r.result_id.clone()) {
            out.push(r);
        }
    }
    Ok(out)
}

/// Parses the latest result from a result file. Public for the fuzz target.
pub fn parse(bytes: &[u8]) -> Option<UpdateResult> {
    serde_json::from_slice(bytes).ok()
}

/// Parses the full result file (latest + previous). Public for the fuzz target.
pub fn parse_file(bytes: &[u8]) -> Option<ResultFile> {
    let mut file: ResultFile = serde_json::from_slice(bytes).ok()?;
    if file.previous.len() > MAX_PREVIOUS_RESULTS {
        let keep_from = file.previous.len() - MAX_PREVIOUS_RESULTS;
        file.previous.drain(..keep_from);
    }
    Some(file)
}

/// Appends `latest` to `prior` (oldest first), keeping at most [`MAX_PREVIOUS_RESULTS`] earlier
/// results. When trimming, non-blocking results are evicted before blocking failures (rollback,
/// readiness, units, verify) so retryable churn cannot displace a release block before import.
pub fn append(prior: Vec<UpdateResult>, latest: UpdateResult) -> ResultFile {
    let mut previous = Vec::with_capacity(prior.len());
    let mut seen = HashSet::new();
    seen.insert(latest.result_id.clone());
    for r in prior {
        if !r.result_id.is_empty() && seen.insert(r.result_id.clone()) {
            previous.push(r);
        }
    }
    let is_blocking = |r: &UpdateResult| blocks_reinstall(r.outcome, r.stage.as_deref(), &r.version);
    while previous.len() > MAX_PREVIOUS_RESULTS {
        let victim = previous
            .iter()
            .position(|r| !is_blocking(r))
            .or_else(|| {
                // Every retained entry is blocking: prefer dropping the oldest duplicate version.
                previous.iter().enumerate().position(|(i, r)| {
                    previous[i + 1..].iter().any(|later| later.version == r.version)
                        || (is_blocking(&latest) && latest.version == r.version)
                })
            })
            .unwrap_or(0);
        previous.remove(victim);
    }
    ResultFile { latest, previous }
}

/// Writes the result file: tmp -> fsync -> rename, `root:<picket gid>`, 0640.
pub fn write_file(bin: &Dir, sys: &dyn System, file: &ResultFile, gid: u32) -> std::io::Result<()> {
    let mut bytes = serde_json::to_vec(file).map_err(std::io::Error::other)?;
    bytes.push(b'\n');
    bin.write_atomic(sys, NAME, &bytes, 0o640, (0, gid))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::{Outcome, stage};

    fn item(id: &str, outcome: Outcome, st: Option<&str>, version: &str) -> UpdateResult {
        UpdateResult {
            result_id: id.into(),
            request_id: None,
            transfer_id: None,
            outcome,
            stage: st.map(Into::into),
            version: version.into(),
            at: "2026-12-18T12:00:00.000000Z".into(),
        }
    }

    #[test]
    fn append_bounds_history_and_preserves_blocking_failures_across_retryable_churn() {
        let rollback = item("r-rollback", Outcome::Failed, Some(stage::ROLLBACK), "1.5.0");
        let mut history = vec![rollback.clone()];
        for i in 0..(MAX_PREVIOUS_RESULTS + 10) {
            let next = item(&format!("s-{i}"), Outcome::Failed, Some(stage::STAGE), "1.6.0");
            let file = append(history, next);
            assert!(file.previous.len() <= MAX_PREVIOUS_RESULTS);
            history = file.previous;
            history.push(file.latest);
        }
        assert_eq!(history.len(), MAX_PREVIOUS_RESULTS + 1);
        assert_eq!(history[0], rollback, "blocking rollback survives retryable churn");
    }

    #[test]
    fn append_deduplicates_and_roundtrips_json() {
        let r1 = item("r1", Outcome::Failed, Some(stage::VERIFY), "1.5.0");
        let r2 = item("r2", Outcome::Failed, Some(stage::STAGE), "1.5.0");
        let file = append(vec![r1.clone(), r1.clone(), r2.clone()], r2.clone());
        assert_eq!(file.previous, vec![r1]);
        assert_eq!(file.latest, r2);
        let bytes = serde_json::to_vec(&file).unwrap();
        assert_eq!(parse_file(&bytes), Some(file));
        assert_eq!(parse(&bytes), Some(r2));
    }
}
