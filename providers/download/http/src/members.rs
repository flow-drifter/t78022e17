//! One HTTP representation supplies the whole listing and all selected file outcomes.
use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{Config, Full, archive};
use picket_provider_sdk::download::{CheckError, CheckOutcome, Ctx, FileCheck, Listing, ProviderCheck};

#[derive(Serialize, Deserialize)]
pub(super) struct State {
    pub etag: Option<String>,
    pub target_hash: Option<String>,
    #[serde(default)]
    pub multi: bool,
    pub last_modified: Option<String>,
    // A validator covers only the selections whose content reached feed_state.
    versions: BTreeMap<String, String>,
    #[serde(default)]
    missing: BTreeSet<String>,
}

impl State {
    pub fn parse(state: &Value) -> Option<Self> {
        serde_json::from_value(state.get("archive")?.clone()).ok()
    }

    pub fn matches(&self, feeds: &[FileCheck]) -> bool {
        feeds.iter().all(|f| {
            self.missing.contains(&f.file)
                || self
                    .versions
                    .get(&f.file)
                    .zip(f.last.as_ref())
                    .is_some_and(|(v, l)| Some(v.as_str()) == archive::content_hash(l))
        })
    }

    pub fn unchanged(&self, feeds: &[FileCheck]) -> ProviderCheck {
        ProviderCheck {
            state: serde_json::json!({"archive": self}),
            listing: None,
            files: feeds
                .iter()
                .map(|f| {
                    (
                        f.file.clone(),
                        if self.missing.contains(&f.file) {
                            Err(CheckError::Missing)
                        } else {
                            Ok(CheckOutcome::Unchanged {
                                state: None,
                                observed: vec![],
                                bytes: 0,
                                method: "conditional",
                            })
                        },
                    )
                })
                .collect(),
        }
    }
}

pub(super) async fn check(
    ctx: &Ctx,
    cfg: &Config,
    full: Full,
    feeds: &[FileCheck],
) -> Result<ProviderCheck, CheckError> {
    let needed: BTreeSet<_> = feeds.iter().map(|f| f.file.clone()).collect();
    let transfer_bytes = full.file.size();
    let extracted = archive::extract_staged(ctx, full.file, cfg.archive, &cfg.archive_limits, needed).await?;
    let exact = full.last_modified.as_ref().map(|(_, t)| *t);
    let outcomes = archive::build_outcomes(ctx, transfer_bytes, exact, extracted.staged, feeds)?;
    let state = State {
        etag: full.etag,
        target_hash: Some(full.target_hash),
        multi: extracted.multi,
        last_modified: full.last_modified.as_ref().map(|(s, _)| s.clone()),
        versions: outcomes.versions,
        missing: outcomes.missing,
    };
    Ok(ProviderCheck {
        state: serde_json::json!({"archive": state}),
        files: outcomes.files,
        listing: extracted.multi.then_some(Listing {
            files: extracted.names,
            whole: true,
            adds: false,
        }),
    })
}
