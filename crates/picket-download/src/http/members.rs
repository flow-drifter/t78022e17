//! One HTTP representation supplies the whole listing and all selected file outcomes.
use std::collections::{BTreeMap, BTreeSet};
use std::io;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{Config, Full, archive};
use crate::{
    ChangeTime, CheckError, CheckOutcome, Ctx, FileCheck, LastRun, Listing, ProviderCheck, StagedFile,
    ctx::stage_sync_in,
};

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

// Archive runs use the member digest as their version. Plain HTTP runs can use
// an opaque ETag as the version and keep the actual digest in file state.
fn content_hash(last: &LastRun) -> Option<&str> {
    if last.state.is_null() {
        Some(&last.version)
    } else {
        last.state["sha256"].as_str()
    }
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
                    .is_some_and(|(v, l)| Some(v.as_str()) == content_hash(l))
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
                                file: None,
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
    let format = cfg.archive;
    let limits = cfg.archive_limits.clone();
    let id = ctx.provider_id.clone();
    let cap = ctx.max_download;
    let cancel = ctx.cancel.child_token();
    let _guard = cancel.clone().drop_guard();
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(u64::from(limits.seconds));
    let seconds = limits.seconds;
    let (mut staged, names, multi) = tokio::task::spawn_blocking(move || -> anyhow::Result<_> {
        let check = || checkpoint(&cancel, deadline, seconds);
        extract(full.file, format, &limits, &needed, &id, cap, check)
    })
    .await
    .map_err(anyhow::Error::from)??;
    let mut state = State {
        etag: full.etag,
        target_hash: Some(full.target_hash),
        multi,
        last_modified: full.last_modified.as_ref().map(|(s, _)| s.clone()),
        versions: BTreeMap::new(),
        missing: BTreeSet::new(),
    };
    let mut files = Vec::with_capacity(feeds.len());
    // A single download supplies every selected member. Split its actual cost
    // among the successful outcomes, accounting for any remainder exactly once.
    let count = u64::try_from(staged.len()).map_err(anyhow::Error::from)?.max(1);
    let share = transfer_bytes / count;
    let mut remainder = transfer_bytes % count;
    for f in feeds {
        let Some(file) = staged.remove(&f.file) else {
            state.missing.insert(f.file.clone());
            files.push((f.file.clone(), Err(CheckError::Missing)));
            continue;
        };
        let out = {
            let version = file.sha256().to_owned();
            state.versions.insert(f.file.clone(), version.clone());
            let bytes = share + u64::from(remainder > 0);
            remainder = remainder.saturating_sub(1);
            if f.last.as_ref().and_then(content_hash) == Some(&version) {
                Ok(CheckOutcome::Unchanged {
                    state: None,
                    observed: vec![],
                    file: Some(file),
                    bytes,
                    method: "full",
                })
            } else {
                let exact = full.last_modified.as_ref().map(|(_, t)| *t);
                let change_times = exact
                    .map(ChangeTime::Exact)
                    .or_else(|| ctx.last_ok.map(|lo| ChangeTime::Interval { lo, hi: ctx.now }))
                    .into_iter()
                    .collect();
                Ok(CheckOutcome::Changed {
                    version,
                    state: Value::Null,
                    file,
                    bytes,
                    method: "full",
                    updated_at: exact.unwrap_or(ctx.now),
                    change_times,
                })
            }
        };
        files.push((f.file.clone(), out));
    }
    Ok(ProviderCheck {
        state: serde_json::json!({"archive":state}),
        files,
        listing: multi.then_some(Listing {
            files: names,
            whole: true,
        }),
    })
}

fn checkpoint(
    cancel: &tokio_util::sync::CancellationToken,
    deadline: tokio::time::Instant,
    seconds: u32,
) -> io::Result<()> {
    if cancel.is_cancelled() {
        return Err(io::Error::other("archive check cancelled"));
    }
    if tokio::time::Instant::now() >= deadline {
        return Err(io::Error::other(archive::timed_out(seconds)));
    }
    Ok(())
}

type Extracted = (BTreeMap<String, StagedFile>, Vec<String>, bool);

fn extract(
    source: StagedFile,
    format: archive::Format,
    limits: &archive::Limits,
    needed: &BTreeSet<String>,
    id: &str,
    cap: u64,
    check: impl Fn() -> io::Result<()>,
) -> anyhow::Result<Extracted> {
    let staging = source
        .path()
        .parent()
        .ok_or_else(|| anyhow::anyhow!("missing staging directory"))?;
    let mut staged = BTreeMap::new();
    let mut names = Vec::new();
    let file = std::io::BufReader::new(std::fs::File::open(source.path())?);
    let multi = archive::read(file, format, limits, &check, |name, reader| {
        names.push(name.to_owned());
        if needed.contains(name) {
            let mut out = stage_sync_in(staging, id, cap)?;
            let mut buf = [0; 32768];
            loop {
                let n = reader.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                out.write(&buf[..n])?;
            }
            staged.insert(name.to_owned(), out.finish()?);
        }
        Ok(())
    })?;
    check()?;
    Ok((staged, names, multi))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cancellation_drops_finished_and_partial_members() {
        let dir = tempfile::tempdir().unwrap();
        let cap = 1 << 20;
        let mut source = stage_sync_in(dir.path(), "source", cap).unwrap();
        source
            .write(&archive::tests::tar(&[
                (b"first", 0, b"one"),
                (b"next", 0, &[b'x'; 4096]),
            ]))
            .unwrap();
        let cancel = tokio_util::sync::CancellationToken::new();
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(60);
        let needed = BTreeSet::from(["first".to_owned(), "next".to_owned()]);
        let result = extract(
            source.finish().unwrap(),
            archive::Format::Tar,
            &archive::Limits::default(),
            &needed,
            "member",
            cap,
            || {
                // The source, a finished first member and the second open writer coexist.
                if std::fs::read_dir(dir.path())?.count() == 3 {
                    cancel.cancel();
                }
                checkpoint(&cancel, deadline, 60)
            },
        );
        assert!(format!("{:#}", result.unwrap_err()).contains("archive check cancelled"));
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }
}
