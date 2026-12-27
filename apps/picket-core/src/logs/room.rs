//! The free space core keeps for itself. A device can make logs faster than their retention removes
//! them, and core can't save or start on a full disk. So while the disk holding the data directory or
//! the one holding the logs has less than [`RESERVE`] free, core refuses log batches (the edges keep
//! them and send them again), and the checks of the logs it has and retro-match rest. Logs core took stay until their retention ends;
//! deleting and reading go on, and so does all of it once there is room again.

use std::io::ErrorKind;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use crate::state::AppState;

/// A policy choice: room for the batches and steps already under way, and for core's other writes.
pub const RESERVE: u64 = crate::recovery::DISK_MARGIN;

/// The space of one of the disks core writes logs to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Disk {
    pub dir: PathBuf,
    pub free: u64,
    pub total: u64,
}

impl Disk {
    /// Whether it has less free than `needed` and the reserve. One that tells no size isn't judged.
    pub fn lacks(&self, needed: u64) -> bool {
        self.total > 0 && self.free < RESERVE.saturating_add(needed)
    }
}

/// The disk of the data directory, and that of the logs in it, which can be another.
pub async fn disks(state: &AppState) -> anyhow::Result<Vec<Disk>> {
    let dirs = [
        state.data_dir.clone(),
        state.logs.writer().store().dir().to_path_buf(),
    ];
    let space = state.disk_space;
    tokio::task::spawn_blocking(move || {
        let mut out = Vec::new();
        for dir in dirs {
            // The first batch makes the directory of the logs.
            if matches!(dir.metadata(), Err(e) if e.kind() == ErrorKind::NotFound) {
                continue;
            }
            let (free, total) = space(&dir)?;
            out.push(Disk { dir, free, total });
        }
        Ok(out)
    })
    .await?
}

/// Whether the work on stored logs, which stores more, rests now.
pub(super) async fn rests(state: &AppState) -> anyhow::Result<bool> {
    Ok(paused(state).await?.is_some())
}

/// Why core takes no logs now, if it doesn't: an error too, as the batch it meets is refused.
pub(super) async fn paused(state: &AppState) -> anyhow::Result<Option<String>> {
    // The time of the look, not of its answer.
    let now = state.clock.instant();
    let why = lacking(state, 0).await;
    if !matches!(why, Ok(None)) {
        state.logs_rested.store(Some(Arc::new(now)));
    }
    why
}

/// Core refused logs now for another reason that passes ([`may_miss`]).
pub(super) fn note_missing(state: &AppState) {
    state.logs_rested.store(Some(Arc::new(state.clock.instant())));
}

/// Whether records of the last `window` may be missing, as core takes no logs or took none at some time in
/// it: having none of something then doesn't show that it ended. A restart forgets a pause that is over.
pub(crate) async fn may_miss(state: &AppState, window: Duration) -> bool {
    // Where the space can't be told, nor can this.
    rests(state).await.unwrap_or(true)
        || state
            .logs_rested
            .load()
            .as_deref()
            .is_some_and(|at| state.clock.instant().saturating_duration_since(*at) < window)
}

/// Why core must not write `needed` bytes more of logs, or of what it derives from them, now. The disk
/// of the data directory needs a quarter: SQLite's sorting, a copy of the values without the index.
pub(super) async fn lacking(state: &AppState, needed: u64) -> anyhow::Result<Option<String>> {
    let needs = |d: &Disk| {
        if d.dir == state.data_dir {
            needed / 4
        } else {
            needed
        }
    };
    let disk = disks(state).await?.into_iter().find(|d| d.lacks(needs(d)));
    Ok(disk.map(|d| {
        let mib = |bytes: u64| bytes >> 20;
        format!(
            "{} MiB free on the disk holding {}, {} MiB needed: free some or enlarge it",
            mib(d.free),
            d.dir.display(),
            mib(RESERVE.saturating_add(needs(&d))),
        )
    }))
}
