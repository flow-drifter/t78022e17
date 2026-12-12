//! Upgrade a stopped instance in place. A normal backup deliberately drops log
//! positions and progress. Keep the actual database files (including WALs) and
//! everything they refer to until the new release has reached both listeners.

use std::{fs, path::Path};

use anyhow::{Context, Result, ensure};

use super::{AtStart, Operation, Phase};
use crate::{error::ExitError, instance, util::fsync_dir};

/// Called with the directory locked and all databases still closed.
pub(crate) fn prepare(dir: &Path) -> Result<AtStart, ExitError> {
    // Check under the lock before even recovery cleanup can change a refused instance.
    instance::require_marker(dir)?;
    let mut at = super::at_start(dir)?;
    let marker = instance::require_marker(dir)?;
    let target = picket_api::release_version();
    if marker.confirmed_release == target || at.unconfirmed.is_some() {
        return Ok(at);
    }
    if at.validate.is_some() {
        return Err(ExitError::config(
            "finish the pending recovery with the previous release first",
        ));
    }
    crate::db::schema::check_core_using(dir, &[])?;
    at.unconfirmed = Some(
        begin(dir, target)
            .map_err(|e| ExitError::config(format!("cannot prepare the upgrade to {target}: {e:#}")))?,
    );
    Ok(at)
}

fn begin(dir: &Path, target: &str) -> Result<String> {
    let mut state = super::read_state(dir)?;
    if let Some(last) = state.latest()
        && last.phase == Phase::Failed
        && last.upgrade_to.as_deref() == Some(target)
    {
        anyhow::bail!(
            "the previous start of {target} failed and its changes were rolled back. Start the previous release or deploy a corrected release"
        );
    }
    let mut op = Operation::new(super::new_id(), "upgrade", 0);
    let prev = super::previous_dir(dir, &op.id);
    super::install::durable_dir(dir, &prev)?;
    // An interruption before write_state leaves only an orphan for at_start to
    // reclaim. Once recorded, the ordinary recovery rollback owns this snapshot.
    for name in super::install::ITEMS.iter().copied().chain([instance::MARKER]) {
        let from = dir.join(name);
        if super::exists(&from)? {
            snapshot(&from, &prev.join(name), name == crate::blobs::BLOBS_DIR)
                .with_context(|| format!("preserve {name}"))?;
        }
    }
    fsync_dir(&prev)?;
    let id = op.id.clone();
    op.upgrade_to = Some(target.into());
    op.installed_at = Some(crate::clock::host_now_ts());
    op.set(Phase::Starting);
    state.current = Some(op);
    super::write_state(dir, &state)?;
    Ok(id)
}

/// Only the content-addressed blob store is shared. Deleting a live blob
/// cannot remove the parked link. Mutable files get independent copies.
fn snapshot(from: &Path, to: &Path, immutable: bool) -> Result<()> {
    let meta = fs::symlink_metadata(from)?;
    if meta.is_dir() {
        fs::create_dir(to)?;
        for entry in fs::read_dir(from)? {
            let entry = entry?;
            snapshot(&entry.path(), &to.join(entry.file_name()), immutable)?;
        }
        fs::set_permissions(to, meta.permissions())?;
        fsync_dir(to)?;
    } else {
        ensure!(meta.is_file(), "unsupported file type at {}", from.display());
        if immutable {
            fs::hard_link(from, to)?;
        } else {
            // Prefer a copy-on-write clone for large log partitions. On filesystems
            // without reflinks, reserve space for the journal and rollback.
            let copy = fs::File::create_new(to)?;
            if rustix::fs::ioctl_ficlone(&copy, fs::File::open(from)?).is_err() {
                ensure!(
                    super::has_room(to, meta.len(), super::DISK_MARGIN_FLOOR),
                    "insufficient disk space"
                );
                fs::copy(from, to)?;
            } else {
                copy.set_permissions(meta.permissions())?;
            }
            copy.sync_all()?;
        }
    }
    Ok(())
}

/// Write the marker before completing the journal. A stop between those writes
/// rolls back both the marker and the rest of the data on the next start.
pub(super) fn confirm(dir: &Path) -> Result<()> {
    let mut marker = instance::read_marker(dir)?.context("missing instance marker at confirmation")?;
    if marker.confirmed_release != picket_api::release_version() {
        marker.confirmed_release = picket_api::release_version().into();
        crate::util::write_atomic(
            &dir.join(instance::MARKER),
            &serde_json::to_vec_pretty(&marker)?,
            0o640,
        )?;
    }
    Ok(())
}
