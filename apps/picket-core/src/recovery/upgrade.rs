//! Upgrade a stopped instance in place. A normal backup deliberately drops log
//! positions and progress. Keep the actual database files (including WALs) and
//! everything they refer to until both listeners and the database writer are ready.

use std::{fs, path::Path};

use anyhow::{Context, Result, ensure};

use super::{AtStart, Operation, Phase};
use crate::{error::ExitError, instance, util::fsync_dir};

/// Called with the directory locked and all databases still closed.
pub(crate) fn prepare(dir: &Path) -> Result<AtStart, ExitError> {
    let mut at = super::at_start(dir)?;
    prepare_release(dir, &mut at).map_err(|e| super::start_failed(dir, &at, e))?;
    Ok(at)
}

fn prepare_release(dir: &Path, at: &mut AtStart) -> Result<(), ExitError> {
    let marker = instance::require_marker(dir)?;
    let target = picket_api::release_version();
    if marker.confirmed_release == target || at.unconfirmed.is_some() {
        return Ok(());
    }
    crate::db::schema::check_core_using(dir, &[])?;
    at.unconfirmed = Some(begin(dir, target).map_err(|e| {
        // The next start tries again after a failed read or write, or once there is room.
        let code = e.downcast_ref::<ExitError>().map_or(1, |e| e.code);
        ExitError::new(code, format!("cannot prepare the upgrade to {target}: {e:#}"))
    })?);
    Ok(())
}

fn begin(dir: &Path, target: &str) -> Result<String> {
    let mut state = super::read_state(dir)?;
    let mut op = Operation::new(super::new_id(), "upgrade", Phase::Starting, 0);
    let prev = super::previous_dir(dir, &op.id);
    super::install::durable_dir(dir, &prev)?;
    // An interruption before write_state leaves only an orphan for at_start to
    // reclaim. Once recorded, the ordinary recovery rollback owns this snapshot.
    let mut items = Vec::new();
    for name in super::install::ITEMS.iter().copied().chain([instance::MARKER]) {
        if super::exists(&dir.join(name))? {
            items.push(name);
        }
    }
    let mut need = 0;
    for name in items.iter().filter(|n| **n != crate::blobs::BLOBS_DIR) {
        need += bytes(&dir.join(name))?;
    }
    for name in items {
        let need = (name != crate::blobs::BLOBS_DIR).then_some(&mut need);
        snapshot(&dir.join(name), &prev.join(name), need).with_context(|| format!("preserve {name}"))?;
    }
    fsync_dir(&prev)?;
    let id = op.id.clone();
    op.upgrade_to = Some(target.into());
    op.installed_at = Some(crate::clock::host_now_ts());
    op.set(Phase::Starting);
    state.current = Some(op);
    super::write_state(dir, &state).inspect_err(|_| {
        // The record can be in place though the write failed at its end. The next start would take
        // the upgrade for one that ran and failed, and block the release.
        state.current = None;
        if let Err(e) = super::write_state(dir, &state) {
            tracing::warn!(error = %format!("{e:#}"), "cannot take back the record of the upgrade");
        }
    })?;
    Ok(id)
}

/// The length of the files at `path`.
fn bytes(path: &Path) -> Result<u64> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_dir() {
        return Ok(meta.len());
    }
    let mut sum = 0;
    for entry in fs::read_dir(path)? {
        sum += bytes(&entry?.path())?;
    }
    Ok(sum)
}

/// Only the content-addressed blob store is shared. Deleting a live blob
/// cannot remove the parked link. Mutable files get independent copies:
/// `need` is the room for all of them, 0 once it was found, and `None` for blobs.
fn snapshot(from: &Path, to: &Path, mut need: Option<&mut u64>) -> Result<()> {
    let meta = fs::symlink_metadata(from)?;
    if meta.is_dir() {
        fs::create_dir(to)?;
        for entry in fs::read_dir(from)? {
            let entry = entry?;
            snapshot(&entry.path(), &to.join(entry.file_name()), need.as_deref_mut())?;
        }
        fs::set_permissions(to, meta.permissions())?;
        fsync_dir(to)?;
    } else {
        if !meta.is_file() {
            let why = format!("unsupported file type at {}", from.display());
            return Err(ExitError::config(why).into());
        }
        if let Some(need) = need {
            // Prefer a copy-on-write clone for large log partitions. On filesystems
            // without reflinks, reserve space for the journal and rollback. The first file waits for
            // the room for all: every start tries again, and must not copy most of it each time.
            let copy = fs::File::create_new(to)?;
            if rustix::fs::ioctl_ficlone(&copy, fs::File::open(from)?).is_err() {
                ensure!(
                    *need == 0 || super::has_room(to, *need, super::DISK_MARGIN_FLOOR),
                    "insufficient disk space"
                );
                *need = 0;
                fs::copy(from, to)?;
            } else {
                copy.set_permissions(meta.permissions())?;
            }
            copy.sync_all()?;
        } else {
            fs::hard_link(from, to)?;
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
