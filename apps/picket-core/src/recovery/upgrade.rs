//! Upgrade a stopped instance in place. A normal backup deliberately drops log
//! positions and progress. Keep the actual database files (including WALs) and
//! everything they refer to until both listeners and the database writer are ready.

use std::{fs, path::Path};

use anyhow::{Context, Result, ensure};

use super::{AtStart, Operation, Phase};
use crate::db::DbOptions;
use crate::db::schema::{self, Schema};
use crate::{error::ExitError, instance, util::fsync_dir};

/// Called with the directory locked and all databases still closed.
pub(crate) fn prepare(dir: &Path) -> Result<AtStart, ExitError> {
    let mut at = super::at_start(dir)?;
    prepare_release(dir, &mut at).map_err(|e| super::start_failed(dir, &at, e))?;
    Ok(at)
}

fn prepare_release(dir: &Path, at: &mut AtStart) -> Result<(), ExitError> {
    prepare_schemas(dir, at, &schema::CORE, &schema::METRICS)
}

fn prepare_schemas(dir: &Path, at: &mut AtStart, core: &Schema, metrics: &Schema) -> Result<(), ExitError> {
    let marker = instance::require_marker(dir)?;
    let target = picket_api::release_version();
    // Also of a restore that this start installs: its marker names the release that made the backup.
    at.other_release = marker.confirmed_release != target;
    if marker.confirmed_release == target || at.unconfirmed.is_some() {
        return Ok(());
    }
    let upgrades = schema::to_upgrade(dir, core, metrics)?;
    at.unconfirmed = Some(begin(dir, target, upgrades).map_err(|e| {
        // The next start tries again after a failed read or write, or once there is room.
        let code = e.downcast_ref::<ExitError>().map_or(1, |e| e.code);
        ExitError::new(code, format!("cannot prepare the upgrade to {target}: {e:#}"))
    })?);
    Ok(())
}

/// Brings the databases of an earlier release to today's schemas. Only within the trial that `at` opened:
/// its snapshot is the way back, and the version says that this is another release. A database of a build
/// that calls itself the same release is refused. Returns whether there was one to upgrade.
pub(crate) fn databases(dir: &Path, at: &AtStart) -> Result<bool, ExitError> {
    upgrade_to(dir, at, &schema::CORE, &schema::METRICS)
}

fn upgrade_to(dir: &Path, at: &AtStart, core: &Schema, metrics: &Schema) -> Result<bool, ExitError> {
    let upgrades = schema::to_upgrade(dir, core, metrics)?;
    let files = [(DbOptions::core(dir), core), (DbOptions::metrics(dir), metrics)];
    for ((opts, target), _) in files.into_iter().zip(upgrades).filter(|(_, upgrade)| *upgrade) {
        if at.unconfirmed.is_none() {
            return Err(ExitError::config(format!(
                "{} is from another build that is also called {}. Install the build that wrote it, or a later release",
                opts.path.display(),
                picket_api::release_version()
            )));
        }
        tracing::info!(path = %opts.path.display(), "upgrading the database to schema {}", target.version);
        crate::db::open_connection(&opts, opts.writer_cache_kib)
            .and_then(|mut c| crate::db::upgrade::apply(&mut c, target))
            .map_err(|e| ExitError::failed(format!("cannot upgrade {}: {e:#}", opts.path.display())))?;
    }
    Ok(upgrades.contains(&true))
}

/// `upgrades`: whether `core.db` and `metrics.db` will be upgraded, which takes room as well.
fn begin(dir: &Path, target: &str, upgrades: [bool; 2]) -> Result<String> {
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
    // An upgrade writes each changed table once more with its indexes, all of it to the WAL first, and sorts
    // the indexes in temporary files: at most three times the database. Asked for before anything is copied,
    // also where copies are free. In the trial a full disk would count as a failure of the release.
    let mut upgrade = 0;
    for (name, _) in ["core.db", "metrics.db"]
        .iter()
        .zip(upgrades)
        .filter(|(_, upgrade)| *upgrade)
    {
        for file in items.iter().filter(|file| file.starts_with(name)) {
            upgrade += bytes(&dir.join(file))?.saturating_mul(3);
        }
    }
    ensure!(
        upgrade == 0 || super::has_room(dir, need.saturating_add(upgrade), super::DISK_MARGIN_FLOOR),
        "insufficient disk space"
    );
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::upgrade::{Step, Table};
    use crate::recovery::{Phase, read_state};

    /// Today's schema with a step from a made-up earlier one: `alerts` had no `omitted_since`, and `edges`
    /// had its name in `title`. No release has that one, so the test needn't change with the schemas.
    fn with_an_earlier_schema() -> (Schema, Schema) {
        let sql: &'static str = Box::leak(
            schema::CORE
                .sql
                .replacen(
                    "CREATE TABLE edges (\n    id TEXT PRIMARY KEY,\n    name TEXT",
                    "CREATE TABLE edges (\n    id TEXT PRIMARY KEY,\n    title TEXT",
                    1,
                )
                .into_boxed_str(),
        );
        assert_ne!(sql, schema::CORE.sql);
        let step = Step {
            version: 1,
            sql,
            tables: &[Table {
                name: "edges",
                set: &[("name", "title")],
                dropped: &["title"],
            }],
            dropped: &[],
            data: |_| Ok(()),
        };
        let core = Schema {
            steps: Box::leak(Box::new([step])),
            ..schema::CORE
        };
        (core.earlier(step.version).unwrap(), core)
    }

    /// An instance of `release` with that schema and one edge.
    fn instance_of(release: &str, old: &Schema) -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        let mut marker = instance::init(&instance::InitOptions {
            data_dir: d.path().into(),
            ..Default::default()
        })
        .unwrap()
        .marker;
        marker.confirmed_release = release.into();
        fs::write(
            d.path().join(instance::MARKER),
            serde_json::to_vec(&marker).unwrap(),
        )
        .unwrap();
        let opts = DbOptions::core(d.path());
        let name = if old.sql == schema::CORE.sql {
            "name"
        } else {
            "title"
        };
        fs::remove_file(&opts.path).unwrap();
        schema::create_fresh(&opts, old).unwrap();
        crate::db::open_connection(&opts, 1024)
            .unwrap()
            .execute(
                &format!("INSERT INTO edges(id, {name}, key_sha256, settings_json, created_at) VALUES ('e', 'Home', 'k', '{{}}', 't')"),
                [],
            )
            .unwrap();
        d
    }

    fn version(dir: &Path) -> u32 {
        schema::user_version(&rusqlite::Connection::open(dir.join("core.db")).unwrap()).unwrap()
    }

    #[test]
    fn an_earlier_schema_is_upgraded_in_the_trial_and_comes_back_after_a_failure() {
        let (old, core) = with_an_earlier_schema();
        let d = instance_of("999.0.0", &old);
        let mut at = AtStart::default();
        prepare_schemas(d.path(), &mut at, &core, &schema::METRICS).unwrap();
        assert!(at.unconfirmed.is_some());
        assert_eq!(version(d.path()), old.version, "the snapshot is taken first");
        assert!(upgrade_to(d.path(), &at, &core, &schema::METRICS).unwrap());
        assert!(!upgrade_to(d.path(), &at, &core, &schema::METRICS).unwrap());
        schema::check_databases(d.path()).unwrap();
        let name: String = rusqlite::Connection::open(d.path().join("core.db"))
            .unwrap()
            .query_row("SELECT name FROM edges", [], |r| r.get(0))
            .unwrap();
        assert_eq!(name, "Home");

        // Core stops before it confirms the start, twice: once can be a power cut.
        let again = super::super::at_start(d.path()).unwrap();
        assert!(again.unconfirmed.is_none());
        assert_eq!(read_state(d.path()).unwrap().recent[0].phase, Phase::Failed);
        assert_eq!(version(d.path()), old.version, "the snapshot is back");
        let mut at = AtStart::default();
        prepare_schemas(d.path(), &mut at, &core, &schema::METRICS).unwrap();
        upgrade_to(d.path(), &at, &core, &schema::METRICS).unwrap();
        let e = super::super::at_start(d.path()).unwrap_err();
        assert_eq!(e.code, crate::error::EXIT_CONFIG);
        assert_eq!(version(d.path()), old.version);
        assert_eq!(
            instance::read_marker(d.path())
                .unwrap()
                .unwrap()
                .confirmed_release,
            "999.0.0"
        );
    }

    /// Without another version there was no snapshot, so there would be no way back.
    #[test]
    fn a_build_with_the_same_version_upgrades_nothing() {
        let (old, core) = with_an_earlier_schema();
        let d = instance_of(picket_api::release_version(), &old);
        let mut at = AtStart::default();
        prepare_schemas(d.path(), &mut at, &core, &schema::METRICS).unwrap();
        assert!(at.unconfirmed.is_none());
        let e = upgrade_to(d.path(), &at, &core, &schema::METRICS).unwrap_err();
        assert_eq!(e.code, crate::error::EXIT_CONFIG);
        assert!(e.message.contains("another build"), "{}", e.message);
        assert_eq!(version(d.path()), old.version);
    }

    /// The password and the edges' state are carried between databases of one schema only.
    #[test]
    fn a_restore_an_earlier_release_accepted_is_left_to_it() {
        let (old, core) = with_an_earlier_schema();
        let earlier = instance_of("999.0.0", &old);
        let current = instance_of("999.0.0", &core);
        let refused = |live: &Path, candidate: &Path| {
            let r = super::super::install::same_schemas(live, candidate, &core);
            r.is_err_and(|e| e.code == crate::error::EXIT_CONFIG && e.message.contains("accepted it"))
        };
        assert!(refused(earlier.path(), current.path()));
        assert!(refused(current.path(), earlier.path()));
        assert!(!refused(current.path(), current.path()));
        // A damaged or missing database is the install's to judge: the backup may be the remedy.
        fs::write(earlier.path().join("core.db"), "damaged").unwrap();
        assert!(!refused(earlier.path(), current.path()));
        fs::remove_file(earlier.path().join("core.db")).unwrap();
        assert!(!refused(earlier.path(), current.path()));
        // One that can't be read could be either, so nothing is replaced: the next start asks again.
        std::os::unix::fs::symlink("core.db", earlier.path().join("core.db")).unwrap();
        let e = super::super::install::same_schemas(earlier.path(), current.path(), &core).unwrap_err();
        assert_ne!(e.code, crate::error::EXIT_CONFIG);
    }

    #[test]
    fn a_schema_without_a_step_is_refused_before_the_snapshot() {
        let (old, _) = with_an_earlier_schema();
        let d = instance_of("999.0.0", &old);
        let mut at = AtStart::default();
        let e = prepare_schemas(d.path(), &mut at, &schema::CORE, &schema::METRICS).unwrap_err();
        assert_eq!(e.code, crate::error::EXIT_CONFIG);
        assert!(at.unconfirmed.is_none() && !d.path().join("recovery").exists());
    }
}
