use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use picket_unifi::ledger::{ManagedOwner, StateLedger};

pub const STATE_FILENAME: &str = "unifi-state.json";
pub const CONTROLLER_LOCK_FILENAME: &str = "unifi-controller.lock";
pub const STATE_LOCK_FILENAME: &str = "unifi-state.lock";
pub const STATE_FILE_MODE: u32 = 0o600;

/// Returns the state ledger path sibling to `config_path`.
///
/// For bare relative paths like `"egress.json"`, uses the current directory (`"."`) rather than
/// jumping to `/data/picket-unifi-guard`, matching how `fs::read(config_path)` and `install`
/// resolve relative paths.
pub fn state_path_for(config_path: &Path) -> PathBuf {
    let dir = match config_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    dir.join(STATE_FILENAME)
}

/// Returns the ledger file and both advisory lock paths associated with `state_path`.
pub fn reserved_state_paths(state_path: &Path) -> [PathBuf; 3] {
    let dir = lock_dir_for(state_path);
    [
        state_path.to_path_buf(),
        dir.join(CONTROLLER_LOCK_FILENAME),
        dir.join(STATE_LOCK_FILENAME),
    ]
}

fn lock_dir_for(state_path: &Path) -> &Path {
    match state_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    }
}

fn open_lock_file(lock_path: &Path, label: &str) -> Result<fs::File> {
    if let Some(parent) = lock_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).with_context(|| format!("cannot create {}", parent.display()))?;
    }
    let fd = rustix::fs::open(
        lock_path,
        rustix::fs::OFlags::RDWR
            | rustix::fs::OFlags::CREATE
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::from_raw_mode(0o600),
    )
    .map_err(std::io::Error::from)
    .with_context(|| format!("cannot open {label} {} (refusing symlinks)", lock_path.display()))?;
    let file = fs::File::from(fd);
    let meta = file
        .metadata()
        .with_context(|| format!("cannot stat {label} {}", lock_path.display()))?;
    if !meta.file_type().is_file() {
        bail!("refusing to use non-regular {label} {}", lock_path.display());
    }
    file.set_permissions(fs::Permissions::from_mode(0o600))
        .with_context(|| format!("cannot chmod {label} {}", lock_path.display()))?;
    Ok(file)
}

fn acquire_flock(lock_path: &Path, label: &str) -> Result<fs::File> {
    let file = open_lock_file(lock_path, label)?;
    file.lock()
        .with_context(|| format!("cannot acquire exclusive {label} on {}", lock_path.display()))?;
    Ok(file)
}

/// Exclusive advisory lock serializing UniFi controller API calls across `provision-unifi`,
/// `unprovision-unifi`, `check --repair`, `watch`, and `cleanup-orphans`.
///
/// Kept separate from [`StateFileLock`] so `apply-files --http-only --no-reload` (in
/// `unifi-core.service`'s `ExecStartPre`) never blocks on a slow UniFi API call.
///
/// Lock ordering: always acquire [`ControllerLock`] before [`StateFileLock`].
pub struct ControllerLock(
    #[expect(dead_code, reason = "RAII guard keeping OS flock held until drop")] fs::File,
);

/// Short-lived exclusive advisory lock serializing read-modify-write updates to `unifi-state.json`.
pub struct StateFileLock(
    #[expect(dead_code, reason = "RAII guard keeping OS flock held until drop")] fs::File,
);

pub fn acquire_controller_lock(state_path: &Path) -> Result<ControllerLock> {
    let lock_path = lock_dir_for(state_path).join(CONTROLLER_LOCK_FILENAME);
    acquire_flock(&lock_path, "controller lock").map(ControllerLock)
}

/// Non-blocking attempt to acquire [`ControllerLock`]. Returns `Ok(None)` when another process
/// (such as `provision-unifi`) already holds the controller lock.
pub fn try_acquire_controller_lock(state_path: &Path) -> Result<Option<ControllerLock>> {
    let lock_path = lock_dir_for(state_path).join(CONTROLLER_LOCK_FILENAME);
    let file = open_lock_file(&lock_path, "controller lock")?;
    match file.try_lock() {
        Ok(()) => Ok(Some(ControllerLock(file))),
        Err(fs::TryLockError::WouldBlock) => Ok(None),
        Err(fs::TryLockError::Error(err)) => {
            Err(err).with_context(|| format!("cannot try_lock controller lock on {}", lock_path.display()))
        }
    }
}

pub fn acquire_state_file_lock(state_path: &Path) -> Result<StateFileLock> {
    let lock_path = lock_dir_for(state_path).join(STATE_LOCK_FILENAME);
    acquire_flock(&lock_path, "state file lock").map(StateFileLock)
}

/// Loads `unifi-state.json` assuming [`StateFileLock`] is already held by the caller.
pub fn load_ledger_unlocked(state_path: &Path) -> Result<StateLedger> {
    StateLedger::load(state_path, ManagedOwner::Guard)
        .with_context(|| format!("failed loading state ledger {}", state_path.display()))
}

/// Saves (or removes when empty) `unifi-state.json` assuming [`StateFileLock`] is already held.
pub fn save_ledger_unlocked(state_path: &Path, ledger: &StateLedger) -> Result<()> {
    ledger
        .save_or_remove_atomic(state_path, STATE_FILE_MODE)
        .with_context(|| format!("failed saving state ledger {}", state_path.display()))
}

/// Loads `unifi-state.json` under the short-lived [`StateFileLock`].
pub fn load_ledger(state_path: &Path) -> Result<StateLedger> {
    let _lock = acquire_state_file_lock(state_path)?;
    load_ledger_unlocked(state_path)
}

/// Atomically loads, mutates, and persists (or removes when empty) `unifi-state.json` under
/// [`StateFileLock`].
pub fn update_ledger<T>(state_path: &Path, mutate: impl FnOnce(&mut StateLedger) -> Result<T>) -> Result<T> {
    let _lock = acquire_state_file_lock(state_path)?;
    let mut ledger = load_ledger_unlocked(state_path)?;
    let out = mutate(&mut ledger)?;
    save_ledger_unlocked(state_path, &ledger)?;
    Ok(out)
}

/// Persists only the UniFi portion (`controller_url`, `site`, `resources`, `prior`) of `source`
/// into `state_path`, preserving any concurrent `host_files` updates made under [`StateFileLock`].
pub fn persist_unifi_section(state_path: &Path, source: &StateLedger) -> Result<()> {
    update_ledger(state_path, |disk| {
        if source.resources.is_empty() && source.prior.is_empty() {
            disk.controller_url = None;
            disk.controller_generation = None;
            disk.site = None;
        } else {
            disk.controller_url = source.controller_url.clone();
            disk.controller_generation = source.controller_generation.clone();
            disk.site = source.site.clone();
        }
        disk.resources = source.resources.clone();
        disk.prior = source.prior.clone();
        disk.sort_entries();
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_path_for_preserves_relative_parent_directory() {
        assert_eq!(
            state_path_for(Path::new("egress.json")),
            PathBuf::from("./unifi-state.json")
        );
        assert_eq!(
            state_path_for(Path::new("sub/egress.json")),
            PathBuf::from("sub/unifi-state.json")
        );
        assert_eq!(
            state_path_for(Path::new("/data/picket-unifi-guard/egress.json")),
            PathBuf::from("/data/picket-unifi-guard/unifi-state.json")
        );
    }
}
