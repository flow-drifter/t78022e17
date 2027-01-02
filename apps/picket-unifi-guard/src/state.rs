use std::collections::BTreeSet;
use std::fs;
use std::net::Ipv4Addr;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use picket_unifi::ledger::{ManagedOwner, ResourceKind, StateLedger};

use crate::command::lock_deadline;
use crate::csp::remove_leftovers;

pub const STATE_FILENAME: &str = "unifi-state.json";
pub const CONTROLLER_LOCK_FILENAME: &str = "unifi-controller.lock";
pub const STATE_LOCK_FILENAME: &str = "unifi-state.lock";
pub const STATE_FILE_MODE: u32 = 0o600;
/// Another run may hold it for several calls to the UniFi API, with 15 s each, and a wait for UniFi.
const CONTROLLER_LOCK_LIMIT: Duration = Duration::from_secs(120);
/// Longer than another run holds it, for up to four calls of nginx with 30 s each: a UniFi object
/// just created must be recorded.
const STATE_LOCK_LIMIT: Duration = Duration::from_secs(130);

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
            | rustix::fs::OFlags::NONBLOCK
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
    if (meta.permissions().mode() & 0o7777) != 0o600 {
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .with_context(|| format!("cannot chmod {label} {}", lock_path.display()))?;
    }
    Ok(file)
}

const MAX_LOCK_RETRIES: usize = 16;

fn lock_path_matches_open_file(lock_path: &Path, opened: &fs::Metadata) -> Result<bool> {
    match fs::symlink_metadata(lock_path) {
        Ok(cur) => Ok(!cur.file_type().is_symlink()
            && cur.file_type().is_file()
            && cur.dev() == opened.dev()
            && cur.ino() == opened.ino()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err).with_context(|| format!("cannot stat {}", lock_path.display())),
    }
}

/// Removes the advisory lock files associated with `state_path` after a clean uninstall.
///
/// Refuses to remove symlinks, non-regular files, non-empty files, or lock files currently held by
/// another process. Revalidates pathname identity while holding the lock so concurrent unlinks
/// cannot cause a newly created lock file to be deleted. Missing lock files are ignored.
pub fn remove_lock_files(state_path: &Path) -> Result<()> {
    let dir = lock_dir_for(state_path);
    let mut errors = Vec::new();
    for (name, label) in [
        (CONTROLLER_LOCK_FILENAME, "controller lock"),
        (STATE_LOCK_FILENAME, "state lock"),
    ] {
        if let Err(err) = remove_one_lock_file(&dir.join(name), label) {
            errors.push(format!("{err:#}"));
        }
    }
    if !errors.is_empty() {
        bail!("{}", errors.join("; "));
    }
    Ok(())
}

fn remove_one_lock_file(lock_path: &Path, label: &str) -> Result<()> {
    let fd = match rustix::fs::open(
        lock_path,
        rustix::fs::OFlags::RDWR
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::NONBLOCK
            | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::NOENT) => return Ok(()),
        Err(err) => {
            return Err(std::io::Error::from(err)).with_context(|| {
                format!(
                    "cannot open {label} {} for removal (refusing symlinks)",
                    lock_path.display()
                )
            });
        }
    };
    let file = fs::File::from(fd);
    let pre_meta = file
        .metadata()
        .with_context(|| format!("cannot stat {label} {}", lock_path.display()))?;
    if !pre_meta.file_type().is_file() {
        bail!("refusing to remove non-regular {label} {}", lock_path.display());
    }
    if pre_meta.len() != 0 {
        bail!(
            "refusing to remove non-empty {label} {} ({} bytes)",
            lock_path.display(),
            pre_meta.len()
        );
    }
    match file.try_lock() {
        Ok(()) => {}
        Err(fs::TryLockError::WouldBlock) => {
            bail!(
                "refusing to remove {label} {} because another process currently holds it",
                lock_path.display()
            );
        }
        Err(fs::TryLockError::Error(err)) => {
            return Err(err).with_context(|| format!("cannot lock {label} {}", lock_path.display()));
        }
    }
    let locked_meta = file
        .metadata()
        .with_context(|| format!("cannot stat {label} {}", lock_path.display()))?;
    if locked_meta.len() != 0 {
        bail!(
            "refusing to remove non-empty {label} {} ({} bytes)",
            lock_path.display(),
            locked_meta.len()
        );
    }
    if !lock_path_matches_open_file(lock_path, &locked_meta)? {
        // Another process already unlinked or replaced this path before we locked it.
        return Ok(());
    }
    if let Err(err) = fs::remove_file(lock_path)
        && err.kind() != std::io::ErrorKind::NotFound
    {
        return Err(err).with_context(|| format!("failed removing {label} {}", lock_path.display()));
    }
    drop(file);
    Ok(())
}

fn acquire_flock(lock_path: &Path, label: &str, limit: Duration) -> Result<fs::File> {
    let ends = lock_deadline(limit);
    for _ in 0..MAX_LOCK_RETRIES {
        let file = open_lock_file(lock_path, label)?;
        loop {
            match file.try_lock() {
                Ok(()) => break,
                Err(fs::TryLockError::WouldBlock) if Instant::now() < ends => {
                    std::thread::sleep(Duration::from_millis(100));
                }
                Err(fs::TryLockError::WouldBlock) => bail!(
                    "gave up waiting for the {label} on {}: another run of the guard holds it",
                    lock_path.display()
                ),
                Err(fs::TryLockError::Error(err)) => {
                    return Err(err).with_context(|| {
                        format!("cannot acquire exclusive {label} on {}", lock_path.display())
                    });
                }
            }
        }
        let meta = file
            .metadata()
            .with_context(|| format!("cannot stat {label} {}", lock_path.display()))?;
        if lock_path_matches_open_file(lock_path, &meta)? {
            return Ok(file);
        }
    }
    bail!(
        "{label} {} was concurrently replaced while acquiring lock",
        lock_path.display()
    )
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
    acquire_flock(&lock_path, "controller lock", CONTROLLER_LOCK_LIMIT).map(ControllerLock)
}

/// Non-blocking attempt to acquire [`ControllerLock`]. Returns `Ok(None)` when another process
/// (such as `provision-unifi`) already holds the controller lock.
pub fn try_acquire_controller_lock(state_path: &Path) -> Result<Option<ControllerLock>> {
    let lock_path = lock_dir_for(state_path).join(CONTROLLER_LOCK_FILENAME);
    for _ in 0..MAX_LOCK_RETRIES {
        let file = open_lock_file(&lock_path, "controller lock")?;
        match file.try_lock() {
            Ok(()) => {
                let meta = file
                    .metadata()
                    .with_context(|| format!("cannot stat controller lock {}", lock_path.display()))?;
                if lock_path_matches_open_file(&lock_path, &meta)? {
                    return Ok(Some(ControllerLock(file)));
                }
            }
            Err(fs::TryLockError::WouldBlock) => return Ok(None),
            Err(fs::TryLockError::Error(err)) => {
                return Err(err)
                    .with_context(|| format!("cannot try_lock controller lock on {}", lock_path.display()));
            }
        }
    }
    Ok(None)
}

pub fn acquire_state_file_lock(state_path: &Path) -> Result<StateFileLock> {
    let lock_path = lock_dir_for(state_path).join(STATE_LOCK_FILENAME);
    acquire_flock(&lock_path, "state file lock", STATE_LOCK_LIMIT).map(StateFileLock)
}

/// Loads `unifi-state.json` assuming [`StateFileLock`] is already held by the caller.
pub fn load_ledger_unlocked(state_path: &Path) -> Result<StateLedger> {
    StateLedger::load(state_path, ManagedOwner::Guard)
        .with_context(|| format!("failed loading state ledger {}", state_path.display()))
}

/// Saves (or removes when empty) `unifi-state.json` assuming [`StateFileLock`] is already held.
pub fn save_ledger_unlocked(state_path: &Path, ledger: &StateLedger) -> Result<()> {
    // Nobody else writes it now, so a temporary file there is one of a run that was killed.
    if let (Some(dir), Some(name)) = (state_path.parent(), state_path.file_name()) {
        remove_leftovers(dir, &format!(".{}.tmp.", name.display()), |_| true);
    }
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

/// Persists only the controller state (`controller_url`, `site`, `resources`, `prior`,
/// `nat_rules_unfinished`, `portless_wan_rules`) of `source`
/// into `state_path`, preserving any concurrent `host_files` updates made under [`StateFileLock`].
///
/// `backstop_snat_targets` keep their value on disk: only [`record_snat_target`] adds one and only
/// [`forget_snat_targets`] drops one, so saving an older copy of the ledger never brings back a
/// forgotten target. `untracked_snat_targets` keep theirs too: only
/// [`record_untracked_snat_targets`] changes them.
pub fn persist_unifi_section(state_path: &Path, source: &StateLedger) -> Result<()> {
    update_ledger(state_path, |disk| {
        if !source.resources.is_empty() || !source.prior.is_empty() {
            disk.controller_url = source.controller_url.clone();
            disk.controller_generation = source.controller_generation.clone();
            disk.site = source.site.clone();
        } else if disk.untracked_snat_targets.is_empty() {
            disk.controller_url = None;
            disk.controller_generation = None;
            disk.site = None;
        }
        disk.resources = source.resources.clone();
        disk.prior = source.prior.clone();
        let named = |id: &String| {
            let own = source.resources.iter().any(|r| r.unifi_id == *id);
            own || source.prior.wan_slas.values().any(|sla| sla == id)
        };
        disk.contents = source.contents.clone();
        disk.contents.retain(|id, _| named(id));
        disk.nat_rules_unfinished = source.nat_rules_unfinished;
        disk.portless_wan_rules = source.portless_wan_rules.clone();
        disk.portless_wan_rules.retain(|id| named(id));
        disk.sort_entries();
        Ok(())
    })
}

/// Records `target` as one UniFi SNAT backstop rules may use, before any such rule is created.
pub fn record_snat_target(state_path: &Path, target: Ipv4Addr) -> Result<()> {
    update_ledger(state_path, |ledger| {
        ledger.backstop_snat_targets.insert(target);
        Ok(())
    })
}

/// Records which of the recorded SNAT backstop targets NAT rules on the controller that the ledger
/// does not track translate to, replacing what an earlier read of the controller found. While there
/// are any, the ledger stays bound to that controller and site: another one's rules say nothing
/// about them.
pub fn record_untracked_snat_targets(
    state_path: &Path,
    controller_url: &str,
    site: &str,
    has_untracked_rule: impl Fn(Ipv4Addr) -> bool,
) -> Result<()> {
    update_ledger(state_path, |ledger| {
        ledger.untracked_snat_targets = ledger
            .backstop_snat_targets
            .iter()
            .copied()
            .filter(|target| has_untracked_rule(*target))
            .collect();
        if !ledger.untracked_snat_targets.is_empty() {
            ledger.controller_url = Some(controller_url.to_string());
            ledger.site = Some(site.to_string());
        }
        Ok(())
    })
}

/// Returns the SNAT backstop targets whose kernel rules still require the guard's NAT exemption:
/// `configured` plus every target recorded in the ledger. Fails when the ledger cannot be read, so
/// callers keep the exemption rather than guess.
pub fn retained_snat_targets(state_path: &Path, configured: Ipv4Addr) -> Result<BTreeSet<Ipv4Addr>> {
    let mut targets = load_ledger(state_path)?.backstop_snat_targets;
    targets.insert(configured);
    Ok(targets)
}

/// Returns the recorded SNAT backstop targets other than `in_use`, the one the tracked UniFi SNAT
/// rules were just reconciled to.
pub fn replaced_snat_targets(state_path: &Path, in_use: Ipv4Addr) -> Result<BTreeSet<Ipv4Addr>> {
    let mut targets = load_ledger(state_path)?.backstop_snat_targets;
    targets.remove(&in_use);
    Ok(targets)
}

/// Forgets recorded SNAT backstop targets in `gone`, which the caller has seen absent from kernel
/// iptables. `in_use` is the one target the tracked UniFi SNAT rules were just reconciled to and is
/// kept. Without it nothing is forgotten while the ledger still tracks a UniFi SNAT rule, since that
/// rule may still use (and reload) any of them. A target of an untracked controller rule is kept
/// either way: that rule may not have reached the kernel yet.
///
/// Needs the controller lock, held since the rules were reconciled or, without `in_use`, since the
/// kernel was read: a provision running in between could make a target in `gone` current again
/// before its rules reach the kernel.
pub fn forget_snat_targets(
    _lock: &ControllerLock,
    state_path: &Path,
    gone: &BTreeSet<Ipv4Addr>,
    in_use: Option<Ipv4Addr>,
) -> Result<()> {
    update_ledger(state_path, |ledger| {
        // Groups count too: they are recorded before the NAT rule, whose create reply may be lost.
        let nat_tracked = ledger
            .resources
            .iter()
            .any(|r| matches!(r.kind, ResourceKind::NatRule | ResourceKind::FirewallGroup));
        if nat_tracked && in_use.is_none() {
            return Ok(());
        }
        let untracked = &ledger.untracked_snat_targets;
        ledger
            .backstop_snat_targets
            .retain(|target| Some(*target) == in_use || untracked.contains(target) || !gone.contains(target));
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use picket_unifi::ledger::{FileLifecycle, TrackedHostFile, TrackedResource};

    use super::*;

    #[test]
    fn saving_the_ledger_deletes_what_a_killed_run_left() {
        let tmp = tempfile::tempdir().unwrap();
        let state_path = tmp.path().join(STATE_FILENAME);
        let left = tmp.path().join(".unifi-state.json.tmp.1.0");
        let other = tmp.path().join("unifi-state.json.tmp.1.0");
        for path in [&left, &other] {
            fs::write(path, "{").unwrap();
        }
        record_snat_target(&state_path, "192.0.2.1".parse().unwrap()).unwrap();
        assert!(!left.try_exists().unwrap());
        assert!(other.try_exists().unwrap(), "not a name the ledger uses");
        assert_eq!(load_ledger(&state_path).unwrap().backstop_snat_targets.len(), 1);
    }

    #[test]
    fn recorded_snat_targets_outlive_unprovisioning_until_kernel_converges() {
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join(STATE_FILENAME);
        let earlier = Ipv4Addr::new(192, 0, 2, 1);
        let current = Ipv4Addr::new(192, 0, 2, 2);
        let both = BTreeSet::from([earlier, current]);
        let lock = acquire_controller_lock(&state_path).unwrap();

        assert_eq!(
            retained_snat_targets(&state_path, current).unwrap(),
            BTreeSet::from([current])
        );

        update_ledger(&state_path, |ledger| {
            ledger.backstop_snat_targets.extend([earlier, current]);
            ledger.record_resource(TrackedResource {
                logical_key: "nat:backstop:wan1".to_string(),
                kind: ResourceKind::NatRule,
                unifi_id: "nat-1".to_string(),
                name: Some("PicketGuard:Backstop".to_string()),
                site: Some("default".to_string()),
                marker: None,
                released: false,
                networks: BTreeMap::new(),
                extra: BTreeMap::new(),
            });
            Ok(())
        })
        .unwrap();
        assert_eq!(retained_snat_targets(&state_path, current).unwrap(), both);

        // While a UniFi SNAT rule is tracked and no caller knows its target, nothing is forgotten.
        forget_snat_targets(&lock, &state_path, &both, None).unwrap();
        assert_eq!(load_ledger(&state_path).unwrap().backstop_snat_targets, both);

        // Provisioning reconciled the rules to `current`: the replaced target the kernel dropped goes.
        forget_snat_targets(&lock, &state_path, &both, Some(current)).unwrap();
        assert_eq!(
            load_ledger(&state_path).unwrap().backstop_snat_targets,
            BTreeSet::from([current])
        );

        // Unprovisioning removed the rules, but the target stays recorded (and the ledger file
        // with it) until the kernel is seen without it, even with another target configured now.
        update_ledger(&state_path, |ledger| {
            ledger.resources.clear();
            Ok(())
        })
        .unwrap();
        assert_eq!(retained_snat_targets(&state_path, earlier).unwrap(), both);
        forget_snat_targets(&lock, &state_path, &BTreeSet::from([earlier]), None).unwrap();
        assert!(state_path.try_exists().unwrap());

        // Converged: the ledger is empty and removed.
        forget_snat_targets(&lock, &state_path, &BTreeSet::from([current]), None).unwrap();
        assert!(!state_path.try_exists().unwrap());

        // Unreadable state fails instead of guessing.
        fs::write(&state_path, b"{not json").unwrap();
        assert!(retained_snat_targets(&state_path, current).is_err());
        assert!(forget_snat_targets(&lock, &state_path, &BTreeSet::from([current]), None).is_err());
    }

    #[test]
    fn stale_save_keeps_forgotten_snat_targets_forgotten_and_other_entries() {
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join(STATE_FILENAME);
        let retired = Ipv4Addr::new(192, 0, 2, 1);
        let current = Ipv4Addr::new(192, 0, 2, 2);
        let nat_rule = TrackedResource {
            logical_key: "nat:backstop:wan1".to_string(),
            kind: ResourceKind::NatRule,
            unifi_id: "nat-1".to_string(),
            name: None,
            site: Some("default".to_string()),
            marker: None,
            released: false,
            networks: BTreeMap::new(),
            extra: BTreeMap::new(),
        };
        record_snat_target(&state_path, retired).unwrap();
        record_snat_target(&state_path, current).unwrap();

        // One operation reads the ledger; before it saves, another forgets the retired target and
        // records a host file.
        let mut stale = load_ledger(&state_path).unwrap();
        let lock = acquire_controller_lock(&state_path).unwrap();
        forget_snat_targets(&lock, &state_path, &BTreeSet::from([retired]), Some(current)).unwrap();
        let host_file = TrackedHostFile {
            logical_key: "nginx:csp".to_string(),
            path: "/etc/example.conf".to_string(),
            sha256: "00".to_string(),
            lifecycle: FileLifecycle::Persistent,
            extra: BTreeMap::new(),
        };
        update_ledger(&state_path, |ledger| {
            ledger.host_files.push(host_file.clone());
            Ok(())
        })
        .unwrap();

        stale.site = Some("default".to_string());
        stale.record_resource(nat_rule);
        persist_unifi_section(&state_path, &stale).unwrap();

        let saved = load_ledger(&state_path).unwrap();
        assert_eq!(saved.backstop_snat_targets, BTreeSet::from([current]));
        assert_eq!(saved.host_files, vec![host_file]);
        assert_eq!(saved.resources, stale.resources);
        assert_eq!(saved.site.as_deref(), Some("default"));
    }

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

    #[test]
    fn open_lock_tightens_mode_refuses_symlink_and_remove_cleans_unused_locks() {
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join(STATE_FILENAME);
        let ctrl_lock = dir.path().join(CONTROLLER_LOCK_FILENAME);
        let state_lock = dir.path().join(STATE_LOCK_FILENAME);

        // Pre-existing permissive lock file is tightened to 0600.
        fs::write(&ctrl_lock, b"").unwrap();
        fs::set_permissions(&ctrl_lock, fs::Permissions::from_mode(0o644)).unwrap();
        let held = acquire_controller_lock(&state_path).unwrap();
        assert_eq!(
            fs::symlink_metadata(&ctrl_lock).unwrap().permissions().mode() & 0o7777,
            0o600
        );

        // While controller lock is held, remove_lock_files refuses to unlink it.
        let _state = acquire_state_file_lock(&state_path).unwrap();
        drop(_state);
        let busy_err = remove_lock_files(&state_path).unwrap_err();
        assert!(format!("{busy_err:#}").contains("currently holds it"));
        assert!(ctrl_lock.try_exists().unwrap());
        assert!(!state_lock.try_exists().unwrap());

        // Once released, remove_lock_files cleans up the remaining lock file cleanly.
        drop(held);
        remove_lock_files(&state_path).unwrap();
        assert!(!ctrl_lock.try_exists().unwrap());
        assert!(!state_lock.try_exists().unwrap());

        // Symlink at a lock path is refused by both open and remove.
        let victim = dir.path().join("victim.txt");
        fs::write(&victim, b"keep").unwrap();
        std::os::unix::fs::symlink(&victim, &ctrl_lock).unwrap();
        assert!(acquire_controller_lock(&state_path).is_err());
        assert!(remove_lock_files(&state_path).is_err());
        assert!(victim.try_exists().unwrap());
        fs::remove_file(&ctrl_lock).unwrap();

        // Non-empty file at a lock path is refused by remove_lock_files.
        fs::write(&ctrl_lock, b"{\"mode\":\"enforce\"}\n").unwrap();
        let nonempty_err = remove_lock_files(&state_path).unwrap_err();
        assert!(format!("{nonempty_err:#}").contains("non-empty"));
        assert!(ctrl_lock.try_exists().unwrap());
    }

    /// A lock counts only while its path still leads to the file that is locked: another run may have
    /// removed it, and a third one made a new one.
    #[test]
    fn a_lock_file_that_was_replaced_is_not_the_locked_one() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(CONTROLLER_LOCK_FILENAME);
        let aside = dir.path().join("aside");
        fs::write(&path, b"").unwrap();
        let opened = fs::metadata(&path).unwrap();
        assert!(lock_path_matches_open_file(&path, &opened).unwrap());
        fs::rename(&path, &aside).unwrap();
        assert!(!lock_path_matches_open_file(&path, &opened).unwrap(), "removed");
        std::os::unix::fs::symlink(&aside, &path).unwrap();
        assert!(
            !lock_path_matches_open_file(&path, &opened).unwrap(),
            "a link to it"
        );
        fs::remove_file(&path).unwrap();
        fs::write(&path, b"").unwrap();
        assert!(!lock_path_matches_open_file(&path, &opened).unwrap(), "a new one");
        assert!(lock_path_matches_open_file(&aside.join("below"), &opened).is_err());
    }

    #[test]
    fn a_lock_another_run_keeps_is_given_up_on() {
        let tmp = tempfile::tempdir().unwrap();
        let lock_path = tmp.path().join(STATE_LOCK_FILENAME);
        let held = acquire_flock(&lock_path, "state file lock", Duration::ZERO).unwrap();
        let err = acquire_flock(&lock_path, "state file lock", Duration::from_millis(50)).unwrap_err();
        assert!(
            format!("{err:#}").contains("another run of the guard holds it"),
            "{err:#}"
        );
        drop(held);
        acquire_flock(&lock_path, "state file lock", Duration::ZERO).unwrap();
    }
}
