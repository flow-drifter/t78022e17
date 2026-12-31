//! The data directory (core.md §13, storage.md §2): `init`, the marker, and `run`'s checks.
//!
//! `init` accepts only an empty directory, or one holding nothing but `lost+found`, a
//! pre-placed `identity/`, or a `.picket-core-init` left by an interrupted `init`. Anything
//! else, a marker included, makes it exit non-zero, name what it found and change nothing. It
//! writes `.picket-core-init` first, then everything else, then the marker
//! `.picket-core-instance` (format version, instance id, creation time; temporary name, fsync,
//! rename), then deletes `.picket-core-init`. An `init` that finds `.picket-core-init` and no
//! marker deletes only what an `init` creates and starts over.
//!
//! `run` never creates an instance: without the marker it exits 78 naming the directory.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use picket_api::files::MissingFile as _;
use serde::{Deserialize, Serialize};

use crate::db::{DbOptions, schema};
use crate::error::ExitError;
use crate::identity::{self, Identity};
use crate::lanca::{self, LanCa};

pub const MARKER: &str = ".picket-core-instance";
pub const INIT_FILE: &str = ".picket-core-init";
pub const INITIAL_PASSWORD: &str = "initial-password";
pub const MARKER_FORMAT: u32 = 1;
/// The admin account's name (core.md §12).
pub const ADMIN: &str = "admin";
/// Length of the first admin password (core.md §12).
pub const PASSWORD_LEN: usize = 24;

/// Directories `init` creates (storage.md §2).
const DIRS: &[&str] = &[
    "logs",
    "blobs",
    "feeds",
    "lists",
    "lists/profiles",
    "staging",
    "tmp",
];

/// Every top-level name an `init` (or its temporary files) can create.
const INIT_CREATES: &[&str] = &[
    "core.db",
    "core.db-wal",
    "core.db-shm",
    "core.db-journal",
    "metrics.db",
    "metrics.db-wal",
    "metrics.db-shm",
    "metrics.db-journal",
    INITIAL_PASSWORD,
    crate::config::secrets::SECRETS_KEY_FILE,
    lanca::LANCA_DIR,
    "logs",
    "blobs",
    "feeds",
    "lists",
    "staging",
    "tmp",
    MARKER,
];

/// The oldest release this build accepts as an upgrade source.
pub const UPGRADE_FLOOR: &str = env!("PICKET_UPGRADE_FLOOR");

/// Why this build doesn't work with `version`, a release of Core or of an edge.
pub(crate) fn unsupported_release(version: &str) -> Option<String> {
    below_floor(version, UPGRADE_FLOOR)
}

/// The floor is about `X.Y.Z` alone: `1.0.2-build.3` has what 1.0.2 has, though SemVer puts it below.
fn below_floor(version: &str, floor: &str) -> Option<String> {
    use picket_version::release_numbers;
    let Some(release) = release_numbers(version) else {
        return Some(format!("unrecognized release {version:?}"));
    };
    (Some(release) < release_numbers(floor))
        .then(|| format!("release {version} is below the upgrade floor {floor}"))
}

/// The marker's content.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Marker {
    pub format: u32,
    pub instance_id: String,
    pub created_at: String,
    /// The release that created the instance (informational).
    #[serde(default)]
    pub created_by: String,
    /// The release that initialized this data or last confirmed a successful start.
    pub confirmed_release: String,
}

/// `.picket-core-init`'s content: whether `identity/` was pre-placed (kept on a restart).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct InitState {
    format: u32,
    started_at: String,
    identity_preplaced: bool,
}

/// `init`'s options (`--web-port`, `--downloads-port`, `--metrics-port`, `--edge-port`,
/// `--lanca-zones`).
#[derive(Clone, Debug, Default)]
pub struct InitOptions {
    pub data_dir: PathBuf,
    pub web_port: Option<u16>,
    pub web_addresses: Option<Vec<String>>,
    /// `downloads.port`.
    pub downloads_port: Option<u16>,
    /// `metrics.port`, with `metrics.enabled`: the export is off unless asked for.
    pub metrics_port: Option<u16>,
    pub edge_port: Option<u16>,
    pub lanca_zones: Option<Vec<String>>,
    /// Tests: stop `init` after this step, as a crash would (nothing is cleaned up).
    #[cfg(feature = "testkit")]
    #[doc(hidden)]
    pub stop_after: Option<InitStep>,
}

#[cfg(feature = "testkit")]
impl InitOptions {
    /// The error that stops `init` after `step`, if a test asked for it.
    fn stop_at(&self, step: InitStep) -> Result<(), ExitError> {
        if self.stop_after == Some(step) {
            return Err(fail(format!("init stopped after {step:?} (test)")));
        }
        Ok(())
    }
}

/// What `init` made.
#[derive(Clone, Debug)]
pub struct InitOutcome {
    pub marker: Marker,
    /// The first admin password: printed once and written to `initial-password`.
    pub password: String,
    pub fingerprint: String,
    pub identity_preplaced: bool,
    /// True when an interrupted `init` was cleaned up first.
    pub restarted: bool,
}

/// `init`'s steps, for tests that cut it off part-way.
#[cfg(feature = "testkit")]
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InitStep {
    InitFileWritten,
    DirsCreated,
    DatabasesCreated,
    IdentityWritten,
    LanCaWritten,
    SecretsKeyWritten,
    PasswordWritten,
    MarkerWritten,
}

/// Every [`InitStep`], in order.
#[cfg(feature = "testkit")]
#[doc(hidden)]
pub const INIT_STEPS: &[InitStep] = &[
    InitStep::InitFileWritten,
    InitStep::DirsCreated,
    InitStep::DatabasesCreated,
    InitStep::IdentityWritten,
    InitStep::LanCaWritten,
    InitStep::SecretsKeyWritten,
    InitStep::PasswordWritten,
    InitStep::MarkerWritten,
];

/// A failure of `init` that another try may not meet: its service tries again.
fn fail(msg: impl Into<String>) -> ExitError {
    ExitError::failed(msg)
}

/// A refusal of `init`, for what it was asked or what the directory holds: its service doesn't try again.
fn refuse(msg: impl Into<String>) -> ExitError {
    ExitError::config(msg)
}

fn validate_init_settings(opts: &InitOptions) -> Result<crate::settings::Settings, ExitError> {
    let mut settings = crate::settings::Settings::default();
    if let Some(p) = opts.web_port {
        settings.web.port = p;
    }
    if let Some(addresses) = &opts.web_addresses {
        settings.web.addresses = crate::settings::normalize_web_addresses(addresses)
            .map_err(|e| refuse(format!("--web-addresses: {e}")))?;
    }
    if let Some(p) = opts.downloads_port {
        settings.downloads.port = p;
    }
    if let Some(p) = opts.metrics_port {
        settings.metrics.enabled = true;
        settings.metrics.port = p;
    }
    if let Some(p) = opts.edge_port {
        settings.edge_api.port = p;
    }
    if let Some(z) = &opts.lanca_zones {
        settings.lanca.zones =
            lanca::normalize_zones(z).map_err(|e| refuse(format!("--lanca-zones: {e}")))?;
        settings.edge_dns.name = crate::settings::EdgeDnsSettings::default_name(&settings.lanca.zones);
    }
    let issues = crate::settings::validate(&settings);
    if let Some((k, m)) = issues.first() {
        return Err(refuse(format!("{k}: {m}")));
    }
    Ok(settings)
}

fn ensure_init_dir(dir: &Path) -> Result<(), ExitError> {
    match fs::metadata(dir) {
        Ok(m) if m.is_dir() => Ok(()),
        Ok(_) => Err(refuse(format!("{} is not a directory", dir.display()))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(dir).map_err(|e| fail(format!("cannot create {}: {e}", dir.display())))?;
            // 0750, whatever the umask (storage.md §2); an existing directory keeps its mode.
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o750))
                .map_err(|e| fail(format!("cannot set the mode of {}: {e}", dir.display())))?;
            Ok(())
        }
        Err(e) => Err(fail(format!("cannot inspect {}: {e}", dir.display()))),
    }
}

struct PreparedInitDir {
    interrupted: bool,
    preplaced: bool,
    id_dir: PathBuf,
}

fn prepare_init_contents(dir: &Path) -> Result<PreparedInitDir, ExitError> {
    // What's there?
    let cannot_read = |e: std::io::Error| fail(format!("cannot read {}: {e}", dir.display()));
    let mut entries: Vec<String> = fs::read_dir(dir)
        .map_err(cannot_read)?
        .map(|e| e.map(|e| e.file_name().to_string_lossy().into_owned()))
        .collect::<std::io::Result<_>>()
        .map_err(cannot_read)?;
    entries.sort();
    if entries.iter().any(|e| e == MARKER) {
        return Err(refuse(format!(
            "{} already holds a picket-core instance ({MARKER}); nothing was changed",
            dir.display()
        )));
    }
    let interrupted = entries.iter().any(|e| e == INIT_FILE);
    let prev_state: Option<InitState> = if interrupted {
        let bytes = fs::read(dir.join(INIT_FILE)).map_err(cannot_read)?;
        serde_json::from_slice(&bytes).ok()
    } else {
        None
    };
    let mut refused = Vec::new();
    for e in &entries {
        let allowed = if matches!(e.as_str(), "lost+found" | identity::IDENTITY_DIR) {
            fs::symlink_metadata(dir.join(e)).map_err(cannot_read)?.is_dir()
        } else {
            e == INIT_FILE || (interrupted && (INIT_CREATES.contains(&e.as_str()) || is_init_temp(e)))
        };
        if !allowed {
            refused.push(e);
        }
    }
    if !refused.is_empty() {
        return Err(refuse(format!(
            "{} is not empty: it holds {}; init accepts only an empty directory (or lost+found, a pre-placed \
             identity/, or an interrupted init's {INIT_FILE}); nothing was changed",
            dir.display(),
            refused
                .iter()
                .map(|s| format!("{s:?}"))
                .collect::<Vec<_>>()
                .join(", ")
        )));
    }

    // A pre-placed identity is kept; an incomplete one is refused. After an interrupted init,
    // identity/ counts as pre-placed only if that init said so (an unreadable init file means
    // the crash came before anything else was written, so identity/ is pre-placed).
    let id_dir = identity::identity_dir(dir);
    let id_present = match fs::metadata(&id_dir) {
        Ok(m) if m.is_dir() => fs::read_dir(&id_dir)
            .and_then(|mut entries| entries.next().transpose())
            .map_err(|e| fail(format!("cannot read {}: {e}", id_dir.display())))?
            .is_some(),
        Ok(_) => false,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => return Err(fail(format!("cannot inspect {}: {e}", id_dir.display()))),
    };
    let preplaced = match (&prev_state, id_present) {
        (_, false) => false,
        (Some(s), true) => s.identity_preplaced,
        (None, true) => true,
    };
    if preplaced {
        identity::check_preplaced(&id_dir).map_err(|e| {
            // Text that isn't UTF-8 is in the file, not a failed read.
            let unread = e
                .downcast_ref::<std::io::Error>()
                .is_some_and(|e| e.kind() != std::io::ErrorKind::InvalidData);
            let end = if unread { fail } else { refuse };
            end(format!(
                "the pre-placed {} is unusable ({e:#}); it needs core.key (Ed25519), with or without its core.crt; nothing was changed",
                id_dir.display()
            ))
        })?;
    }

    // Clean up an interrupted init: only what an init creates.
    if interrupted {
        for e in &entries {
            if INIT_CREATES.contains(&e.as_str()) || is_init_temp(e) {
                crate::recovery::remove_any(&dir.join(e))
                    .map_err(|err| fail(format!("cannot clean up {e}: {err:#}")))?;
            }
        }
        if id_present && !preplaced {
            crate::recovery::remove_any(&id_dir)
                .map_err(|err| fail(format!("cannot clean up identity/: {err:#}")))?;
        }
        #[expect(clippy::let_underscore_must_use, reason = "best-effort directory fsync")]
        let _ = crate::util::fsync_dir(dir);
    }
    Ok(PreparedInitDir {
        interrupted,
        preplaced,
        id_dir,
    })
}

/// Creates an instance.
pub fn init(opts: &InitOptions) -> Result<InitOutcome, ExitError> {
    let dir = &opts.data_dir;
    // Arguments first, so a bad one changes nothing.
    let settings = validate_init_settings(opts)?;
    ensure_init_dir(dir)?;
    let _lock = lock_data_dir(dir)?;
    let PreparedInitDir {
        interrupted,
        preplaced,
        id_dir,
    } = prepare_init_contents(dir)?;

    let io = |e: anyhow::Error| fail(format!("init failed: {e:#}"));

    // 1. The init file, first.
    let state = InitState {
        format: 1,
        started_at: crate::clock::host_now_ts(),
        identity_preplaced: preplaced,
    };
    write_durable(
        &dir.join(INIT_FILE),
        &serde_json::to_vec(&state).map_err(|e| io(e.into()))?,
    )
    .map_err(io)?;
    #[cfg(feature = "testkit")]
    opts.stop_at(InitStep::InitFileWritten)?;

    // 2. Directories.
    for d in DIRS {
        crate::util::ensure_dir(&dir.join(d)).map_err(io)?;
    }
    #[cfg(feature = "testkit")]
    opts.stop_at(InitStep::DirsCreated)?;

    // 3. Databases: schema, settings, system objects, the starter profile, the admin account.
    let password = crate::util::random_password(PASSWORD_LEN);
    let hash = crate::web::auth::hash_password(&password).map_err(io)?;
    create_databases(dir, &settings, &hash).map_err(io)?;
    #[cfg(feature = "testkit")]
    opts.stop_at(InitStep::DatabasesCreated)?;

    // 4. Identity (kept if pre-placed).
    let identity = if preplaced {
        match identity::check_preplaced(&id_dir).map_err(io)? {
            identity::Preplaced::Both => Identity::load(&id_dir).map_err(io)?,
            identity::Preplaced::KeyOnly => Identity::complete(&id_dir).map_err(io)?,
        }
    } else {
        Identity::create(&id_dir).map_err(io)?
    };
    #[cfg(feature = "testkit")]
    opts.stop_at(InitStep::IdentityWritten)?;

    // 5. LAN CA.
    let instance_id = crate::util::random_hex(16);
    LanCa::create(&lanca::lanca_dir(dir), &settings.lanca.zones, &instance_id).map_err(io)?;
    #[cfg(feature = "testkit")]
    opts.stop_at(InitStep::LanCaWritten)?;

    // 6. The secrets key (secrets are encrypted at rest by default).
    crate::config::secrets::SecretsKey::create(dir).map_err(io)?;
    #[cfg(feature = "testkit")]
    opts.stop_at(InitStep::SecretsKeyWritten)?;

    // 7. The first password's file (0600).
    crate::util::write_atomic(
        &dir.join(INITIAL_PASSWORD),
        format!("{password}\n").as_bytes(),
        0o600,
    )
    .map_err(io)?;
    #[cfg(feature = "testkit")]
    opts.stop_at(InitStep::PasswordWritten)?;

    // 8. The marker: temporary name, fsync, rename.
    let marker = Marker {
        format: MARKER_FORMAT,
        instance_id,
        created_at: crate::clock::host_now_ts(),
        created_by: picket_api::release_version().to_string(),
        confirmed_release: picket_api::release_version().to_string(),
    };
    crate::util::write_atomic(
        &dir.join(MARKER),
        &serde_json::to_vec_pretty(&marker).map_err(|e| io(e.into()))?,
        0o640,
    )
    .map_err(io)?;
    #[cfg(feature = "testkit")]
    opts.stop_at(InitStep::MarkerWritten)?;

    // 9. Done: the init file goes. The instance is complete without that too, and `run` removes it.
    if let Err(e) = fs::remove_file(dir.join(INIT_FILE)) {
        tracing::warn!("cannot remove {INIT_FILE}: {e}");
    }
    crate::util::fsync_dir(dir).map_err(io)?;

    Ok(InitOutcome {
        marker,
        password,
        fingerprint: identity.fingerprint,
        identity_preplaced: preplaced,
        restarted: interrupted,
    })
}

fn create_databases(dir: &Path, settings: &crate::settings::Settings, hash: &str) -> Result<()> {
    let core = DbOptions::core(dir);
    let metrics = DbOptions::metrics(dir);
    // Created empty and 0600 first, whatever the umask: SQLite gives its WAL and SHM files the
    // database file's mode (security.md §4: the argon2 hash and the configuration are private).
    for p in [&core.path, &metrics.path] {
        crate::util::write_private_new(p, b"")?;
    }
    schema::create_fresh(&core, &schema::CORE)?;
    schema::create_fresh(&metrics, &schema::METRICS)?;
    let mut conn = crate::db::open_connection(&core, 4096)?;
    let tx = conn.transaction()?;
    let now = crate::clock::host_now();
    let mut rows: Vec<crate::settings::RowChange> = vec![
        ("web.port".into(), Some(serde_json::json!(settings.web.port))),
        (
            "downloads.port".into(),
            Some(serde_json::json!(settings.downloads.port)),
        ),
        (
            "web.addresses".into(),
            Some(serde_json::json!(settings.web.addresses)),
        ),
        (
            "edge_api.port".into(),
            Some(serde_json::json!(settings.edge_api.port)),
        ),
        (
            "lanca.zones".into(),
            Some(serde_json::json!(settings.lanca.zones)),
        ),
    ];
    if settings.metrics.enabled {
        rows.push(("metrics.enabled".into(), Some(serde_json::json!(true))));
        rows.push((
            "metrics.port".into(),
            Some(serde_json::json!(settings.metrics.port)),
        ));
    }
    crate::config::system::ensure(&tx, now, dir)?;
    crate::config::store::write_profile(&tx, &crate::config::system::default_profile())?;
    crate::settings::write_rows(&tx, &rows)?;
    tx.execute(
        "INSERT INTO ui_account(name, password_argon2id, changed_at, initial_password) VALUES (?1, ?2, ?3, 1)",
        rusqlite::params![ADMIN, hash, crate::util::ts(&now)],
    )?;
    crate::config::journal::record(
        &tx,
        now,
        None,
        "init",
        crate::config::model::EntityKind::Settings,
        "settings",
        &serde_json::json!({"op": "create", "by": "init"}),
    )?;
    tx.commit()?;
    Ok(())
}

/// Temporary files `util::write_atomic` and `VACUUM INTO` leave for names init creates.
fn is_init_temp(name: &str) -> bool {
    if let Some(inner) = name.strip_prefix('.').and_then(|n| n.strip_suffix(".tmp")) {
        return INIT_CREATES.contains(&inner)
            || inner == INIT_FILE.trim_start_matches('.')
            || inner == MARKER;
    }
    false
}

/// Creates a file with `bytes` and makes it durable (file and directory fsync).
fn write_durable(path: &Path, bytes: &[u8]) -> Result<()> {
    #[expect(clippy::let_underscore_must_use, reason = "best-effort filesystem cleanup")]
    let _ = fs::remove_file(path);
    crate::util::write_private_new(path, bytes)?;
    if let Some(d) = path.parent() {
        crate::util::fsync_dir(d)?;
    }
    Ok(())
}

/// An exclusive lock on the data directory, held while a command uses it (`init`, `run`,
/// `passwd`, `edges add`): two processes never clean or write one directory at once.
/// It is an `flock` on the directory itself, so no lock file is left behind, and the kernel
/// releases it when the process ends, however it ends.
#[derive(Debug)]
pub struct DataDirLock {
    _dir: fs::File,
}

/// Takes the data directory's lock, or fails at once (exit 75) when another process holds it.
pub fn lock_data_dir(dir: &Path) -> Result<DataDirLock, ExitError> {
    let f =
        fs::File::open(dir).map_err(|e| ExitError::new(1, format!("cannot open {}: {e}", dir.display())))?;
    match rustix::fs::flock(&f, rustix::fs::FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => Ok(DataDirLock { _dir: f }),
        Err(e) if e == rustix::io::Errno::WOULDBLOCK => Err(ExitError::new(
            crate::error::EXIT_IN_USE,
            format!(
                "another picket-core process is using {} (it holds the directory's lock); stop it first; \
                 nothing was changed",
                dir.display()
            ),
        )),
        Err(e) => Err(ExitError::new(1, format!("cannot lock {}: {e}", dir.display()))),
    }
}

/// How to run a command that a message names: only core's user can read the data directory.
pub(crate) const AS_CORES_USER: &str =
    "as the user core runs as (with the Debian package: `sudo -u picket-core picket-core …`)";

/// Reads the marker, if any.
pub fn read_marker(dir: &Path) -> Result<Option<Marker>> {
    let marker = fs::read(dir.join(MARKER))
        .missing_as_none()
        .context("read the marker")?;
    marker
        .map(|b| serde_json::from_slice(&b).context("the marker is unreadable"))
        .transpose()
}

/// Check presence and shape before locking. An interrupted restore can leave a
/// trial marker here until the journal directs startup back to the parked data.
pub(crate) fn require_instance(dir: &Path) -> Result<Marker, ExitError> {
    let missing = || {
        ExitError::config(format!(
            "{} holds no picket-core instance (no {MARKER}); run `picket-core init --data-dir {}` {AS_CORES_USER} to create one, \
             or check --data-dir and that the data disk is mounted. picket-core run never creates an instance.",
            dir.display(),
            dir.display()
        ))
    };
    match read_marker(dir) {
        Ok(Some(m)) if m.format >= 1 && !m.instance_id.is_empty() => Ok(m),
        Ok(Some(_)) => Err(ExitError::config(format!(
            "{}/{MARKER} is malformed",
            dir.display()
        ))),
        Ok(None) => Err(missing()),
        Err(e) => {
            // A failed read says nothing about the marker.
            let code = if e.is::<std::io::Error>() {
                1
            } else {
                crate::error::EXIT_CONFIG
            };
            Err(ExitError::new(code, format!("{}: {e:#}", dir.display())))
        }
    }
}

/// Check the release floor before using the instance at `dir`.
pub fn require_marker(dir: &Path) -> Result<Marker, ExitError> {
    let marker = require_instance(dir)?;
    if let Some(why) = unsupported_release(&marker.confirmed_release) {
        let next = if picket_version::release_numbers(&marker.confirmed_release).is_some() {
            format!(". Nothing was changed. Install release {UPGRADE_FLOOR} and start it once, then this one")
        } else {
            String::new()
        };
        return Err(ExitError::config(format!("{}: {why}{next}", dir.display())));
    }
    Ok(marker)
}

/// Start-time cleanup (README §2, Restarts): temporary files and an `init` file a crash after
/// the marker left behind.
pub fn clean_at_start(dir: &Path) -> Result<()> {
    #[expect(clippy::let_underscore_must_use, reason = "best-effort filesystem cleanup")]
    let _ = fs::remove_file(dir.join(INIT_FILE));
    for d in ["tmp", "staging"] {
        let p = dir.join(d);
        match fs::metadata(&p) {
            Ok(m) if m.is_dir() => {
                for e in fs::read_dir(&p)?.flatten() {
                    #[expect(clippy::let_underscore_must_use, reason = "best-effort filesystem cleanup")]
                    let _ = crate::recovery::remove_any(&e.path());
                }
            }
            Ok(_) => anyhow::bail!("{} exists and is not a directory", p.display()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                crate::util::ensure_dir(&p)?;
            }
            Err(e) => return Err(e).with_context(|| format!("stat {}", p.display())),
        }
    }
    for d in DIRS {
        crate::util::ensure_dir(&dir.join(d))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts(d: &Path) -> InitOptions {
        InitOptions {
            data_dir: d.to_path_buf(),
            ..Default::default()
        }
    }

    /// What a check left when core was killed: a staged file, and a scratch folder with files in it.
    #[test]
    fn a_start_removes_the_files_of_checks_that_a_stop_cut_short() {
        let d = tempfile::tempdir().unwrap();
        let staging = d.path().join("staging");
        fs::create_dir_all(staging.join("scratch-p-1/unpacked")).unwrap();
        for file in [
            "feed-p-1.part",
            "scratch-p-1/a.db-wal",
            "scratch-p-1/unpacked/a.db",
        ] {
            fs::write(staging.join(file), "x").unwrap();
        }
        clean_at_start(d.path()).unwrap();
        assert_eq!(fs::read_dir(staging).unwrap().count(), 0);
    }

    #[test]
    fn the_floor_compares_only_the_release_a_build_belongs_to() {
        for v in [
            "1.0.2-build.3",
            "1.0.2-0",
            "1.0.2",
            "1.0.3-rc.1",
            "1.0.3",
            "2.0.0-a",
        ] {
            assert_eq!(below_floor(v, "1.0.2"), None, "{v}");
        }
        for v in ["1.0.1-build.9", "1.0.1", "0.9.9"] {
            let why = below_floor(v, "1.0.2").unwrap();
            assert_eq!(why, format!("release {v} is below the upgrade floor 1.0.2"));
        }
        for v in ["", "1.0.2-", "1.0.2+build.3", "1.0"] {
            assert!(
                below_floor(v, "1.0.2").unwrap().starts_with("unrecognized"),
                "{v}"
            );
        }
    }

    #[test]
    fn the_edges_name_follows_the_zones_given_at_init() {
        let d = tempfile::tempdir().unwrap();
        let zones = Some(vec!["corp.lan".into()]);
        init(&InitOptions {
            lanca_zones: zones,
            ..opts(d.path())
        })
        .unwrap();
        let c = rusqlite::Connection::open(d.path().join("core.db")).unwrap();
        let settings = crate::config::store::load_model(&c).unwrap().settings;
        assert_eq!(settings.edge_dns.name, "dns.corp.lan");
    }

    /// systemd leaves core stopped after exit 78, so that is for what a restart can't change: a read
    /// that failed says nothing about the instance.
    #[test]
    fn a_failed_read_of_the_instance_lets_the_service_start_again() {
        let code = |dir: &Path| require_marker(dir).unwrap_err().code;
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("core");
        assert_eq!(code(&dir), crate::error::EXIT_CONFIG, "no marker");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(MARKER), "{").unwrap();
        assert_eq!(code(&dir), crate::error::EXIT_CONFIG, "malformed");
        // A folder can't be read as a file, which is no word on whether there is a marker.
        fs::remove_file(dir.join(MARKER)).unwrap();
        fs::create_dir(dir.join(MARKER)).unwrap();
        assert_eq!(code(&dir), 1);
        // Below a file nothing can be looked up.
        let file = d.path().join("file");
        fs::write(&file, "x").unwrap();
        assert_eq!(schema::check_core(&file).unwrap_err().code, 1);
    }

    /// `init`'s service tries again after a failed read, which says nothing about what the directory
    /// holds: here a name it can't look into, for a file an interrupted `init` left.
    #[test]
    fn a_failed_read_lets_init_be_tried_again() {
        let d = tempfile::tempdir().unwrap();
        fs::create_dir(d.path().join(INIT_FILE)).unwrap();
        fs::write(d.path().join("core.db"), "x").unwrap();
        assert_eq!(init(&opts(d.path())).unwrap_err().code, 1);
        assert_eq!(fs::read(d.path().join("core.db")).unwrap(), b"x");
        let zones = Some(vec!["not a zone".into()]);
        let refused = init(&InitOptions {
            lanca_zones: zones,
            ..opts(d.path())
        });
        assert_eq!(refused.unwrap_err().code, crate::error::EXIT_CONFIG);
    }

    #[test]
    fn init_empty_dir() {
        let d = tempfile::tempdir().unwrap();
        let out = init(&opts(d.path())).unwrap();
        assert_eq!(out.password.len(), PASSWORD_LEN);
        assert!(!out.restarted);
        let m = require_marker(d.path()).unwrap();
        assert_eq!(m, out.marker);
        assert!(!d.path().join(INIT_FILE).exists());
        let pw = fs::read_to_string(d.path().join(INITIAL_PASSWORD)).unwrap();
        assert_eq!(pw.trim(), out.password);
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(d.path().join(INITIAL_PASSWORD))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        for f in [
            "core.db",
            "metrics.db",
            "identity/core.key",
            "lanca/ca.key",
            "secrets.key",
            "logs",
            "blobs",
            "tmp",
        ] {
            assert!(d.path().join(f).exists(), "{f}");
        }
        // security.md §4, storage.md §2: private whatever the umask.
        for (f, want) in [
            ("core.db", 0o600),
            ("metrics.db", 0o600),
            ("identity/core.key", 0o600),
            ("lanca/ca.key", 0o600),
            ("secrets.key", 0o600),
            ("logs", 0o750),
            ("tmp", 0o750),
        ] {
            let mode = fs::metadata(d.path().join(f)).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, want, "{f}");
        }
        // A second init refuses: the marker is there.
        let e = init(&opts(d.path())).unwrap_err();
        assert!(e.message.contains(MARKER), "{}", e.message);
    }

    #[test]
    fn init_creates_a_missing_directory_0750() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("new");
        init(&opts(&dir)).unwrap();
        let mode = fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o750);
    }

    #[test]
    fn refusals_change_nothing() {
        let d = tempfile::tempdir().unwrap();
        fs::write(d.path().join("stray.txt"), b"x").unwrap();
        let e = init(&opts(d.path())).unwrap_err();
        assert_ne!(e.code, 0);
        assert!(e.message.contains("stray.txt"));
        let names: Vec<_> = fs::read_dir(d.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names.len(), 1);
    }

    #[test]
    fn allowed_leftovers_must_be_directories() {
        // core.md §13: `lost+found` and a pre-placed `identity/` are directories; a file by
        // either name is something else, refused before anything changes.
        for name in ["identity", "lost+found"] {
            let d = tempfile::tempdir().unwrap();
            fs::write(d.path().join(name), b"x").unwrap();
            let e = init(&opts(d.path())).unwrap_err();
            assert_ne!(e.code, 0);
            assert!(e.message.contains(name), "{}", e.message);
            let names: Vec<_> = fs::read_dir(d.path())
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
            assert_eq!(names, vec![name.to_string()], "nothing changed");
        }
    }

    #[test]
    fn preplaced_key_alone_gets_a_certificate() {
        // The pin is the key's SPKI, so a deployment may pre-place just the key.
        let d = tempfile::tempdir().unwrap();
        let (id, key_pem) = Identity::generate().unwrap();
        let idir = identity::identity_dir(d.path());
        fs::create_dir(&idir).unwrap();
        fs::write(idir.join(identity::KEY_FILE), key_pem).unwrap();
        let out = init(&opts(d.path())).unwrap();
        assert!(out.identity_preplaced);
        assert_eq!(out.fingerprint, id.fingerprint);
        assert_eq!(Identity::load(&idir).unwrap().fingerprint, id.fingerprint);
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(idir.join(identity::CERT_FILE))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn preplaced_certificate_without_its_key_is_refused() {
        let d = tempfile::tempdir().unwrap();
        let (id, _) = Identity::generate().unwrap();
        let idir = identity::identity_dir(d.path());
        fs::create_dir(&idir).unwrap();
        fs::write(idir.join(identity::CERT_FILE), &id.cert_pem).unwrap();
        let e = init(&opts(d.path())).unwrap_err();
        assert!(e.message.contains("identity"), "{}", e.message);
        let names: Vec<_> = fs::read_dir(d.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names.len(), 1, "nothing changed");
    }

    #[test]
    fn no_marker_is_78() {
        let d = tempfile::tempdir().unwrap();
        let e = require_marker(d.path()).unwrap_err();
        assert_eq!(e.code, 78);
        assert!(e.message.contains(&d.path().display().to_string()));
    }
}
