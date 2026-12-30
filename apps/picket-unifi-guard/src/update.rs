//! Updates the guard of a gateway, and goes back by itself if the new version is bad.
//!
//! `update` copies the installed guard, the *proven* one, and the new one to `update/` and starts
//! [`UPDATE_UNIT`]. That runs a copy of the proven guard as the *judge*, so a version never judges
//! itself. The judge installs the new guard and compares what is wrong then with what was wrong
//! before ([`wait_until_good`]). Some faults show only at a boot (#2357), so the trial stays open until the
//! next one: the judge starts first, loads the proven guard's rules, and lets the new guard start. If
//! that boot isn't shown to be good, the judge goes back, at the latest before the next boot's network.
//!
//! The rules stay in the kernel all along: they are only ever replaced, by the `apply` of one of the two
//! guards. Going back is the proven guard's own `install`, which writes its units and its entries in the
//! ledger.
//!
//! What another version of the guard, or the edge, relies on (`docs/edge-release.md` says how it may change):
//! - the commands `--version`, `apply`, `apply --dry-run`, `install`, `install --no-enable` and
//!   `update --from <file> [--no-wait]`, and that they fail with an exit code;
//! - the names of the units, of `update/` and of [`RESULT`], with its fields.
//!
//! `update/trial.json` is the judge's alone.

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use picket_unifi::ledger::sha256_hex;
use serde::{Deserialize, Serialize};

use crate::boots;
use crate::check::traffic_faults;
use crate::command::system_command;
use crate::config::{GuardConfig, Role, load_config};
use crate::csp::{atomic_write_0644, atomic_write_bytes_0644, atomic_write_bytes_with_mode};
use crate::install::{
    BIN_NAME, CHECK_TIMER, CHECK_UNIT, FILES_UNIT, GUARD_UNIT, WATCH_UNIT, render_unit_update,
};
use crate::state::{STATE_FILENAME, load_ledger, state_path_for};

/// Written for a trial only, and removed with it.
pub const UPDATE_UNIT: &str = "picket-unifi-guard-update.service";
/// Next to `egress.json`, like [`RESULT`].
const DIR: &str = "update";
/// How the last update ended, or that it waits for a restart. Read by the edge.
pub const RESULT: &str = "update.json";
/// UniFi's network service. It gives up after a few failed starts.
const UNIFI_NETWORK_UNIT: &str = "udapi-server.service";

/// How long the gateway's networks wait at most for a step of the judge at boot.
const BOOT_STEP: Duration = Duration::from_secs(45);
const STEP: Duration = Duration::from_secs(150);
/// A little longer than systemd gives a check.
const CHECK_LIMIT: Duration = Duration::from_secs(11 * 60);
/// When a boot is first judged. UniFi has set its networks up by then, and the guard has checked itself.
const BOOTED: Duration = Duration::from_secs(180);
/// How long the new guard has to become good, after its installation and after a boot.
const SETTLE: Duration = Duration::from_secs(5 * 60);
const RETRY: Duration = Duration::from_secs(20);

const NO_LAN: &str = "no LAN network has an address";
const CUT_OFF: &str = "the update was cut off before it was shown to be good";

/// What the judge needs of the gateway.
pub trait Host {
    /// Runs `program` and returns what it printed, or why it failed.
    fn run(&self, program: &Path, args: &[&str], limit: Duration) -> Result<String>;
    fn boot_id(&self) -> Result<String>;
    fn uptime(&self) -> Duration;
    fn pause(&self, time: Duration);
    fn lan_has_address(&self, cfg: &GuardConfig) -> Result<bool>;
    /// What is wrong with the traffic, and whether every probe had a result ([`traffic_faults`]).
    fn traffic_faults(&self, cfg: &GuardConfig) -> Result<(BTreeSet<String>, bool)>;
    /// Lets systemd start what waits for the judge: at boot the guard, and then the networks.
    fn ready(&self);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Phase {
    /// Nothing is changed yet.
    Prepared,
    Switching,
    /// The new guard works. It has yet to go through a boot.
    Restart,
    /// It is in that boot.
    Booted,
    GoingBack,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Trial {
    version: String,
    /// SHA-256 of the new guard.
    sha256: String,
    phase: Phase,
    /// The boot of the installation, then that of the trial.
    boot_id: String,
    /// What was wrong with the proven guard already. `None` until the judge looked.
    before: Option<BTreeSet<String>>,
    /// What is wrong with the new guard. Without it, a trial that ends was only cut off.
    reason: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    /// It works, and waits for the next restart of the gateway.
    Trial,
    Ok,
    /// Its installation was cut off once, as by a power cut. It may be tried again.
    Interrupted,
    /// The guard from before is back. This version isn't to be tried again by itself.
    Failed,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Outcome {
    pub version: String,
    pub state: State,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl std::fmt::Display for Outcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let state = match self.state {
            State::Trial => "works, waits for the next restart",
            State::Ok => "installed",
            State::Interrupted => "cut off, may be tried again",
            State::Failed => "failed",
        };
        write!(f, "{}: {state}", self.version)?;
        self.reason.as_ref().map_or(Ok(()), |why| write!(f, ": {why}"))
    }
}

/// Where an installed guard is: everything but its units lies next to its configuration.
pub struct Paths {
    config: PathBuf,
    dir: PathBuf,
    systemd: PathBuf,
}

impl Paths {
    pub fn new(config: &Path, systemd: &Path) -> Result<Self> {
        let config = crate::install::normalize_absolute(config)?;
        let dir = config.parent().context("the configuration has no directory")?;
        Ok(Self {
            dir: dir.to_path_buf(),
            systemd: systemd.to_path_buf(),
            config,
        })
    }

    fn installed(&self) -> PathBuf {
        self.dir.join(BIN_NAME)
    }

    fn update(&self, name: &str) -> PathBuf {
        self.dir.join(DIR).join(name)
    }

    fn judge(&self) -> PathBuf {
        self.update("judge")
    }

    fn proven(&self) -> PathBuf {
        self.update("proven")
    }

    fn candidate(&self) -> PathBuf {
        self.update("candidate")
    }

    fn trial(&self) -> Result<Option<Trial>> {
        let path = self.update("trial.json");
        match fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map(Some)
                .with_context(|| format!("cannot read {}", path.display())),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(err).with_context(|| format!("cannot read {}", path.display())),
        }
    }

    fn save(&self, trial: &Trial) -> Result<()> {
        atomic_write_bytes_0644(&self.update("trial.json"), &serde_json::to_vec(trial)?)
    }

    pub fn outcome(&self) -> Option<Outcome> {
        serde_json::from_slice(&fs::read(self.dir.join(RESULT)).ok()?).ok()
    }

    fn report(&self, version: &str, state: State, reason: Option<String>) {
        let outcome = Outcome {
            version: version.to_string(),
            state,
            reason,
        };
        println!("Update to {outcome}");
        let written = serde_json::to_vec(&outcome)
            .map_err(anyhow::Error::from)
            .and_then(|bytes| atomic_write_bytes_0644(&self.dir.join(RESULT), &bytes));
        warn("cannot save the result", written);
    }

    /// The guard that prepares an update instead of `this` program: the installed one, or the one it
    /// would go back to while it is itself on trial. `None` if that can't.
    pub fn proven_guard(&self, host: &dyn Host, this: &Path) -> Option<PathBuf> {
        let on_trial = self.trial().is_ok_and(|trial| trial.is_some()) && fs::metadata(self.proven()).is_ok();
        let proven = if on_trial { self.proven() } else { self.installed() };
        let other = fs::canonicalize(&proven).ok()? != fs::canonicalize(this).ok()?;
        (other && host.run(&proven, &["update", "--help"], BOOT_STEP).is_ok()).then_some(proven)
    }

    /// Whether the guard starts at boot. Somebody who lifts it disables its unit.
    fn enabled(&self) -> bool {
        let Ok(entries) = fs::read_dir(&self.systemd) else {
            return true;
        };
        entries.flatten().any(|entry| {
            entry.path().extension() == Some(OsStr::new("wants"))
                && fs::symlink_metadata(entry.path().join(GUARD_UNIT)).is_ok()
        })
    }
}

fn warn(what: &str, result: Result<impl Sized>) {
    if let Err(err) = result {
        eprintln!("WARNING: {what}: {err:#}");
    }
}

fn sha256(path: &Path) -> Result<String> {
    let bytes = fs::read(path).with_context(|| format!("cannot read {}", path.display()))?;
    Ok(sha256_hex(&bytes))
}

fn copy(from: &Path, to: &Path, mode: u32) -> Result<()> {
    let bytes = fs::read(from).with_context(|| format!("cannot read {}", from.display()))?;
    atomic_write_bytes_with_mode(to, &bytes, mode, None, || Ok(()))
}

/// Runs the guard in `binary` with this gateway's configuration.
fn guard(host: &dyn Host, paths: &Paths, binary: &Path, args: &[&str], limit: Duration) -> Result<String> {
    let config = paths.config.to_string_lossy();
    let args: Vec<&str> = ["--config", &config]
        .into_iter()
        .chain(args.iter().copied())
        .collect();
    host.run(binary, &args, limit)
}

fn systemctl(host: &dyn Host, args: &[&str]) -> Result<String> {
    host.run(Path::new("systemctl"), args, STEP)
}

/// Prepares the update to the guard in `from` and starts the judge. `Ok(false)` if there is nothing to do.
pub fn prepare(host: &dyn Host, paths: &Paths, from: &Path) -> Result<bool> {
    let cfg = load_config(&paths.config)?;
    if cfg.role != Role::Gateway {
        bail!("an access point's guard is updated by the edge, or with `install --role ap`");
    }
    if !paths.enabled() || systemctl(host, &["is-active", GUARD_UNIT]).is_err() {
        bail!("the guard isn't installed here or is switched off; `install` sets it up");
    }
    if systemctl(host, &["is-active", UPDATE_UNIT]).is_ok() {
        bail!("an update is still being judged; try again once {UPDATE_UNIT} has ended");
    }
    let version = |binary: &Path| -> Result<String> {
        let out = host.run(binary, &["--version"], BOOT_STEP)?;
        let version = out.split_whitespace().last().context("it prints no version")?;
        Ok(version.to_string())
    };
    let new = version(from).with_context(|| format!("cannot use {}", from.display()))?;
    if version(&paths.installed()).is_ok_and(|installed| installed == new) {
        println!("The guard {new} is installed already.");
        return Ok(false);
    }
    if let Err(err) = guard(host, paths, from, &["apply", "--dry-run"], BOOT_STEP) {
        paths.report(
            &new,
            State::Failed,
            Some(format!("it can't use egress.json: {err:#}")),
        );
        bail!("the guard {new} can't use this configuration, so nothing was changed: {err:#}");
    }

    let open = paths.trial()?;
    let before = match &open {
        // The guard installed now is itself on trial, so the way back stays the one before it.
        Some(trial) if matches!(trial.phase, Phase::Restart | Phase::Booted) => trial.before.clone(),
        Some(trial) if trial.phase != Phase::Prepared => {
            bail!("the last update hasn't ended; start {UPDATE_UNIT} to finish it")
        }
        _ => {
            let dir = paths.dir.join(DIR);
            fs::create_dir_all(&dir).with_context(|| format!("cannot create {}", dir.display()))?;
            // The probes run it as another user.
            fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o755))?;
            copy(&paths.installed(), &paths.proven(), 0o755)?;
            // until-floor: 1.0.3: a guard of 1.0.2 can't judge, so the new one does.
            let can_judge = host
                .run(&paths.proven(), &["update", "--help"], BOOT_STEP)
                .is_ok();
            let judge = if can_judge {
                paths.proven()
            } else {
                from.to_path_buf()
            };
            copy(&judge, &paths.judge(), 0o755)?;
            // What the proven guard can read for sure.
            copy(&paths.config, &paths.update("egress.json"), 0o640)?;
            let state = state_path_for(&paths.config);
            if state.try_exists()? {
                copy(&state, &paths.update(STATE_FILENAME), 0o600)?;
            }
            None
        }
    };
    copy(from, &paths.candidate(), 0o755)?;
    paths.save(&Trial {
        version: new.clone(),
        sha256: sha256(&paths.candidate())?,
        phase: Phase::Prepared,
        boot_id: host.boot_id()?,
        before,
        reason: None,
    })?;
    let unit = render_unit_update(&paths.dir, &paths.config, &paths.judge())?;
    atomic_write_0644(&paths.systemd.join(UPDATE_UNIT), &unit)?;
    systemctl(host, &["daemon-reload"])?;
    // Before anything changes, so that a power cut finds it at the next boot.
    systemctl(host, &["enable", UPDATE_UNIT])?;
    systemctl(host, &["start", UPDATE_UNIT])?;
    println!("Updating the guard to {new}. `journalctl -u {UPDATE_UNIT}` shows how it goes.");
    Ok(true)
}

/// Waits for the judge to decide, or to leave the rest to the next boot.
pub fn wait(host: &dyn Host, paths: &Paths) -> Result<bool> {
    while systemctl(host, &["is-active", UPDATE_UNIT]).is_ok() {
        host.pause(Duration::from_secs(2));
    }
    let outcome = paths.outcome().context("the update left no result")?;
    match outcome.state {
        State::Ok => println!("The guard {} is installed.", outcome.version),
        State::Trial => println!(
            "The guard {} is installed and works. The one before it is kept until the gateway's next restart \
             went well.",
            outcome.version
        ),
        State::Interrupted | State::Failed => bail!(
            "the guard {} wasn't kept: {}",
            outcome.version,
            outcome.reason.as_deref().unwrap_or("no reason given")
        ),
    }
    Ok(true)
}

/// What [`UPDATE_UNIT`] runs, at once and at each boot while a trial is open.
pub fn judge(host: &dyn Host, paths: &Paths) -> Result<()> {
    let boot_id = host.boot_id()?;
    let mut trial = match paths.trial() {
        Ok(Some(trial)) => trial,
        Ok(None) => {
            host.ready();
            return end(host, paths);
        }
        // Nobody knows how far it got. The proven guard is right in every case.
        Err(err) => Trial {
            version: "unknown".to_string(),
            sha256: String::new(),
            phase: Phase::GoingBack,
            boot_id: String::new(),
            before: None,
            reason: Some(format!("{err:#}")),
        },
    };
    let is_installed = |sha256_of: &str| sha256(&paths.installed()).is_ok_and(|now| now == sha256_of);
    // Somebody lifted the guard or installed another one meanwhile. That stays.
    let settled = matches!(trial.phase, Phase::Restart | Phase::Booted);
    if !paths.enabled() || (settled && !is_installed(&trial.sha256)) {
        host.ready();
        return end(host, paths);
    }

    let rebooted = trial.boot_id != boot_id;
    if rebooted {
        load_proven_rules(host, paths);
    }
    let same_as_before = sha256(&paths.proven()).is_ok_and(|proven| is_installed(&proven));
    match trial.phase {
        Phase::Prepared if !rebooted => {
            host.ready();
            return switch(host, paths, trial);
        }
        Phase::Prepared if same_as_before => {
            host.ready();
            return end(host, paths);
        }
        Phase::Restart if !rebooted => {
            host.ready();
            return Ok(());
        }
        Phase::Restart => {
            trial.phase = Phase::Booted;
            trial.boot_id = boot_id;
            // Unless that is on the disk, a bad boot would be tried for ever.
            match paths.save(&trial) {
                Ok(()) => {
                    host.ready();
                    return prove(host, paths, trial);
                }
                Err(err) => eprintln!("WARNING: not trying the new guard: {err:#}"),
            }
        }
        Phase::Booted if !rebooted => {
            host.ready();
            return prove(host, paths, trial);
        }
        // It came up once already, and then it hung, or was cut off. Trying that again takes somebody
        // who is there: the next version, or `update` by hand.
        Phase::Booted => {
            trial
                .reason
                .get_or_insert_with(|| "the gateway restarted twice before it was shown to be good".into());
        }
        Phase::Prepared | Phase::Switching | Phase::GoingBack => {}
    }
    if rebooted {
        // The rest needs a running system.
        put_proven_files_back(host, paths, &mut trial);
        host.ready();
        wait_until_booted(host);
    } else {
        host.ready();
    }
    go_back(host, paths, trial, false)
}

/// Loads the rules of the guard that is known to work, before the one on trial starts. If that crashes,
/// hangs or can't read its configuration, the gateway's own traffic is blocked all the same.
fn load_proven_rules(host: &dyn Host, paths: &Paths) {
    let saved = paths.update("egress.json");
    let loaded = guard(host, paths, &paths.proven(), &["apply"], BOOT_STEP).or_else(|err| {
        eprintln!("WARNING: trying the configuration from before the update: {err:#}");
        let args = ["--config", &saved.to_string_lossy(), "apply"];
        host.run(&paths.proven(), &args, BOOT_STEP)
    });
    warn(
        "cannot load the rules of the guard from before the update",
        loaded,
    );
}

/// At boot, before the guard starts: its binary and units from before the update.
fn put_proven_files_back(host: &dyn Host, paths: &Paths, trial: &mut Trial) {
    trial.phase = Phase::GoingBack;
    warn("cannot save the state of the update", paths.save(trial));
    let dir = paths.dir.to_string_lossy();
    let install = ["install", "--dir", &dir, "--no-enable"];
    let back = guard(host, paths, &paths.proven(), &install, BOOT_STEP).or_else(|err| {
        eprintln!("WARNING: putting only the binary back: {err:#}");
        copy(&paths.proven(), &paths.installed(), 0o755).map(|()| String::new())
    });
    warn("cannot put the guard from before the update back", back);
    warn(
        "cannot reload the units",
        host.run(Path::new("systemctl"), &["daemon-reload"], BOOT_STEP),
    );
}

fn wait_until_booted(host: &dyn Host) {
    host.pause(BOOTED.saturating_sub(host.uptime()));
}

fn switch(host: &dyn Host, paths: &Paths, mut trial: Trial) -> Result<()> {
    if trial.before.is_none() {
        let (mut before, _) = traffic(host, paths);
        before.extend(faults(host, paths, &BTreeSet::new()));
        if !before.is_empty() {
            println!("Wrong before the update already: {}", join(&before));
        }
        trial.before = Some(before);
    }
    trial.phase = Phase::Switching;
    paths.save(&trial)?;
    match start_guard(host, paths, &paths.candidate()).and_then(|()| wait_until_good(host, paths, &mut trial))
    {
        Ok(()) => {
            systemctl(host, &["start", CHECK_TIMER])?;
            trial.phase = Phase::Restart;
            trial.reason = None;
            paths.save(&trial)?;
            paths.report(&trial.version, State::Trial, None);
            Ok(())
        }
        Err(err) => {
            trial.reason = Some(format!("{err:#}"));
            go_back(host, paths, trial, false)
        }
    }
}

/// Judges the boot with the new guard.
fn prove(host: &dyn Host, paths: &Paths, mut trial: Trial) -> Result<()> {
    wait_until_booted(host);
    // Only then is it clear how often systemd had to start it.
    match wait_until_good(host, paths, &mut trial).and_then(|()| started_at_once(host)) {
        Ok(()) => {
            paths.report(&trial.version, State::Ok, None);
            end(host, paths)
        }
        Err(err) => {
            let reason = format!("{err:#}");
            let lan_lost = reason.contains(NO_LAN);
            trial.reason = Some(format!("after a restart: {reason}"));
            go_back(host, paths, trial, lan_lost)
        }
    }
}

/// systemd starts a guard that failed again after some seconds, when the networks are up already. At this
/// boot the judge had loaded rules. At the next one there would be none meanwhile.
fn started_at_once(host: &dyn Host) -> Result<()> {
    let restarts = systemctl(host, &["show", "--property=NRestarts", "--value", GUARD_UNIT])?;
    if restarts.trim() != "0" {
        bail!("it didn't start at the first try");
    }
    Ok(())
}

/// Installs the guard in `binary` and starts it. The chains stay loaded meanwhile: `apply` replaces them.
fn start_guard(host: &dyn Host, paths: &Paths, binary: &Path) -> Result<()> {
    // A check or the watcher of the other version must not work on the same rules.
    for unit in [CHECK_TIMER, CHECK_UNIT, WATCH_UNIT] {
        warn(
            "cannot stop a unit of the guard",
            systemctl(host, &["stop", unit]),
        );
    }
    let install = ["install", "--dir", &paths.dir.to_string_lossy()];
    guard(host, paths, binary, &install, STEP).context("it can't be installed")?;
    systemctl(host, &["restart", GUARD_UNIT]).context("it can't load its rules")?;
    systemctl(host, &["restart", FILES_UNIT]).context("it can't write its files")?;
    systemctl(host, &["start", WATCH_UNIT]).context("its watcher doesn't start")?;
    Ok(())
}

fn go_back(host: &dyn Host, paths: &Paths, mut trial: Trial, lan_lost: bool) -> Result<()> {
    println!(
        "Going back to the guard from before: {}",
        trial.reason.as_deref().unwrap_or(CUT_OFF)
    );
    trial.phase = Phase::GoingBack;
    warn("cannot save the state of the update", paths.save(&trial));
    // At once, in case the new ones let traffic out. The rest takes some seconds.
    load_proven_rules(host, paths);
    warn(
        "cannot restore what the guard from before reads",
        restore_readable(host, paths),
    );
    let again = trial.reason.is_none()
        && paths
            .outcome()
            .is_none_or(|last| last.version != trial.version || last.state != State::Interrupted);
    let state = if again { State::Interrupted } else { State::Failed };
    let reason = trial.reason.unwrap_or_else(|| CUT_OFF.to_string());
    let back = start_guard(host, paths, &paths.proven());
    warn(
        "cannot start the check timer",
        systemctl(host, &["start", CHECK_TIMER]),
    );
    if let Err(err) = back {
        // The rules loaded last stay, and systemd starts the judge again.
        let reason = format!("{reason}. The guard from before doesn't start either: {err:#}");
        paths.report(&trial.version, State::Failed, Some(reason));
        return Err(err);
    }
    if lan_lost {
        // It may have given up at its start because of the new guard. Without a LAN network the gateway
        // serves nobody whom this could interrupt.
        warn(
            "cannot reset it",
            systemctl(host, &["reset-failed", UNIFI_NETWORK_UNIT]),
        );
        warn(
            "cannot restart UniFi's network service",
            systemctl(host, &["restart", UNIFI_NETWORK_UNIT]),
        );
    }
    paths.report(&trial.version, state, Some(reason));
    end(host, paths)
}

/// The new guard changes `egress.json` only when somebody asks it to, and an earlier guard refuses fields it
/// doesn't know. The newer files are kept next to the ones put back.
fn restore_readable(host: &dyn Host, paths: &Paths) -> Result<()> {
    let put_back = |name: &str, live: &Path, mode: u32| -> Result<()> {
        eprintln!(
            "WARNING: the guard from before can't read {}; its copy is back",
            live.display()
        );
        copy(live, &live.with_extension("json.newer"), mode)?;
        copy(&paths.update(name), live, mode)
    };
    if guard(host, paths, &paths.proven(), &["apply", "--dry-run"], BOOT_STEP).is_err() {
        put_back("egress.json", &paths.config, 0o640)?;
    }
    let state = state_path_for(&paths.config);
    if load_ledger(&state).is_err() {
        put_back(STATE_FILENAME, &state, 0o600)?;
    }
    Ok(())
}

/// Ends the trial. Without `trial.json` it is over, whatever is left of the rest.
fn end(host: &dyn Host, paths: &Paths) -> Result<()> {
    let trial = paths.update("trial.json");
    if let Err(err) = fs::remove_file(&trial)
        && err.kind() != std::io::ErrorKind::NotFound
    {
        return Err(err).with_context(|| format!("cannot remove {}", trial.display()));
    }
    warn(
        "cannot disable the judge",
        systemctl(host, &["disable", UPDATE_UNIT]),
    );
    remove_files(paths);
    warn("cannot reload the units", systemctl(host, &["daemon-reload"]));
    Ok(())
}

fn remove_files(paths: &Paths) {
    drop(fs::remove_file(paths.systemd.join(UPDATE_UNIT)));
    drop(fs::remove_dir_all(paths.dir.join(DIR)));
}

/// For `uninstall`: stops the judge, which would put a guard back, and forgets the trial.
pub fn forget(
    state_path: &Path,
    systemd: &Path,
    run_systemctl: &mut impl FnMut(&[&str]) -> Result<()>,
) -> Result<()> {
    let paths = Paths::new(&state_path.with_file_name("egress.json"), systemd)?;
    if paths.systemd.join(UPDATE_UNIT).try_exists()? {
        run_systemctl(&["disable", "--now", UPDATE_UNIT])?;
    }
    remove_files(&paths);
    drop(fs::remove_file(paths.dir.join(RESULT)));
    Ok(())
}

fn join(faults: &BTreeSet<String>) -> String {
    faults.iter().map(String::as_str).collect::<Vec<_>>().join("; ")
}

/// Waits until nothing is wrong that wasn't before the update.
fn wait_until_good(host: &dyn Host, paths: &Paths, trial: &mut Trial) -> Result<()> {
    let start = host.uptime();
    let before = trial.before.clone().unwrap_or_default();
    loop {
        // That comes from the rules, so no wait makes it better, and meanwhile the gateway's traffic gets
        // out, or nobody has DNS.
        let (traffic, conclusive) = traffic(host, paths);
        let new: BTreeSet<String> = traffic.difference(&before).cloned().collect();
        if !new.is_empty() {
            bail!("{}", join(&new));
        }
        let new: BTreeSet<String> = faults(host, paths, &before)
            .difference(&before)
            .cloned()
            .collect();
        let late = host.uptime().saturating_sub(start) >= SETTLE;
        // Without a route to the Internet the probes have no result. That is no fault, but worth a wait.
        if new.is_empty() && (conclusive || late) {
            return Ok(());
        }
        if late {
            bail!("{}", join(&new));
        }
        if !new.is_empty() && trial.reason.as_ref() != Some(&join(&new)) {
            println!("Not good yet: {}", join(&new));
            // For the next boot, if somebody ends this one because of it.
            trial.reason = Some(join(&new));
            warn("cannot save the state of the update", paths.save(trial));
        }
        host.pause(RETRY);
    }
}

/// What is wrong with the traffic, and whether the probes had a result.
fn traffic(host: &dyn Host, paths: &Paths) -> (BTreeSet<String>, bool) {
    load_config(&paths.config)
        .and_then(|cfg| host.traffic_faults(&cfg))
        .unwrap_or_else(|err| {
            eprintln!("WARNING: cannot test the traffic: {err:#}");
            (BTreeSet::new(), false)
        })
}

/// What else is wrong now, in words that stay the same from one look to the next. It ends early at a fault
/// that isn't `known`: the guard's check waits for the network.
fn faults(host: &dyn Host, paths: &Paths, known: &BTreeSet<String>) -> BTreeSet<String> {
    let mut faults = BTreeSet::new();
    for unit in [GUARD_UNIT, FILES_UNIT] {
        if systemctl(host, &["is-active", unit]).is_err() {
            faults.insert(format!("{unit} isn't active"));
        }
    }
    match load_config(&paths.config) {
        Ok(cfg) if host.lan_has_address(&cfg).unwrap_or(false) => {}
        Ok(_) => drop(faults.insert(NO_LAN.to_string())),
        Err(err) => drop(faults.insert(format!("{err:#}"))),
    }
    if faults.is_subset(known)
        && host
            .run(Path::new("systemctl"), &["start", CHECK_UNIT], CHECK_LIMIT)
            .is_err()
    {
        faults.insert("the guard's own check fails".to_string());
    }
    faults
}

/// This gateway.
pub struct Gateway;

impl Host for Gateway {
    fn run(&self, program: &Path, args: &[&str], limit: Duration) -> Result<String> {
        let what = format!("{} {}", program.display(), args.join(" "));
        let out = system_command(&program.to_string_lossy())
            .args(args)
            .limit(limit)
            .output()
            .with_context(|| format!("`{what}` failed"))?;
        let stderr = String::from_utf8_lossy(&out.stderr);
        if !out.status.success() {
            bail!("`{what}` failed ({}): {}", out.status, stderr.trim());
        }
        eprint!("{stderr}");
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    fn boot_id(&self) -> Result<String> {
        boots::boot_id()
    }

    fn uptime(&self) -> Duration {
        Duration::from_secs(crate::check::since_boot())
    }

    fn pause(&self, time: Duration) {
        std::thread::sleep(time);
    }

    fn lan_has_address(&self, cfg: &GuardConfig) -> Result<bool> {
        boots::lan_has_address(&cfg.lan_interfaces)
    }

    fn traffic_faults(&self, cfg: &GuardConfig) -> Result<(BTreeSet<String>, bool)> {
        traffic_faults(cfg)
    }

    fn ready(&self) {
        crate::watch::notify_systemd("READY=1");
    }
}

#[cfg(test)]
mod tests;
