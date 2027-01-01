//! Updates the guard of a gateway, and goes back by itself if the new version is bad.
//!
//! `update` copies the installed guard, the *proven* one, and the new one to `guard-update/` and starts
//! [`UPDATE_UNIT`]. That runs a copy of the proven guard as the *judge*, so a version never judges
//! itself. The judge installs the new guard and compares what is wrong then with what was wrong
//! before ([`wait_until_good`]). Some faults show only at a boot (#2357), so the trial stays open until the
//! next one: the judge starts first, loads the proven guard's rules, and lets the new guard start. If
//! that boot isn't shown to be good, the judge goes back, at the latest before the next boot's network. If only the
//! traffic couldn't be tested then, as without an Internet connection, the trial stays open until it can be.
//!
//! The rules stay in the kernel all along: they are only ever replaced, by the `apply` of one of the two
//! guards. Going back is the proven guard's own `install`, which writes its units and its entries in the
//! ledger.
//!
//! What another version of the guard, or the edge, relies on (`docs/edge-release.md` says how it may change):
//! - the commands `--version`, `apply`, `apply --dry-run`, `install`, `install --no-enable` and
//!   `update --from <file> [--no-wait]`, and that they fail with an exit code;
//! - the names of the units, of `guard-update/` and of [`RESULT`], with its fields;
//! - that the guard's unit is ordered before [`UNIFI_NETWORK_UNIT`].
//!
//! `guard-update/trial.json` is the judge's alone.

use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use picket_unifi::ledger::sha256_hex;
use picket_version::compare_versions;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::boots;
use crate::check::{Tested, traffic_faults};
use crate::command::system_command;
use crate::config::{GuardConfig, Role, load_config};
use crate::csp::{atomic_write_0644, atomic_write_bytes_0644, atomic_write_bytes_with_mode};
use crate::install::{
    BIN_NAME, CHECK_TIMER, CHECK_UNIT, FILES_UNIT, GUARD_UNIT, WATCH_UNIT, render_unit_update,
};
use crate::state::{
    STATE_FILENAME, acquire_controller_lock, acquire_state_file_lock, load_ledger_unlocked, state_path_for,
};

/// Written for a trial only, and removed with it.
pub const UPDATE_UNIT: &str = "picket-unifi-guard-update.service";
/// Next to `egress.json`, like [`RESULT`].
const DIR: &str = "guard-update";
/// How the last update ended, or that it waits for a restart. Read by the edge.
pub const RESULT: &str = "guard-update.json";
/// UniFi's network service. It gives up after a few failed starts.
const UNIFI_NETWORK_UNIT: &str = "udapi-server.service";

/// How long the gateway's networks wait at most for a step of the judge at boot.
const BOOT_STEP: Duration = Duration::from_secs(30);
/// For a guard to load its rules, also at boot: as long as its own unit gives it. Each call to iptables may wait
/// for the lock, and a guard that is stopped between the two families leaves one of them open.
const APPLY: Duration = Duration::from_secs(120);
/// How long after the first try to load the rules a further one may begin. The networks wait for that.
const TRY_AGAIN: Duration = Duration::from_secs(60);
const STEP: Duration = Duration::from_secs(150);
/// A little longer than systemd gives a check.
const CHECK_LIMIT: Duration = Duration::from_secs(11 * 60);
/// When a boot is first judged. UniFi has set its networks up by then, and the guard has checked itself.
const BOOTED: Duration = Duration::from_secs(180);
/// How long the new guard has to become good, after its installation and after a boot.
const SETTLE: Duration = Duration::from_secs(5 * 60);
const RETRY: Duration = Duration::from_secs(20);
/// UniFi replaces its tables now and then. The watcher puts the guard's rules back some seconds later.
const REPAIR: Duration = Duration::from_secs(10);

const NO_LAN: &str = "no LAN network has an address";
const CUT_OFF: &str = "the update was cut off before it was shown to be good";
const SWITCHED_OFF: &str = "Somebody switched the guard off";

/// What the judge needs of the gateway.
pub trait Host {
    /// Runs `program` and returns what it printed, or why it failed.
    fn run(&self, program: &Path, args: &[&str], limit: Duration) -> Result<String>;
    fn boot_id(&self) -> Result<String>;
    fn uptime(&self) -> Duration;
    fn pause(&self, time: Duration);
    fn lan_has_address(&self, cfg: &GuardConfig) -> Result<bool>;
    /// What is wrong with the traffic, and how much of it could be tested ([`traffic_faults`]).
    fn traffic_faults(&self, cfg: &GuardConfig) -> Result<(BTreeSet<String>, Tested)>;
    /// Lets systemd start what waits for the judge: at boot the guard, and then the networks.
    fn ready(&self);
}

type Json = serde_json::Map<String, serde_json::Value>;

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
    /// That boot was good, but no probe had a result. The guard's check starts the judge once one has
    /// ([`self_test_has_result`]). Otherwise the next boot is judged like the first.
    Untested,
    GoingBack,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Trial {
    version: String,
    /// SHA-256 of the new guard.
    sha256: String,
    /// And of the one installed when this was prepared.
    replaces: String,
    phase: Phase,
    /// The boot of the installation, then that of the trial.
    boot_id: String,
    /// What was wrong with the proven guard already. `None` until the judge looked.
    before: Option<BTreeSet<String>>,
    /// What is wrong with the new guard. Without it, a trial that ends was only cut off.
    reason: Option<String>,
    /// The installed guard came through a boot, in which only the traffic couldn't be tested.
    #[serde(default)]
    booted_once: bool,
}

impl Trial {
    /// Whether somebody installed another guard than the one this trial left. `installed` is its SHA-256.
    fn is_overtaken(&self, installed: &str) -> bool {
        match self.phase {
            Phase::Prepared => installed != self.replaces,
            Phase::Restart | Phase::Booted | Phase::Untested => installed != self.sha256,
            Phase::Switching | Phase::GoingBack => false,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    /// It works, and waits for the next restart of the gateway.
    Trial,
    Ok,
    /// It was cut off once, as by a power cut, or somebody switched the guard off. It may be tried again.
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
        read_json(&self.update("trial.json"))
    }

    fn save(&self, trial: &Trial) -> Result<()> {
        atomic_write_bytes_0644(&self.update("trial.json"), &serde_json::to_vec(trial)?)
    }

    pub fn outcome(&self) -> Result<Option<Outcome>> {
        read_json(&self.dir.join(RESULT))
    }

    fn report(&self, version: &str, state: State, reason: Option<String>) -> Result<()> {
        let outcome = Outcome {
            version: version.to_string(),
            state,
            reason,
        };
        println!("Update to {outcome}");
        atomic_write_bytes_0644(&self.dir.join(RESULT), &serde_json::to_vec(&outcome)?)
            .context("cannot save the result")
    }

    /// The guard that prepares an update instead of `this` program: the installed one, or while that is itself
    /// on trial its judge, which has to read what is prepared. `None` if that is this program, or can't.
    pub fn proven_guard(&self, host: &dyn Host, this: &Path) -> Result<Option<PathBuf>> {
        let proven = match self.trial()? {
            Some(_) => self.judge(),
            None => self.installed(),
        };
        let real = |path: &Path| {
            fs::canonicalize(path).with_context(|| format!("no guard is installed as {}", path.display()))
        };
        Ok((real(&proven)? != real(this)? && can_judge(&version(host, &proven)?)).then_some(proven))
    }

    /// Whether the guard starts at boot. Somebody who lifts it disables its unit.
    fn enabled(&self) -> bool {
        let Ok(mut entries) = fs::read_dir(&self.systemd) else {
            return true;
        };
        entries.any(|entry| {
            // Only what is surely gone was taken away by somebody.
            let Ok(entry) = entry else { return true };
            entry.path().extension() == Some(OsStr::new("wants"))
                && !matches!(fs::symlink_metadata(entry.path().join(GUARD_UNIT)),
                    Err(err) if err.kind() == ErrorKind::NotFound)
        })
    }
}

fn read_json<T: DeserializeOwned>(path: &Path) -> Result<Option<T>> {
    match fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map(Some)
            .with_context(|| format!("cannot read {}", path.display())),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err).with_context(|| format!("cannot read {}", path.display())),
    }
}

fn version(host: &dyn Host, binary: &Path) -> Result<String> {
    let out = host.run(binary, &["--version"], BOOT_STEP)?;
    let version = out.split_whitespace().last();
    Ok(version.context("it prints no version")?.to_string())
}

/// Whether a guard of this version has `update`. The floor doesn't settle it: a guard whose updates failed
/// stays older than the Picket beside it, so 1.0.2's can be on a gateway of any later release.
fn can_judge(version: &str) -> bool {
    compare_versions(version, "1.0.3") != Some(Ordering::Less)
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
    if cfg.basic {
        // An installation would end them, and with them what lets the networks come up.
        bail!(
            "the guard has its basic rules only; first go back to the full guard: `systemctl reload {GUARD_UNIT}`"
        );
    }
    if !paths.enabled() || systemctl(host, &["is-active", GUARD_UNIT]).is_err() {
        bail!("the guard isn't installed here or is switched off; `install` sets it up");
    }
    let unit = paths.systemd.join(GUARD_UNIT);
    let text = fs::read_to_string(&unit).with_context(|| format!("cannot read {}", unit.display()))?;
    let (installed, config) = (paths.installed(), &paths.config);
    let starts = format!(
        "ExecStart={} --config {} apply",
        installed.display(),
        config.display()
    );
    if !text.lines().any(|line| line == starts) {
        bail!(
            "{} doesn't start {} with {}; only a guard next to its configuration can be updated",
            unit.display(),
            installed.display(),
            config.display()
        );
    }
    let new = version(host, from)?;
    let old = version(host, &installed)?;
    if old == new {
        println!("The guard {new} is installed already.");
        return Ok(false);
    }
    if compare_versions(&new, &old) == Some(Ordering::Less) {
        // The result would name the older one, and the edge would offer the newer one again.
        bail!("the installed guard is {old}; to go back to {new}, run that one's `install`");
    }
    if let Err(err) = guard(host, paths, from, &["apply", "--dry-run"], BOOT_STEP) {
        paths.report(
            &new,
            State::Failed,
            Some(format!("it can't use egress.json: {err:#}")),
        )?;
        bail!("the guard {new} can't use this configuration, so nothing was changed: {err:#}");
    }

    // Of two at once, one would copy what the other's judge has just installed. Only now, as `apply` locks the
    // directory too.
    let one_at_a_time = fs::File::open(&paths.dir)?;
    one_at_a_time.try_lock().context("another update is starting")?;
    if systemctl(host, &["is-active", UPDATE_UNIT]).is_ok() {
        bail!("an update is still being judged; try again once {UPDATE_UNIT} has ended");
    }
    let replaces = sha256(&installed)?;
    let mut open = paths.trial()?;
    if open.as_ref().is_some_and(|trial| trial.is_overtaken(&replaces)) {
        // That one is the way back now.
        end(host, paths)?;
        open = None;
    }
    let before = match &open {
        // The guard installed now is itself on trial, so the way back stays the one before it.
        Some(trial) if !matches!(trial.phase, Phase::Switching | Phase::GoingBack) => trial.before.clone(),
        Some(_) => bail!("the last update hasn't ended; start {UPDATE_UNIT} to finish it"),
        None => {
            let dir = paths.dir.join(DIR);
            fs::create_dir_all(&dir).with_context(|| format!("cannot create {}", dir.display()))?;
            // The probes run it as another user.
            fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o755))?;
            copy(&installed, &paths.proven(), 0o755)?;
            let judge = if can_judge(&old) { &installed } else { from };
            copy(judge, &paths.judge(), 0o755)?;
            // What the proven guard can read for sure.
            copy(&paths.config, &paths.update("egress.json"), 0o640)?;
            let state = state_path_for(&paths.config);
            if state.try_exists()? {
                copy(&state, &paths.update(STATE_FILENAME), 0o600)?;
            }
            None
        }
    };
    let booted_once = open.is_some_and(|trial| trial.booted_once);
    copy(from, &paths.candidate(), 0o755)?;
    paths.save(&Trial {
        version: new.clone(),
        sha256: sha256(&paths.candidate())?,
        replaces,
        phase: Phase::Prepared,
        boot_id: host.boot_id()?,
        before,
        reason: None,
        booted_once,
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
    // In these two a trial waits for the gateway's next restart or a self-test, and no judge is missing.
    let waits = |trial: &Trial| matches!(trial.phase, Phase::Restart | Phase::Untested);
    if paths.trial()?.is_some_and(|trial| !waits(&trial)) {
        bail!("the judge was cut off; systemd starts it again (`journalctl -u {UPDATE_UNIT}`)");
    }
    let outcome = paths.outcome()?.context("the update left no result")?;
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
            replaces: String::new(),
            phase: Phase::GoingBack,
            boot_id: String::new(),
            before: None,
            reason: Some(format!("{err:#}")),
            booted_once: false,
        },
    };
    // Somebody lifted the guard. That stays.
    if !paths.enabled() {
        host.ready();
        let installed = paths.installed();
        let another =
            sha256(&installed).is_ok_and(|now| trial.is_overtaken(&now)) && version(host, &installed).is_ok();
        return if another {
            end(host, paths)
        } else {
            stay_off(host, paths, trial)
        };
    }
    let rebooted = trial.boot_id != boot_id;
    if rebooted {
        load_proven_rules(host, paths);
        // Now, as a guard that starts without one makes a new one.
        warn("cannot restore the ledger", restore_ledger(paths, false));
    }
    // Or installed another one, and not only the file is damaged.
    let installed = sha256(&paths.installed());
    if installed.as_ref().is_ok_and(|now| trial.is_overtaken(now))
        && version(host, &paths.installed()).is_ok()
    {
        host.ready();
        return end(host, paths);
    }
    let same_as_before = sha256(&paths.proven()).is_ok_and(|proven| installed.is_ok_and(|now| now == proven));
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
        Phase::Untested if !rebooted => {
            host.ready();
            return settle(host, paths, trial);
        }
        Phase::Restart | Phase::Untested => {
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
        // who is there: the next version, or `update` by hand. Unless it came through a boot before: then somebody
        // may be restarting the gateway to get its Internet connection back.
        Phase::Booted if trial.booted_once => {}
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
    go_back(host, paths, trial)
}

/// Loads the rules of the guard that is known to work, before the one on trial starts. If that crashes,
/// hangs or can't read its configuration, the gateway's own traffic is blocked all the same.
fn load_proven_rules(host: &dyn Host, paths: &Paths) {
    let load = |config: PathBuf| -> Result<()> {
        let args = ["--config", &config.to_string_lossy(), "apply"];
        host.run(&paths.proven(), &args, APPLY)?;
        if config == paths.config {
            // Somebody may have changed it since the update.
            let copied = copy(&config, &paths.update("egress.json"), 0o640);
            warn("cannot copy the configuration", copied);
        }
        Ok(())
    };
    let start = host.uptime();
    while let Err(err) = readable_config(host, paths).and_then(load) {
        eprintln!("WARNING: cannot load the rules of the guard from before the update: {err:#}");
        if host.uptime().saturating_sub(start) >= TRY_AGAIN {
            break;
        }
        host.pause(Duration::from_secs(5));
    }
}

/// The configuration for the proven guard. An earlier guard refuses fields it doesn't know. Then it is the last
/// one that it could read, but in the mode that is set now.
fn readable_config(host: &dyn Host, paths: &Paths) -> Result<PathBuf> {
    let reads = |config: &PathBuf| {
        let args = ["--config", &config.to_string_lossy(), "apply", "--dry-run"];
        host.run(&paths.proven(), &args, BOOT_STEP).is_ok()
    };
    if reads(&paths.config) {
        return Ok(paths.config.clone());
    }
    let saved = paths.update("egress.json");
    if let (Ok(Some(live)), Ok(Some(mut config))) =
        (read_json::<Json>(&paths.config), read_json::<Json>(&saved))
        && let Some(mode) = live.get("mode")
        && config.get("mode") != Some(mode)
    {
        config.insert("mode".to_string(), mode.clone());
        let with_mode = paths.update("egress.mode.json");
        let bytes = serde_json::to_vec_pretty(&config)?;
        atomic_write_bytes_with_mode(&with_mode, &bytes, 0o640, None, || Ok(()))?;
        if reads(&with_mode) {
            return Ok(with_mode);
        }
    }
    if reads(&saved) {
        return Ok(saved);
    }
    bail!("it can read neither egress.json nor the copy from before the update")
}

/// The binary and the units from before the update, without starting anything: at boot before the guard starts, or for
/// one that is switched off.
fn put_proven_files_back(host: &dyn Host, paths: &Paths, trial: &mut Trial) {
    trial.phase = Phase::GoingBack;
    make_room(paths);
    warn("cannot save the state of the update", paths.save(trial));
    warn(
        "cannot restore what the guard from before reads",
        restore_readable(host, paths),
    );
    warn(
        "cannot put the guard from before the update back",
        install_proven(host, paths, &["--no-enable"], BOOT_STEP),
    );
    warn(
        "cannot reload the units",
        host.run(Path::new("systemctl"), &["daemon-reload"], BOOT_STEP),
    );
}

/// On a full disk the guard from before can't be copied back. The copy of the new one, which isn't needed any
/// more, takes about as much.
fn make_room(paths: &Paths) {
    drop(fs::remove_file(paths.candidate()));
}

fn wait_until_booted(host: &dyn Host) {
    host.pause(BOOTED.saturating_sub(host.uptime()));
}

fn switch(host: &dyn Host, paths: &Paths, mut trial: Trial) -> Result<()> {
    if trial.before.is_none() {
        let (mut before, _) = traffic(host, paths);
        before.extend(faults(host, paths, None));
        if !before.is_empty() {
            println!("Wrong before the update already: {}", join(&before));
        }
        trial.before = Some(before);
    }
    // Before anything stops: if this can't be saved, the old units go on.
    trial.phase = Phase::Switching;
    paths.save(&trial)?;
    let stopped = stop_units(host, paths);
    if stopped.is_err() {
        for unit in [CHECK_TIMER, WATCH_UNIT] {
            warn("cannot start a unit", systemctl(host, &["start", unit]));
        }
    }
    if !paths.enabled() {
        return stay_off(host, paths, trial);
    }
    if let Err(err) = stopped {
        // Nothing is changed yet, and it says nothing about the new guard.
        paths.report(&trial.version, State::Interrupted, Some(format!("{err:#}")))?;
        if sha256(&paths.proven()).is_ok_and(|proven| proven == trial.replaces) {
            return end(host, paths);
        }
        // The installed one is still on trial itself.
        trial.version = version(host, &paths.installed())?;
        trial.sha256.clone_from(&trial.replaces);
        trial.phase = if trial.booted_once {
            Phase::Untested
        } else {
            Phase::Restart
        };
        return paths.save(&trial);
    }
    trial.booted_once = false;
    // The new guard would make one.
    warn("cannot restore the ledger", restore_ledger(paths, false));
    let before = trial.before.clone().unwrap_or_default();
    let started = load_guard(host, paths, &paths.candidate())
        .and_then(|()| new_traffic_faults(host, paths, &before))
        .map(|_| start_rest(host));
    match started.and_then(|()| wait_until_good(host, paths, &mut trial)) {
        // Tested or not: the next boot decides.
        Ok(_) => {
            systemctl(host, &["start", CHECK_TIMER])?;
            if !paths.enabled() {
                return stay_off(host, paths, trial);
            }
            trial.phase = Phase::Restart;
            trial.reason = None;
            paths.save(&trial)?;
            warn(
                "the edge won't know",
                paths.report(&trial.version, State::Trial, None),
            );
            Ok(())
        }
        Err(err) => {
            trial.reason = Some(format!("{err:#}"));
            go_back(host, paths, trial)
        }
    }
}

/// Judges the boot with the new guard.
fn prove(host: &dyn Host, paths: &Paths, mut trial: Trial) -> Result<()> {
    let good = watch_boot(host, paths, &trial)
        .and_then(|()| wait_until_good(host, paths, &mut trial))
        // Only then is it clear how often systemd had to start it.
        .and_then(|tested| started_in_time(host).map(|()| tested));
    match good {
        Ok(_) if !paths.enabled() => stay_off(host, paths, trial),
        Ok(Tested::Nothing) => {
            trial.phase = Phase::Untested;
            trial.booted_once = true;
            trial.reason = None;
            paths.save(&trial)?;
            let why = "or for the first self-test with a result, as there was none after the last restart";
            warn(
                "nobody will know why",
                report_boot(paths, &trial, State::Trial, Some(why.to_string())),
            );
            Ok(())
        }
        Ok(_) => accept(host, paths, &trial),
        Err(err) => {
            trial.reason = Some(format!("after a restart: {err:#}"));
            go_back(host, paths, trial)
        }
    }
}

/// Tests the traffic that couldn't be tested after the boot. All else was good then, and what is wrong with it now
/// may have another cause.
fn settle(host: &dyn Host, paths: &Paths, mut trial: Trial) -> Result<()> {
    let known = trial.before.clone().unwrap_or_default();
    match lasting_traffic_faults(host, paths, &known) {
        Ok(_) if !paths.enabled() => stay_off(host, paths, trial),
        Ok(Tested::Nothing) => Ok(()),
        Ok(_) => accept(host, paths, &trial),
        Err(err) => {
            trial.reason = Some(format!("once the traffic could be tested: {err:#}"));
            go_back(host, paths, trial)
        }
    }
}

fn accept(host: &dyn Host, paths: &Paths, trial: &Trial) -> Result<()> {
    warn("the edge won't know", report_boot(paths, trial, State::Ok, None));
    end(host, paths)
}

/// Unless a later version failed meanwhile, before it was installed. The edge would offer that one again.
fn report_boot(paths: &Paths, trial: &Trial, state: State, reason: Option<String>) -> Result<()> {
    let last = paths.outcome()?;
    if last.is_some_and(|last| compare_versions(&last.version, &trial.version) == Some(Ordering::Greater)) {
        return Ok(());
    }
    paths.report(&trial.version, state, reason)
}

/// For the guard's check, once its probes had a result: starts the judge if a trial waits for that. The judge may
/// be of an earlier version than this, so its file is read for nothing else.
pub fn self_test_has_result(host: &dyn Host, paths: &Paths) -> Result<()> {
    // The judge may delete what a further update is just preparing. That one's own trial comes then.
    let one_at_a_time = fs::File::open(&paths.dir)?;
    if one_at_a_time.try_lock().is_err() {
        return Ok(());
    }
    let trial: Option<Json> = read_json(&paths.update("trial.json"))?;
    if trial.is_some_and(|trial| trial.get("phase").is_some_and(|phase| phase == "untested")) {
        // This returns once the judge runs. It doesn't wait for the end: the judge stops the check if it goes back.
        systemctl(host, &["start", UPDATE_UNIT])?;
    }
    Ok(())
}

/// Tests the traffic until the gateway has booted.
fn watch_boot(host: &dyn Host, paths: &Paths, trial: &Trial) -> Result<()> {
    let known = trial.before.clone().unwrap_or_default();
    while host.uptime() < BOOTED {
        lasting_traffic_faults(host, paths, &known)?;
        host.pause(RETRY.min(BOOTED.saturating_sub(host.uptime())));
    }
    Ok(())
}

/// At this boot the judge had loaded rules. At the next one there would be none until the guard's unit has
/// run, so the networks have to wait for that, and systemd starts a guard that failed only some seconds later.
fn started_in_time(host: &dyn Host) -> Result<()> {
    let before = systemctl(host, &["show", "--property=Before", "--value", GUARD_UNIT])?;
    if !before.split_whitespace().any(|unit| unit == UNIFI_NETWORK_UNIT) {
        bail!("the networks don't wait for it");
    }
    let restarts = systemctl(host, &["show", "--property=NRestarts", "--value", GUARD_UNIT])?;
    if restarts.trim() != "0" {
        bail!("it didn't start at the first try");
    }
    Ok(())
}

/// Stops the timer, the check and the watcher of one version, before the other works on the same rules. The lock
/// makes sure that neither is in the middle of its requests to UniFi.
fn stop_units(host: &dyn Host, paths: &Paths) -> Result<()> {
    let lock = acquire_controller_lock(&state_path_for(&paths.config));
    let mut stopped = Ok(());
    for unit in [CHECK_TIMER, CHECK_UNIT, WATCH_UNIT] {
        stopped = systemctl(host, &["stop", unit]).map(drop).and(stopped);
    }
    stopped.and(lock.map(drop))
}

/// `install` of the guard in `binary`. Without an `egress.json` it would make one, in enforce mode.
fn install(host: &dyn Host, paths: &Paths, binary: &Path, more: &[&str], limit: Duration) -> Result<()> {
    if !paths.config.try_exists()? {
        bail!("there is no {}", paths.config.display());
    }
    let dir = paths.dir.to_string_lossy();
    let args: Vec<&str> = ["install", "--dir", &dir]
        .into_iter()
        .chain(more.iter().copied())
        .collect();
    guard(host, paths, binary, &args, limit).map(drop)
}

/// `install` of the guard from before. It copies itself, and if that fails, as on a full disk, a link will do.
fn install_proven(host: &dyn Host, paths: &Paths, more: &[&str], limit: Duration) -> Result<()> {
    install(host, paths, &paths.proven(), more, limit).or_else(|err| {
        eprintln!("WARNING: trying it without a copy: {err:#}");
        let installed = paths.installed();
        // Where `install` leaves what it could copy, which may take the last space.
        let link = installed.with_extension("tmp");
        drop(fs::remove_file(&link));
        fs::hard_link(paths.proven(), &link)?;
        fs::rename(&link, &installed)?;
        // Still there if both were the same file already.
        drop(fs::remove_file(&link));
        install(host, paths, &installed, more, limit)
    })
}

/// Installs the guard in `binary` and loads its rules. The chains stay loaded meanwhile: `apply` replaces them.
fn load_guard(host: &dyn Host, paths: &Paths, binary: &Path) -> Result<()> {
    let mut installed = install(host, paths, binary, &[], STEP);
    let runs_disabled = || !paths.enabled() && systemctl(host, &["is-active", GUARD_UNIT]).is_ok();
    if runs_disabled() {
        // Whoever switches the guard off stops it a moment later. A bad one goes on, and mustn't pass for that.
        host.pause(REPAIR);
        if runs_disabled() {
            // The new unit may be one that can't be enabled.
            make_room(paths);
            warn(
                "cannot restore what the guard from before reads",
                restore_readable(host, paths),
            );
            install_proven(host, paths, &[], STEP)?;
            installed = installed.and_then(|()| bail!("it disables its own unit"));
        }
    }
    installed.context("it can't be installed")?;
    restart_guard(host, paths).context("it can't load its rules")
}

/// Not if somebody has switched it off meanwhile: its rules would stay.
fn restart_guard(host: &dyn Host, paths: &Paths) -> Result<()> {
    if !paths.enabled() {
        bail!("its unit is disabled");
    }
    systemctl(host, &["restart", GUARD_UNIT]).map(drop)
}

/// What fails here may have failed before the update too. [`faults`] tells.
fn start_rest(host: &dyn Host) {
    for unit in [FILES_UNIT, WATCH_UNIT] {
        // A watcher that crashed some times isn't started any more, not even that of the other version.
        warn("cannot reset a unit", systemctl(host, &["reset-failed", unit]));
        warn("cannot start a unit", systemctl(host, &["restart", unit]));
    }
}

/// Ends the trial of a guard that somebody switched off. Switched on again it is the one from before. What the judge saw
/// may come from that, so it doesn't count: if the new guard is bad, its next trial shows it.
fn stay_off(host: &dyn Host, paths: &Paths, mut trial: Trial) -> Result<()> {
    println!("{SWITCHED_OFF}. It stays so, and the one from before the update is back.");
    // The judge may have started them again since.
    warn("the guard's units may still run", stop_units(host, paths));
    warn(
        "cannot stop the guard's unit",
        systemctl(host, &["stop", GUARD_UNIT]),
    );
    put_proven_files_back(host, paths, &mut trial);
    // Without this the edge would take the guard from before for one that somebody chose.
    let seen = trial.reason.map(|why| format!(". The judge saw before: {why}"));
    let reason = format!("{SWITCHED_OFF}{}", seen.unwrap_or_default());
    paths.report(&trial.version, State::Interrupted, Some(reason))?;
    end(host, paths)
}

fn go_back(host: &dyn Host, paths: &Paths, mut trial: Trial) -> Result<()> {
    if !paths.enabled() {
        return stay_off(host, paths, trial);
    }
    println!(
        "Going back to the guard from before: {}",
        trial.reason.as_deref().unwrap_or(CUT_OFF)
    );
    trial.phase = Phase::GoingBack;
    make_room(paths);
    warn("cannot save the state of the update", paths.save(&trial));
    // At once, in case the new ones let traffic out. The rest takes some seconds.
    load_proven_rules(host, paths);
    warn(
        "cannot restore what the guard from before reads",
        restore_readable(host, paths),
    );
    let again = trial.reason.is_none()
        && paths.outcome().is_ok_and(|last| {
            last.is_none_or(|last| last.version != trial.version || last.reason.as_deref() != Some(CUT_OFF))
        });
    let state = if again { State::Interrupted } else { State::Failed };
    let reason = trial.reason.clone().unwrap_or_else(|| CUT_OFF.to_string());
    warn("the guard's units may still run", stop_units(host, paths));
    if !paths.enabled() {
        return stay_off(host, paths, trial);
    }
    let back = install_proven(host, paths, &[], STEP).and_then(|()| restart_guard(host, paths));
    start_rest(host);
    warn(
        "cannot start the check timer",
        systemctl(host, &["start", CHECK_TIMER]),
    );
    if !paths.enabled() {
        return stay_off(host, paths, trial);
    }
    if let Err(err) = back {
        // The rules loaded last stay, and systemd starts the judge again.
        let reason = format!("{reason}. The guard from before doesn't start either: {err:#}");
        warn(
            "the edge won't know",
            paths.report(&trial.version, State::Failed, Some(reason)),
        );
        return Err(err);
    }
    let had_lan = trial.before.is_some_and(|before| !before.contains(NO_LAN));
    let has_lan = load_config(&paths.config).and_then(|cfg| host.lan_has_address(&cfg));
    if had_lan && matches!(has_lan, Ok(false)) {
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
    // If that fails the trial stays open, and systemd starts the judge again. Otherwise the edge would ask for
    // the same version for ever.
    paths.report(&trial.version, state, Some(reason))?;
    end(host, paths)
}

/// The new guard changes `egress.json` only when somebody asks it to. A copy comes back only if it can be read
/// and the file itself can't.
fn restore_readable(host: &dyn Host, paths: &Paths) -> Result<()> {
    let config = readable_config(host, paths)?;
    if config != paths.config {
        put_back(&config, &paths.config, 0o640)?;
    }
    restore_ledger(paths, true)
}

/// Puts the ledger's copy back if the ledger is gone, or is `damaged_too` and can't be read. An installed guard has
/// always one: its units are in it.
fn restore_ledger(paths: &Paths, damaged_too: bool) -> Result<()> {
    let (state, saved) = (state_path_for(&paths.config), paths.update(STATE_FILENAME));
    let _lock = acquire_state_file_lock(&state)?;
    let lost = !state.try_exists()? || (damaged_too && load_ledger_unlocked(&state).is_err());
    if lost && saved.try_exists()? && load_ledger_unlocked(&saved).is_ok() {
        put_back(&saved, &state, 0o600)?;
    }
    Ok(())
}

/// The newer file is kept next to the one put back.
fn put_back(saved: &Path, live: &Path, mode: u32) -> Result<()> {
    eprintln!(
        "WARNING: the guard from before can't read {}; its copy is back",
        live.display()
    );
    if live.try_exists()? {
        copy(live, &live.with_extension("json.newer"), mode)?;
    }
    copy(saved, live, mode)
}

/// Ends the trial. Without `trial.json` it is over, whatever is left of the rest.
fn end(host: &dyn Host, paths: &Paths) -> Result<()> {
    let trial = paths.update("trial.json");
    if let Err(err) = fs::remove_file(&trial)
        && err.kind() != ErrorKind::NotFound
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

/// For an `install` of this `version`, unless it is the judge's. What is known of a newer one stays, or the edge would
/// bring that one again.
pub fn installed_by_hand(config: &Path, version: &str) -> Result<()> {
    let paths = Paths::new(config, Path::new(""))?;
    let judges = |trial: &Trial| matches!(trial.phase, Phase::Switching | Phase::GoingBack);
    let trial = paths.trial()?;
    if trial.as_ref().is_some_and(judges) {
        return Ok(());
    }
    let installed = sha256(&paths.installed());
    let on_trial = trial.is_some_and(|trial| installed.is_ok_and(|now| !trial.is_overtaken(&now)));
    let outcome = match paths.outcome()? {
        // It is the same guard, which can still go back.
        Some(last) if on_trial && last.version == version => return Ok(()),
        Some(last) if compare_versions(version, &last.version) == Some(Ordering::Less) => Outcome {
            // It would be tried again, but somebody chose another one.
            state: if last.state == State::Interrupted {
                State::Failed
            } else {
                last.state
            },
            ..last
        },
        _ => Outcome {
            version: version.to_string(),
            state: State::Ok,
            reason: None,
        },
    };
    atomic_write_bytes_0644(&paths.dir.join(RESULT), &serde_json::to_vec(&outcome)?)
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

/// Waits until nothing is wrong that wasn't before the update. Says how much of the traffic could be tested then.
fn wait_until_good(host: &dyn Host, paths: &Paths, trial: &mut Trial) -> Result<Tested> {
    let start = host.uptime();
    let before = trial.before.clone().unwrap_or_default();
    let mut last = BTreeSet::new();
    loop {
        // That comes from the rules, so no wait makes it better, and meanwhile the gateway's traffic gets
        // out, or nobody has DNS.
        let tested = lasting_traffic_faults(host, paths, &before)?;
        let new = &faults(host, paths, Some(&before)) - &before;
        let late = host.uptime().saturating_sub(start) >= SETTLE;
        // Without a route to the Internet the probes have no result. That is no fault, but worth a wait.
        if new.is_empty() && (tested == Tested::Fully || late) {
            return Ok(tested);
        }
        if late {
            bail!("{}", join(&new));
        }
        if !new.is_empty() && new == last && trial.reason.as_ref() != Some(&join(&new)) {
            println!("Not good yet: {}", join(&new));
            // For the next boot, if somebody ends this one because of it. Seen only once it may come from that
            // end itself, which stops the guard's check too.
            trial.reason = Some(join(&new));
            warn("cannot save the state of the update", paths.save(trial));
        }
        last = new;
        host.pause(RETRY);
    }
}

/// Fails if something is wrong with the traffic that isn't `known`. Says how much of it could be tested.
fn new_traffic_faults(host: &dyn Host, paths: &Paths, known: &BTreeSet<String>) -> Result<Tested> {
    let (faults, tested) = traffic(host, paths);
    let new = &faults - known;
    if !new.is_empty() {
        bail!("{}", join(&new));
    }
    Ok(tested)
}

/// The same, but it looks again before it fails.
fn lasting_traffic_faults(host: &dyn Host, paths: &Paths, known: &BTreeSet<String>) -> Result<Tested> {
    new_traffic_faults(host, paths, known).or_else(|_| {
        host.pause(REPAIR);
        new_traffic_faults(host, paths, known)
    })
}

/// What is wrong with the traffic, and how much of it could be tested.
fn traffic(host: &dyn Host, paths: &Paths) -> (BTreeSet<String>, Tested) {
    load_config(&paths.config)
        .and_then(|cfg| host.traffic_faults(&cfg))
        .unwrap_or_else(|err| {
            eprintln!("WARNING: cannot test the traffic: {err:#}");
            (BTreeSet::new(), Tested::Nothing)
        })
}

/// What else is wrong now, in words that stay the same from one look to the next. It ends early at a fault
/// that isn't among the `known` ones: the guard's check waits for the network.
fn faults(host: &dyn Host, paths: &Paths, known: Option<&BTreeSet<String>>) -> BTreeSet<String> {
    let mut faults = BTreeSet::new();
    for unit in [GUARD_UNIT, FILES_UNIT, WATCH_UNIT] {
        if systemctl(host, &["is-active", unit]).is_err() {
            faults.insert(format!("{unit} isn't active"));
        }
    }
    match load_config(&paths.config) {
        Ok(cfg) => match host.lan_has_address(&cfg) {
            Ok(true) => {}
            Ok(false) => drop(faults.insert(NO_LAN.to_string())),
            Err(err) => eprintln!("WARNING: cannot tell whether the LAN networks are up: {err:#}"),
        },
        Err(err) => drop(faults.insert(format!("{err:#}"))),
    }
    if known.is_none_or(|known| faults.is_subset(known))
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

    fn traffic_faults(&self, cfg: &GuardConfig) -> Result<(BTreeSet<String>, Tested)> {
        traffic_faults(cfg)
    }

    fn ready(&self) {
        crate::watch::notify_systemd("READY=1");
    }
}

#[cfg(test)]
mod tests;
