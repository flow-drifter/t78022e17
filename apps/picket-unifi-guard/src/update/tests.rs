//! Updates on a gateway that is only files and a few flags. A guard is a file that says how it behaves, and
//! the power can fail before any step.

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};

use picket_unifi::ledger::{ManagedOwner, StateLedger};

use super::*;

/// What a guard's binary does. Its file holds this as JSON.
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct Guard {
    version: String,
    install_fails: bool,
    /// Its `install` leaves its unit disabled, and the unit can't be enabled.
    disables_itself: bool,
    /// Its rules don't load, at once or only at a boot.
    apply_fails: bool,
    apply_fails_at_boot: bool,
    /// It fails at a boot too, but not when systemd starts it again.
    starts_late: bool,
    /// Its unit doesn't make the networks wait.
    unordered: bool,
    leaks_after_boot: bool,
    check_fails: bool,
    files_fail: bool,
    watcher_crashes: bool,
    traffic: Option<String>,
    no_lan_after_boot: bool,
    /// It can't read a configuration with this text.
    refuses: Option<String>,
    /// Its `install` changes the files that both versions read.
    writes_config: Option<String>,
    breaks_ledger: bool,
}

fn version(version: &str) -> Guard {
    Guard {
        version: version.to_string(),
        ..Guard::default()
    }
}

struct PowerCut;

fn there(path: &Path) -> bool {
    path.try_exists().unwrap()
}

type Meanwhile = Box<dyn FnOnce(&Sim)>;

struct Sim {
    root: tempfile::TempDir,
    paths: Paths,
    boot: Cell<u32>,
    uptime: Cell<Duration>,
    /// The guard whose rules the kernel has.
    rules: RefCell<Option<Guard>>,
    active: RefCell<BTreeSet<String>>,
    lan: Cell<bool>,
    internet: Cell<Tested>,
    /// The judge runs, and the networks wait for it.
    booting: Cell<bool>,
    judge_started: Cell<bool>,
    /// So many times the rules don't load.
    busy: Cell<u32>,
    /// How often the watcher was started. systemd refuses the sixth time.
    watcher_starts: Cell<u32>,
    /// `systemctl stop` fails.
    stuck: Cell<bool>,
    /// The copy of the new guard takes the last space.
    full: Cell<bool>,
    /// Without that copy, there still isn't enough for the old guard, which is larger.
    no_room: Cell<bool>,
    /// What happens right before this call of `systemctl`.
    meanwhile: RefCell<Option<(String, Meanwhile)>>,
    /// What happens after so many calls more, and then before each further one.
    later: RefCell<(u32, VecDeque<Meanwhile>)>,
    /// Whether the trial had ended when somebody switched the guard off.
    ended_first: Cell<bool>,
    /// An `install` enables the units. Somebody who switches the guard off within that second has to do it again.
    undone: Cell<bool>,
    /// Whether the rules may be there: nobody removed them, or that was in the middle of loading them.
    may_have_rules: Cell<bool>,
    /// Whether it was on right before this call.
    was_enabled: Cell<bool>,
    /// The power fails before this many steps more.
    cut_in: Cell<Option<u32>>,
    calls: RefCell<Vec<String>>,
}

impl Sim {
    fn new(installed: &Guard) -> Self {
        // In memory: these are hundreds of gateways, and each waits for its files to be on the disk.
        let root = tempfile::tempdir_in("/dev/shm")
            .or_else(|_| tempfile::tempdir())
            .unwrap();
        let (dir, systemd) = (root.path().join("guard"), root.path().join("systemd"));
        fs::create_dir_all(systemd.join("multi-user.target.wants")).unwrap();
        fs::create_dir_all(systemd.join("sysinit.target.wants")).unwrap();
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("egress.json"), include_str!("../../egress.example.json")).unwrap();
        let sim = Self {
            paths: Paths::new(&dir.join("egress.json"), &systemd).unwrap(),
            root,
            boot: Cell::new(1),
            uptime: Cell::new(Duration::from_secs(86_400)),
            rules: RefCell::new(None),
            active: RefCell::default(),
            lan: Cell::new(true),
            internet: Cell::new(Tested::Fully),
            booting: Cell::new(false),
            judge_started: Cell::new(false),
            busy: Cell::new(0),
            watcher_starts: Cell::new(0),
            stuck: Cell::new(false),
            full: Cell::new(false),
            no_room: Cell::new(false),
            meanwhile: RefCell::default(),
            later: RefCell::default(),
            ended_first: Cell::new(false),
            undone: Cell::new(false),
            may_have_rules: Cell::new(true),
            was_enabled: Cell::new(false),
            cut_in: Cell::new(None),
            calls: RefCell::default(),
        };
        let binary = sim.binary(installed);
        sim.install(&binary, true).unwrap();
        sim.start_units(false);
        sim
    }

    fn binary(&self, guard: &Guard) -> PathBuf {
        let path = self.root.path().join(format!("new-{}", guard.version));
        fs::write(&path, serde_json::to_vec(guard).unwrap()).unwrap();
        path
    }

    fn step(&self) {
        if let Some(left) = self.cut_in.get() {
            if left == 0 {
                self.cut_in.set(None);
                std::panic::resume_unwind(Box::new(PowerCut));
            }
            self.cut_in.set(Some(left - 1));
        }
    }

    fn go_on_later(&self) {
        let mut later = self.later.borrow_mut();
        let next = if later.0 == 0 { later.1.pop_front() } else { None };
        later.0 = later.0.saturating_sub(1);
        drop(later);
        if let Some(happens) = next {
            happens(self);
        }
    }

    /// A damaged one doesn't start.
    fn installed(&self) -> Guard {
        let bytes = fs::read(self.paths.installed()).unwrap_or_default();
        serde_json::from_slice(&bytes).unwrap_or(Guard {
            apply_fails: true,
            ..Guard::default()
        })
    }

    fn unit(&self) -> PathBuf {
        self.paths.systemd.join(GUARD_UNIT)
    }

    fn wants(&self, unit: &str) -> PathBuf {
        let target = if unit == UPDATE_UNIT {
            "sysinit"
        } else {
            "multi-user"
        };
        self.paths
            .systemd
            .join(format!("{target}.target.wants"))
            .join(unit)
    }

    fn enable(&self, unit: &str) {
        if !self.wants(unit).is_symlink() {
            std::os::unix::fs::symlink(self.paths.systemd.join(unit), self.wants(unit)).unwrap();
        }
    }

    fn install(&self, binary: &Path, enable: bool) -> Result<()> {
        let guard: Guard = serde_json::from_slice(&fs::read(binary)?)?;
        if guard.install_fails {
            // At its worst.
            drop(fs::remove_file(self.wants(GUARD_UNIT)));
            bail!("it stopped half-way");
        }
        // Then there is no room for the units either.
        let full = self.full.get() && there(&self.paths.candidate()) && binary != self.paths.candidate();
        if full || (self.no_room.get() && binary == self.paths.proven()) {
            // `install` leaves that.
            fs::write(self.paths.installed().with_extension("tmp"), "a part").unwrap();
            bail!("no space left");
        }
        copy(binary, &self.paths.installed(), 0o755)?;
        self.step();
        let ledger = state_path_for(&self.paths.config);
        if there(&ledger) {
            load_ledger_unlocked(&ledger)?;
        }
        let starts = format!(
            "ExecStart={} --config {} apply",
            self.paths.installed().display(),
            self.paths.config.display()
        );
        fs::write(self.unit(), format!("# {}\n{starts}\n", guard.version))?;
        self.record_files();
        self.step();
        if let Some(config) = &guard.writes_config {
            fs::write(&self.paths.config, config)?;
        }
        if guard.breaks_ledger {
            fs::write(ledger, "a later format")?;
        }
        if guard.disables_itself {
            drop(fs::remove_file(self.wants(GUARD_UNIT)));
        } else if enable {
            if self.was_enabled.get() && !self.wants(GUARD_UNIT).is_symlink() {
                self.undone.set(true);
            }
            self.enable(GUARD_UNIT);
        }
        // It takes a second, in which something can happen too.
        self.go_on_later();
        Ok(())
    }

    fn apply(&self, guard: &Guard, at_boot: bool) -> Result<()> {
        if guard.apply_fails || (at_boot && guard.apply_fails_at_boot) {
            bail!("it crashed");
        }
        let mut rules = guard.clone();
        if at_boot && guard.leaks_after_boot {
            rules.traffic = Some("nobody isn't blocked".to_string());
        }
        *self.rules.borrow_mut() = Some(rules);
        self.may_have_rules.set(true);
        Ok(())
    }

    /// Without a ledger, a guard makes one with its own files only.
    fn record_files(&self) {
        let path = state_path_for(&self.paths.config);
        if !there(&path) {
            let ledger = StateLedger::new(ManagedOwner::Guard);
            fs::write(path, serde_json::to_vec(&ledger).unwrap()).unwrap();
        }
    }

    /// As the README says.
    fn switch_off(&self) {
        self.remove_rules();
        self.disable();
        self.stop();
    }

    fn remove_rules(&self) {
        *self.rules.borrow_mut() = None;
        self.may_have_rules.set(false);
    }

    /// The first half of `disable --now`.
    fn disable(&self) {
        self.ended_first.set(!there(&self.paths.update("trial.json")));
        self.undone.set(false);
        for unit in [CHECK_TIMER, WATCH_UNIT, GUARD_UNIT] {
            drop(fs::remove_file(self.wants(unit)));
        }
    }

    /// The second half.
    fn stop(&self) {
        for unit in [CHECK_TIMER, WATCH_UNIT, GUARD_UNIT] {
            self.active.borrow_mut().remove(unit);
        }
    }

    fn start_units(&self, at_boot: bool) {
        self.record_files();
        if self.apply(&self.installed(), at_boot).is_ok() {
            self.active.borrow_mut().insert(GUARD_UNIT.to_string());
        }
        for unit in [FILES_UNIT, WATCH_UNIT, CHECK_TIMER] {
            if unit == FILES_UNIT && self.installed().files_fail {
                continue;
            }
            self.active.borrow_mut().insert(unit.to_string());
        }
    }

    /// What starts after the judge has said that it is ready, or after systemd gave up on it.
    fn go_on_booting(&self) {
        if self.booting.replace(false) {
            if self.wants(GUARD_UNIT).is_symlink() {
                self.start_units(true);
                assert!(self.rules.borrow().is_some(), "the networks start without rules");
            }
            self.lan.set(!self.installed().no_lan_after_boot);
            self.uptime.set(Duration::from_secs(40));
        }
    }

    fn run_judge(&self) {
        // systemd starts it again after a failure.
        for _ in 0..3 {
            let ended = judge(self, &self.paths);
            self.go_on_booting();
            match ended {
                Ok(()) => return,
                Err(err) => println!("the judge failed: {err:#}"),
            }
        }
    }

    /// Restarts the gateway, or powers it on again.
    fn reboot(&self) {
        self.boot.set(self.boot.get() + 1);
        self.uptime.set(Duration::from_secs(5));
        *self.rules.borrow_mut() = None;
        self.active.borrow_mut().clear();
        self.lan.set(false);
        self.booting.set(true);
        if there(&self.wants(UPDATE_UNIT)) {
            self.run_judge();
        }
        self.go_on_booting();
    }

    fn update(&self, new: &Guard) -> Result<()> {
        self.judge_started.set(false);
        prepare(self, &self.paths, &self.binary(new))?;
        if self.judge_started.get() {
            self.run_judge();
        }
        Ok(())
    }

    /// The guard's check, which goes on with a trial if its probes have a result.
    fn self_test(&self) {
        self.judge_started.set(false);
        let has_result = self.internet.get() != Tested::Nothing;
        if has_result {
            self_test_has_result(self, &self.paths).unwrap();
        }
        if self.judge_started.get() || !has_result {
            self.run_judge();
        }
    }

    /// Runs `work` until the power fails, and says whether it did.
    fn cut(&self, steps: u32, work: impl FnOnce()) -> bool {
        self.cut_in.set(Some(steps));
        let done = catch_unwind(AssertUnwindSafe(work));
        self.cut_in.set(None);
        match done {
            Ok(()) => false,
            Err(panic) if panic.is::<PowerCut>() => true,
            Err(panic) => resume_unwind(panic),
        }
    }

    fn state(&self) -> Option<State> {
        self.paths.outcome().unwrap().map(|outcome| outcome.state)
    }

    /// One version is installed, runs and loaded the rules, and no update is open.
    #[track_caller]
    fn assert_runs(&self, version: &str) {
        self.assert_installed(version);
        assert!(!there(&self.paths.dir.join(DIR)), "the update is still open");
        assert!(!there(&self.paths.systemd.join(UPDATE_UNIT)));
        assert!(!self.wants(UPDATE_UNIT).is_symlink());
    }

    #[track_caller]
    fn assert_installed(&self, version: &str) {
        assert_eq!(self.installed().version, version, "the binary");
        let unit = fs::read_to_string(self.unit()).unwrap();
        assert_eq!(unit.lines().next(), Some(&*format!("# {version}")), "the units");
        assert_eq!(
            self.rules.borrow().as_ref().unwrap().version,
            version,
            "the rules"
        );
        for unit in [GUARD_UNIT, FILES_UNIT, WATCH_UNIT, CHECK_TIMER] {
            let fails = unit == FILES_UNIT && self.installed().files_fail;
            assert_eq!(self.active.borrow().contains(unit), !fails, "{unit}");
        }
    }

    /// systemd refuses a unit that was started too often.
    fn start_watcher(&self) -> Result<()> {
        if self.watcher_starts.get() >= 5 {
            bail!("start request repeated too quickly");
        }
        self.watcher_starts.set(self.watcher_starts.get() + 1);
        if self.installed().watcher_crashes {
            self.watcher_starts.set(5);
            bail!("it crashed");
        }
        Ok(())
    }

    fn called(&self, call: &str) -> bool {
        self.calls.borrow().iter().any(|c| c == call)
    }
}

impl Host for Sim {
    fn run(&self, program: &Path, args: &[&str], limit: Duration) -> Result<String> {
        self.step();
        self.was_enabled.set(self.wants(GUARD_UNIT).is_symlink());
        self.go_on_later();
        if program == Path::new("systemctl") {
            let call = args.join(" ");
            let now = self.meanwhile.borrow_mut().take_if(|(before, _)| *before == call);
            if let Some((_, happens)) = now {
                happens(self);
            }
            self.calls.borrow_mut().push(call);
            let active = |unit: &str| self.active.borrow().contains(unit);
            match *args {
                ["is-active", unit] if active(unit) => {}
                ["is-active", _] => bail!("inactive"),
                ["reset-failed", WATCH_UNIT] => self.watcher_starts.set(0),
                ["daemon-reload"] | ["reset-failed", _] => {}
                ["show", "--property=NRestarts", "--value", GUARD_UNIT] => {
                    return Ok(format!("{}\n", u8::from(self.installed().starts_late)));
                }
                ["show", "--property=Before", "--value", GUARD_UNIT] => {
                    let networks = ["", UNIFI_NETWORK_UNIT][usize::from(!self.installed().unordered)];
                    return Ok(format!("sysinit.target {networks} shutdown.target\n"));
                }
                ["enable", GUARD_UNIT] if self.installed().disables_itself => {}
                ["enable", unit] => self.enable(unit),
                ["disable", unit] => drop(fs::remove_file(self.wants(unit))),
                ["start", UPDATE_UNIT] => self.judge_started.set(true),
                ["start", CHECK_UNIT] => {
                    let guard = self.installed();
                    if guard.check_fails || !active(WATCH_UNIT) {
                        bail!("the check failed");
                    }
                }
                ["restart", UNIFI_NETWORK_UNIT] => self.lan.set(!self.installed().no_lan_after_boot),
                ["stop", _] if self.stuck.get() => bail!("timed out"),
                ["stop", unit] => drop(self.active.borrow_mut().remove(unit)),
                ["start" | "restart", unit] => {
                    self.active.borrow_mut().remove(unit);
                    if unit == FILES_UNIT && self.installed().files_fail {
                        bail!("somebody edited a file");
                    }
                    if unit == GUARD_UNIT {
                        self.apply(&self.installed(), false)?;
                        self.may_have_rules.set(self.was_enabled.get());
                    }
                    if unit == WATCH_UNIT {
                        self.start_watcher()?;
                    }
                    self.active.borrow_mut().insert(unit.to_string());
                }
                _ => panic!("systemctl {args:?}"),
            }
            return Ok(String::new());
        }
        let guard: Guard = serde_json::from_slice(&fs::read(program)?)?;
        let (config, args) = match args {
            ["--config", config, rest @ ..] => (*config, rest),
            _ => ("", args),
        };
        let readable = || -> Result<()> {
            let text = fs::read_to_string(config)?;
            if guard
                .refuses
                .as_ref()
                .is_some_and(|refused| text.contains(refused))
            {
                bail!("unknown field");
            }
            Ok(())
        };
        match args {
            ["--version"] => return Ok(format!("picket-unifi-guard {}\n", guard.version)),
            ["apply", "--dry-run"] => {
                // The real one waits for this lock, and gives up in the end.
                let dir = fs::File::open(&self.paths.dir).unwrap();
                dir.try_lock()
                    .expect("a lock on the directory of the configuration");
                readable()?;
            }
            ["apply"] => {
                readable()?;
                // As its unit gives it.
                assert!(limit >= Duration::from_secs(120));
                if self.busy.get() > 0 {
                    self.busy.set(self.busy.get() - 1);
                    bail!("another program holds the lock");
                }
                self.apply(&guard, self.booting.get())?;
            }
            ["install", "--dir", _, rest @ ..] => {
                // The real one makes a default configuration.
                readable().expect("`install` without a configuration that it can read");
                self.install(program, rest.is_empty())?;
            }
            _ => panic!("{args:?}"),
        }
        Ok(String::new())
    }

    fn boot_id(&self) -> Result<String> {
        Ok(self.boot.get().to_string())
    }

    fn uptime(&self) -> Duration {
        self.uptime.get()
    }

    fn pause(&self, time: Duration) {
        // Long enough for somebody to finish.
        while self.later.borrow().0 == 0 && !self.later.borrow().1.is_empty() {
            self.go_on_later();
        }
        self.step();
        // Longer than asked, as on a busy gateway, so that a wait for a bad guard takes few steps.
        self.uptime.set(self.uptime.get() + time * 5);
    }

    fn lan_has_address(&self, _cfg: &GuardConfig) -> Result<bool> {
        Ok(self.lan.get())
    }

    fn traffic_faults(&self, _cfg: &GuardConfig) -> Result<(BTreeSet<String>, Tested)> {
        self.step();
        let rules = self.rules.borrow();
        let faults = rules
            .as_ref()
            .map_or(Some("no rules".to_string()), |guard| guard.traffic.clone());
        Ok((faults.into_iter().collect(), self.internet.get()))
    }

    fn ready(&self) {
        self.step();
        self.go_on_booting();
    }
}

fn old() -> Guard {
    version("1.0.3")
}

fn new() -> Guard {
    version("1.0.4")
}

#[test]
fn a_good_guard_stays_after_one_good_boot() {
    // The guard of 1.0.2 has no `update`, so there the new one judges.
    for (old, judge) in [("1.0.3", "1.0.3"), ("1.0.2", "1.0.4")] {
        let sim = Sim::new(&version(old));
        let start = sim.uptime();
        sim.update(&new()).unwrap();
        assert_eq!(sim.uptime(), start, "it waits for nothing");
        sim.assert_installed("1.0.4");
        assert_eq!(sim.state(), Some(State::Trial));
        let copied: Guard = serde_json::from_slice(&fs::read(sim.paths.judge()).unwrap()).unwrap();
        assert_eq!(copied.version, judge);

        sim.reboot();
        sim.assert_runs("1.0.4");
        assert_eq!(sim.state(), Some(State::Ok));
        sim.reboot();
        sim.assert_runs("1.0.4");
        assert!(!sim.called("restart udapi-server.service"));
    }
}

/// A trial whose boot was good, but without an Internet connection.
fn untested(guard: &Guard) -> Sim {
    let sim = Sim::new(&old());
    sim.internet.set(Tested::Nothing);
    sim.update(guard).unwrap();
    sim.reboot();
    sim.assert_installed("1.0.4");
    assert_eq!(sim.state(), Some(State::Trial));
    assert_eq!(sim.paths.trial().unwrap().unwrap().phase, Phase::Untested);
    sim
}

/// Without an Internet connection nobody can see whether the rules work. So the way back stays until somebody can.
#[test]
fn a_boot_without_internet_does_not_end_the_trial() {
    // The guard's check has no result, so it doesn't call the judge. Called all the same, that changes nothing.
    let sim = untested(&new());
    for _ in 0..2 {
        sim.self_test();
        assert_eq!(sim.paths.trial().unwrap().unwrap().phase, Phase::Untested);
        assert!(there(&sim.paths.proven()));
        sim.reboot();
    }
    sim.internet.set(Tested::Fully);
    sim.self_test();
    sim.assert_runs("1.0.4");
    assert_eq!(sim.state(), Some(State::Ok));

    // Or the next restart comes first.
    let sim = untested(&new());
    sim.internet.set(Tested::Fully);
    sim.reboot();
    sim.assert_runs("1.0.4");
    assert_eq!(sim.state(), Some(State::Ok));

    // Somebody switched it off meanwhile.
    let sim = untested(&new());
    sim.internet.set(Tested::Fully);
    sim.switch_off();
    sim.self_test();
    assert!(!there(&sim.paths.dir.join(DIR)) && !sim.wants(GUARD_UNIT).is_symlink());
    assert_eq!(sim.installed().version, "1.0.3");
}

#[test]
fn a_leak_that_shows_once_the_internet_is_back_ends_the_trial() {
    for steps in 0.. {
        let sim = untested(&new());
        sim.internet.set(Tested::Fully);
        sim.rules.borrow_mut().as_mut().unwrap().traffic = Some("nobody isn't blocked".to_string());
        let cut = sim.cut(steps, || sim.self_test());
        if cut {
            // At the boot the rules are good, unless the judge was going back already.
            sim.reboot();
            let version = sim.installed().version;
            sim.assert_runs(&version);
            continue;
        }
        sim.assert_runs("1.0.3");
        let outcome = sim.paths.outcome().unwrap().unwrap();
        assert_eq!(outcome.state, State::Failed);
        assert!(outcome.reason.unwrap().contains("nobody isn't blocked"));
        break;
    }
}

/// Another trial waits for the restart, or for its judge, which runs.
#[test]
fn a_self_test_goes_on_only_with_a_trial_that_waits_for_it() {
    let sim = Sim::new(&old());
    sim.self_test();
    sim.update(&new()).unwrap();
    let trial = fs::read(sim.paths.update("trial.json")).unwrap();
    sim.self_test();
    assert!(!sim.judge_started.get());
    assert_eq!(fs::read(sim.paths.update("trial.json")).unwrap(), trial);

    // A further update is being prepared.
    let sim = untested(&new());
    sim.internet.set(Tested::Fully);
    let preparing = fs::File::open(&sim.paths.dir).unwrap();
    preparing.try_lock().unwrap();
    sim.self_test();
    assert!(!sim.judge_started.get());
    drop(preparing);
    sim.self_test();
    sim.assert_runs("1.0.4");
}

/// A further update that changes nothing leaves the trial as it was, and its own result stays.
#[test]
fn a_further_update_that_fails_early_leaves_the_trial_to_the_self_test() {
    let sim = untested(&new());
    sim.stuck.set(true);
    sim.update(&version("1.0.5")).unwrap();
    sim.stuck.set(false);
    sim.assert_installed("1.0.4");
    let trial = sim.paths.trial().unwrap().unwrap();
    assert_eq!((trial.version.as_str(), trial.phase), ("1.0.4", Phase::Untested));
    let why = wait(&sim, &sim.paths).unwrap_err().to_string();
    assert!(
        why.starts_with("the guard 1.0.5 wasn't kept: ") && why.ends_with("timed out"),
        "{why}"
    );

    let refuses = Guard {
        refuses: Some("enforce".to_string()),
        ..version("1.0.5")
    };
    sim.update(&refuses).unwrap_err();
    sim.internet.set(Tested::Fully);
    sim.self_test();
    sim.assert_runs("1.0.4");
    let outcome = sim.paths.outcome().unwrap().unwrap();
    assert_eq!(
        (outcome.version.as_str(), outcome.state),
        ("1.0.5", State::Failed)
    );

    // One that hasn't been through a boot still needs it.
    let sim = Sim::new(&old());
    sim.update(&new()).unwrap();
    sim.stuck.set(true);
    sim.update(&version("1.0.5")).unwrap();
    assert_eq!(sim.paths.trial().unwrap().unwrap().phase, Phase::Restart);
}

/// Such as one for IPv6 on a gateway that has only IPv4. Otherwise its trials would never end.
#[test]
fn a_probe_that_never_has_a_result_does_not_keep_the_trial_open() {
    let sim = Sim::new(&old());
    sim.internet.set(Tested::Partly);
    sim.update(&new()).unwrap();
    sim.reboot();
    sim.assert_runs("1.0.4");
    assert_eq!(sim.state(), Some(State::Ok));

    let sim = untested(&new());
    sim.internet.set(Tested::Partly);
    sim.self_test();
    sim.assert_runs("1.0.4");
}

/// As somebody does to get the Internet connection back. The guard came through a boot already, so the edge may offer
/// it again.
#[test]
fn restarts_in_a_row_during_an_outage_are_not_held_against_the_new_guard() {
    let sim = (0..)
        .map(|steps| {
            let sim = untested(&new());
            assert!(sim.cut(steps, || sim.reboot()));
            sim
        })
        .find(|sim| sim.active.borrow().contains(GUARD_UNIT))
        .unwrap();
    sim.reboot();
    sim.assert_runs("1.0.3");
    assert_eq!(sim.state(), Some(State::Interrupted));
}

/// What fails without the Internet too ends the trial all the same.
#[test]
fn a_bad_boot_without_internet_ends_the_trial() {
    let sim = Sim::new(&old());
    sim.internet.set(Tested::Nothing);
    sim.update(&Guard {
        apply_fails_at_boot: true,
        ..new()
    })
    .unwrap();
    sim.reboot();
    sim.assert_runs("1.0.3");
    assert_eq!(sim.state(), Some(State::Failed));
}

#[test]
fn a_trial_without_a_result_does_not_hold_up_a_further_update() {
    let sim = untested(&new());
    sim.internet.set(Tested::Fully);
    sim.update(&version("1.0.5")).unwrap();
    sim.assert_installed("1.0.5");
    let proven: Guard = serde_json::from_slice(&fs::read(sim.paths.proven()).unwrap()).unwrap();
    assert_eq!(proven.version, "1.0.3");
    sim.reboot();
    sim.assert_runs("1.0.5");
    assert_eq!(sim.state(), Some(State::Ok));
}

#[test]
fn the_same_version_is_not_installed_again() {
    let sim = Sim::new(&old());
    assert!(!prepare(&sim, &sim.paths, &sim.binary(&old())).unwrap());
    sim.assert_runs("1.0.3");
}

#[test]
fn a_bad_guard_is_replaced_at_once() {
    let bad = [
        Guard {
            install_fails: true,
            ..new()
        },
        Guard {
            disables_itself: true,
            ..new()
        },
        Guard {
            apply_fails: true,
            ..new()
        },
        Guard {
            check_fails: true,
            ..new()
        },
        Guard {
            traffic: Some("picket is blocked".to_string()),
            ..new()
        },
        // The files as only the new guard reads them, and without a route to the Internet.
        Guard {
            traffic: Some("nobody isn't blocked".to_string()),
            writes_config: Some(include_str!("../../egress.example.json").replace("880", "881")),
            breaks_ledger: true,
            ..new()
        },
    ];
    for guard in bad {
        let sim = Sim::new(&Guard {
            refuses: Some("881".to_string()),
            ..old()
        });
        let ledger = serde_json::to_vec(&StateLedger::new(ManagedOwner::Guard)).unwrap();
        fs::write(state_path_for(&sim.paths.config), ledger).unwrap();
        if guard.breaks_ledger {
            sim.internet.set(Tested::Nothing);
        }
        let start = sim.uptime();
        sim.update(&guard).unwrap();
        sim.assert_runs("1.0.3");
        // Wrong rules don't stay for the time that a unit gets. At most there is one short pause, which `pause` stretches.
        assert_eq!(sim.uptime() - start <= REPAIR * 5, !guard.check_fails);
        let outcome = sim.paths.outcome().unwrap().unwrap();
        assert_eq!(
            (outcome.version.as_str(), outcome.state),
            ("1.0.4", State::Failed)
        );
        let config = fs::read_to_string(&sim.paths.config).unwrap();
        assert_eq!(config, include_str!("../../egress.example.json"));
        load_ledger_unlocked(&state_path_for(&sim.paths.config)).unwrap();
        sim.reboot();
        sim.assert_runs("1.0.3");
    }
}

/// The guard from before is installed before the judge goes back, and needs the same help then. Otherwise its unit stays
/// disabled, as if somebody had switched it off.
#[test]
fn a_guard_that_disables_itself_and_breaks_more_is_replaced() {
    let config = include_str!("../../egress.example.json");
    let bad = Guard {
        disables_itself: true,
        ..new()
    };
    let breaks_ledger = Guard {
        breaks_ledger: true,
        ..bad.clone()
    };
    let writes_config = Guard {
        writes_config: Some(config.replace("880", "881")),
        ..bad.clone()
    };
    for old in ["1.0.3", "1.0.2"] {
        for (guard, full, no_room) in [
            (&breaks_ledger, false, false),
            (&writes_config, false, false),
            (&bad, true, false),
            (&bad, true, true),
        ] {
            let sim = Sim::new(&Guard {
                refuses: Some("881".to_string()),
                ..version(old)
            });
            sim.full.set(full);
            sim.no_room.set(no_room);
            sim.update(guard).unwrap();
            sim.assert_runs(old);
            assert!(sim.wants(GUARD_UNIT).is_symlink());
            assert_eq!(sim.state(), Some(State::Failed));
            assert_eq!(fs::read_to_string(&sim.paths.config).unwrap(), config);
            sim.reboot();
            sim.assert_runs(old);
            assert_eq!(sim.state(), Some(State::Failed));
        }
    }
}

#[test]
fn a_guard_that_cannot_read_the_configuration_changes_nothing() {
    let sim = Sim::new(&old());
    let guard = Guard {
        refuses: Some("enforce".to_string()),
        ..new()
    };
    sim.update(&guard).unwrap_err();
    sim.assert_runs("1.0.3");
    assert_eq!(sim.state(), Some(State::Failed));
}

#[test]
fn what_was_wrong_before_is_not_held_against_the_new_guard() {
    let faulty = |guard: Guard| Guard {
        check_fails: true,
        files_fail: true,
        ..guard
    };
    let sim = Sim::new(&faulty(old()));
    sim.update(&faulty(new())).unwrap();
    sim.reboot();
    sim.assert_runs("1.0.4");

    // Nor does it keep the update from going back and ending.
    let sim = Sim::new(&faulty(old()));
    sim.update(&Guard {
        apply_fails: true,
        ..faulty(new())
    })
    .unwrap();
    sim.assert_runs("1.0.3");
}

/// An installation would end the basic rules, and the next boot might be without networks again.
#[test]
fn a_guard_with_basic_rules_is_not_updated() {
    let sim = Sim::new(&old());
    fs::write(
        sim.paths.dir.join("boots.json"),
        r#"{"boot_id": "1", "lan_found": true, "without_lan": 4, "basic": true}"#,
    )
    .unwrap();
    sim.update(&new()).unwrap_err();
    sim.assert_runs("1.0.3");
}

#[test]
fn a_guard_that_fails_only_at_a_boot_is_replaced() {
    for (guard, lan_lost) in [
        (
            Guard {
                starts_late: true,
                ..new()
            },
            false,
        ),
        (
            Guard {
                apply_fails_at_boot: true,
                ..new()
            },
            false,
        ),
        (
            Guard {
                unordered: true,
                ..new()
            },
            false,
        ),
        (
            Guard {
                leaks_after_boot: true,
                ..new()
            },
            false,
        ),
        (
            Guard {
                no_lan_after_boot: true,
                ..new()
            },
            true,
        ),
    ] {
        let sim = Sim::new(&old());
        sim.update(&guard).unwrap();
        assert_eq!(sim.state(), Some(State::Trial));
        // `go_on_booting` asserts that the rules are there before the networks.
        sim.reboot();
        sim.assert_runs("1.0.3");
        assert_eq!(sim.state(), Some(State::Failed));
        assert!(sim.lan.get());
        assert_eq!(sim.called("restart udapi-server.service"), lan_lost);
        // It doesn't wait for the end of the boot to close a leak.
        assert_eq!(sim.uptime() < BOOTED, guard.leaks_after_boot);
    }
}

/// Somebody powers the gateway off because it doesn't come up with the new guard.
#[test]
fn a_boot_that_hangs_is_the_last_one_with_the_new_guard() {
    let sim = Sim::new(&old());
    sim.update(&new()).unwrap();
    // Not even the judge gets further than this.
    assert!(sim.cut(4, || sim.reboot()));
    assert_eq!(sim.installed().version, "1.0.4");
    sim.reboot();
    sim.assert_runs("1.0.3");
    assert_eq!(sim.state(), Some(State::Failed));
}

/// The version is good, but nobody saw that. Somebody can still try it again.
#[test]
fn two_restarts_in_a_row_end_the_trial_of_a_good_guard() {
    let sim = (0..)
        .map(|steps| {
            let sim = Sim::new(&old());
            sim.update(&new()).unwrap();
            assert!(sim.cut(steps, || sim.reboot()));
            sim
        })
        // The new guard runs, and the judge hasn't decided.
        .find(|sim| sim.active.borrow().contains(GUARD_UNIT))
        .unwrap();
    sim.assert_installed("1.0.4");
    sim.reboot();
    sim.assert_runs("1.0.3");
    let outcome = sim.paths.outcome().unwrap().unwrap();
    assert_eq!(outcome.state, State::Failed);
    assert!(outcome.reason.unwrap().contains("restarted twice"));

    sim.update(&new()).unwrap();
    sim.reboot();
    sim.assert_runs("1.0.4");
    assert_eq!(sim.state(), Some(State::Ok));
}

#[test]
fn if_neither_guard_starts_the_last_rules_stay() {
    let sim = Sim::new(&old());
    sim.update(&new()).unwrap();
    let broken = Guard {
        apply_fails: true,
        ..old()
    };
    fs::write(sim.paths.proven(), serde_json::to_vec(&broken).unwrap()).unwrap();
    fs::write(sim.paths.update("trial.json"), "{").unwrap();
    sim.run_judge();
    assert_eq!(sim.rules.borrow().as_ref().unwrap().version, "1.0.4");
    assert_eq!(sim.state(), Some(State::Failed));
    // It tries again at the next boot.
    assert!(there(&sim.wants(UPDATE_UNIT)));
}

#[test]
fn a_further_version_keeps_the_way_back_to_the_proven_one() {
    let sim = Sim::new(&old());
    sim.update(&new()).unwrap();
    sim.update(&Guard {
        apply_fails_at_boot: true,
        ..version("1.0.5")
    })
    .unwrap();
    sim.assert_installed("1.0.5");
    sim.reboot();
    sim.assert_runs("1.0.3");
}

#[test]
fn what_somebody_changes_meanwhile_stays() {
    let sim = Sim::new(&old());
    sim.update(&new()).unwrap();
    sim.install(&sim.binary(&version("1.0.5")), true).unwrap();
    sim.reboot();
    sim.assert_runs("1.0.5");

    let sim = Sim::new(&old());
    sim.update(&new()).unwrap();
    fs::remove_file(sim.wants(GUARD_UNIT)).unwrap();
    sim.reboot();
    assert!(sim.rules.borrow().is_none(), "somebody lifted the guard");
    assert!(!there(&sim.paths.dir.join(DIR)));
    assert_eq!(sim.installed().version, "1.0.3");
    // Nor does an update set it up again.
    sim.update(&new()).unwrap_err();

    let sim = Sim::new(&old());
    sim.update(&new()).unwrap();
    sim.install(&sim.binary(&version("1.0.5")), true).unwrap();
    sim.switch_off();
    sim.reboot();
    assert_eq!(sim.installed().version, "1.0.5");
}

/// Before each call of the judge in turn: all at once, in the README's order without its first step, and with only
/// `disable --now`, which takes a moment.
#[test]
fn a_guard_that_somebody_switches_off_while_the_judge_runs_stays_off() {
    let bad = [
        Guard {
            check_fails: true,
            ..new()
        },
        Guard {
            apply_fails: true,
            ..new()
        },
        Guard {
            unordered: true,
            ..new()
        },
    ];
    let mut cases = 0;
    for guard in [new()].iter().chain(&bad) {
        let at_once: &[fn(&Sim)] = &[Sim::switch_off];
        let readme: &[fn(&Sim)] = &[
            |sim| {
                for unit in [CHECK_TIMER, WATCH_UNIT] {
                    sim.active.borrow_mut().remove(unit);
                }
            },
            Sim::remove_rules,
            |sim| {
                sim.disable();
                sim.stop();
            },
        ];
        let slowly: &[fn(&Sim)] = &[Sim::disable, |_| {}, |_| {}, Sim::stop];
        for (way, boots) in [at_once, readme, slowly]
            .into_iter()
            .flat_map(|way| [(way, false), (way, true)])
        {
            cases += (0..)
                .take_while(|&calls| switch_off_after(guard, calls, way, boots))
                .count();
        }
    }
    assert!(cases > 200, "{cases}");
}

/// `false` if the judge doesn't make so many calls.
fn switch_off_after(guard: &Guard, calls: u32, way: &[fn(&Sim)], boots: bool) -> bool {
    let what = format!(
        "{} {calls} {} {boots}",
        serde_json::to_string(guard).unwrap(),
        way.len()
    );
    let sim = Sim::new(&old());
    if boots {
        sim.update(guard).unwrap();
    } else {
        prepare(&sim, &sim.paths, &sim.binary(guard)).unwrap();
    }
    let steps = way.iter().map(|step| Box::new(*step) as Meanwhile).collect();
    *sim.later.borrow_mut() = (calls, steps);
    if boots {
        sim.reboot();
    } else {
        sim.run_judge();
    }
    let left = std::mem::take(&mut sim.later.borrow_mut().1);
    if left.len() == way.len() {
        return false;
    }
    for step in left {
        step(&sim);
    }
    if sim.undone.get() {
        return true;
    }
    assert!(!sim.wants(GUARD_UNIT).is_symlink(), "{what}");
    let runs = |unit: &String| unit != FILES_UNIT;
    assert!(!sim.active.borrow().iter().any(runs), "{what}");
    let rules = sim.rules.borrow().is_some();
    assert!(!rules || sim.may_have_rules.get(), "{what}");
    if there(&sim.paths.dir.join(DIR)) {
        // It has left the rest to the next boot.
        sim.reboot();
    }
    if !sim.ended_first.get() {
        assert_eq!(sim.installed().version, "1.0.3", "{what}");
        assert_eq!(sim.state(), Some(State::Interrupted), "{what}");
    }
    // So no version is offered again and again without somebody who switches the guard on.
    sim.update(&new()).unwrap_err();
    true
}

/// With `trial` or `ok` the edge would take the guard from before for one that somebody chose, and never offer the new
/// one again.
#[test]
fn a_trial_that_ends_as_the_guard_is_off_says_so() {
    let result = |sim: &Sim| {
        let last = sim.paths.outcome().unwrap().unwrap();
        (last.version, last.state, last.reason.unwrap())
    };
    // Lifted between the update and the restart.
    let sim = Sim::new(&old());
    sim.update(&new()).unwrap();
    sim.switch_off();
    sim.reboot();
    assert_eq!(sim.installed().version, "1.0.3");
    assert_eq!(
        result(&sim),
        ("1.0.4".into(), State::Interrupted, SWITCHED_OFF.into())
    );
    // Not while it is off, and as usual once it is on again.
    sim.update(&new()).unwrap_err();
    sim.enable(GUARD_UNIT);
    sim.start_units(false);
    sim.update(&new()).unwrap();
    sim.reboot();
    sim.assert_runs("1.0.4");
    assert_eq!(sim.state(), Some(State::Ok));

    // While the judge goes back because of a fault. That may come from switching it off too.
    let sim = Sim::new(&old());
    sim.update(&Guard {
        unordered: true,
        ..new()
    })
    .unwrap();
    *sim.meanwhile.borrow_mut() = Some((format!("stop {WATCH_UNIT}"), Box::new(Sim::switch_off)));
    sim.reboot();
    let (version, state, reason) = result(&sim);
    assert_eq!((&*version, state), ("1.0.4", State::Interrupted));
    assert!(reason.starts_with(SWITCHED_OFF), "{reason}");
    assert!(reason.contains("the networks don't wait for it"), "{reason}");

    // Rules that somebody removed don't come back.
    let sim = Sim::new(&old());
    *sim.meanwhile.borrow_mut() = Some((format!("reset-failed {WATCH_UNIT}"), Box::new(Sim::switch_off)));
    sim.update(&new()).unwrap();
    assert!(sim.rules.borrow().is_none());
    assert_eq!(result(&sim).1, State::Interrupted);

    // During a further update, by hand, of a guard on trial.
    let sim = Sim::new(&old());
    sim.update(&new()).unwrap();
    *sim.meanwhile.borrow_mut() = Some((format!("stop {WATCH_UNIT}"), Box::new(Sim::switch_off)));
    sim.update(&self::version("1.0.5")).unwrap();
    assert_eq!(
        result(&sim),
        ("1.0.5".into(), State::Interrupted, SWITCHED_OFF.into())
    );
    wait(&sim, &sim.paths).unwrap_err();
}

/// As on a full disk. The old guard's check and watcher go on.
#[test]
fn nothing_stops_before_the_state_is_saved() {
    let sim = Sim::new(&old());
    prepare(&sim, &sim.paths, &sim.binary(&new())).unwrap();
    let no_file = |sim: &Sim| {
        let trial = sim.paths.update("trial.json");
        fs::remove_file(&trial).unwrap();
        fs::create_dir(&trial).unwrap();
    };
    *sim.meanwhile.borrow_mut() = Some((format!("start {CHECK_UNIT}"), Box::new(no_file)));
    judge(&sim, &sim.paths).unwrap_err();
    assert!(!sim.called(&format!("stop {CHECK_TIMER}")));
    sim.assert_installed("1.0.3");
}

#[test]
fn a_full_disk_does_not_keep_the_bad_guard() {
    for bad in [
        Guard {
            check_fails: true,
            ..new()
        },
        Guard {
            leaks_after_boot: true,
            ..new()
        },
        Guard {
            starts_late: true,
            ..new()
        },
    ] {
        for larger in [false, true] {
            let sim = Sim::new(&old());
            sim.full.set(true);
            sim.no_room.set(larger);
            sim.update(&bad).unwrap();
            sim.reboot();
            sim.assert_runs("1.0.3");
            assert!(!larger || !there(&sim.paths.installed().with_extension("tmp")));
        }
    }
}

#[test]
fn an_older_guard_is_not_an_update() {
    let sim = Sim::new(&new());
    let refused = sim.update(&old()).unwrap_err().to_string();
    assert!(refused.contains("`install`"), "{refused}");
    sim.assert_runs("1.0.4");
    assert_eq!(sim.state(), None);
}

/// The rules in UniFi and their targets are only in there.
#[test]
fn a_ledger_that_is_gone_comes_back_with_the_guard() {
    let mut ledger = StateLedger::new(ManagedOwner::Guard);
    ledger.backstop_snat_targets.insert([192, 0, 2, 1].into());
    let ledger = serde_json::to_string(&ledger).unwrap();
    for at_boot in [true, false] {
        let sim = Sim::new(&old());
        let path = state_path_for(&sim.paths.config);
        fs::write(&path, &ledger).unwrap();
        let gone = |sim: &Sim| fs::remove_file(state_path_for(&sim.paths.config)).unwrap();
        if at_boot {
            sim.update(&Guard {
                leaks_after_boot: true,
                ..new()
            })
            .unwrap();
            gone(&sim);
            sim.reboot();
        } else {
            *sim.meanwhile.borrow_mut() = Some((format!("reset-failed {WATCH_UNIT}"), Box::new(gone)));
            sim.update(&Guard {
                check_fails: true,
                ..new()
            })
            .unwrap();
        }
        sim.assert_runs("1.0.3");
        assert_eq!(fs::read_to_string(&path).unwrap(), ledger, "{at_boot}");
    }

    // A further guard would make a new one.
    let sim = Sim::new(&old());
    let path = state_path_for(&sim.paths.config);
    fs::write(&path, &ledger).unwrap();
    sim.update(&new()).unwrap();
    fs::remove_file(&path).unwrap();
    sim.update(&Guard {
        check_fails: true,
        ..version("1.0.5")
    })
    .unwrap();
    sim.assert_runs("1.0.3");
    assert_eq!(fs::read_to_string(&path).unwrap(), ledger);
}

#[test]
fn uninstall_forgets_the_update() {
    let sim = Sim::new(&old());
    sim.update(&new()).unwrap();
    let mut calls = Vec::new();
    forget(
        &state_path_for(&sim.paths.config),
        &sim.paths.systemd,
        &mut |args: &[&str]| {
            calls.push(args.join(" "));
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(calls, [format!("disable --now {UPDATE_UNIT}")]);
    assert!(!there(&sim.paths.dir.join(DIR)));
    assert!(sim.paths.outcome().unwrap().is_none());
    assert!(!there(&sim.paths.systemd.join(UPDATE_UNIT)));
}

#[test]
fn the_installed_guard_judges_unless_it_cannot() {
    let proven = |sim: &Sim, this: &Path| sim.paths.proven_guard(sim, this).unwrap();
    let sim = Sim::new(&old());
    let from = sim.binary(&new());
    assert_eq!(proven(&sim, &from), Some(sim.paths.installed()));
    assert_eq!(proven(&sim, &sim.paths.installed()), None);
    // Now the installed one is itself on trial.
    sim.update(&new()).unwrap();
    assert_eq!(proven(&sim, &from), Some(sim.paths.judge()));
    // A guard that doesn't answer isn't one that can't judge.
    fs::write(sim.paths.judge(), "cut off").unwrap();
    sim.paths.proven_guard(&sim, &from).unwrap_err();

    let sim = Sim::new(&version("1.0.2"));
    assert_eq!(proven(&sim, &sim.binary(&new())), None);
}

/// Its units would go on with the other configuration, or not at all.
#[test]
fn a_guard_with_its_configuration_elsewhere_is_not_updated() {
    let sim = Sim::new(&old());
    let unit = fs::read_to_string(sim.unit()).unwrap();
    fs::write(sim.unit(), unit.replace("/egress.json", "/other/egress.json")).unwrap();
    sim.update(&new()).unwrap_err();
    assert_eq!(sim.installed().version, "1.0.3");
    assert!(!there(&sim.paths.dir.join(DIR)));
}

/// The judge didn't start. The guard installed now is on trial itself, and not the way back.
#[test]
fn an_update_that_was_only_prepared_keeps_the_way_back() {
    let sim = Sim::new(&old());
    sim.update(&new()).unwrap();
    prepare(&sim, &sim.paths, &sim.binary(&version("1.0.5"))).unwrap();
    sim.update(&Guard {
        check_fails: true,
        ..version("1.0.6")
    })
    .unwrap();
    sim.assert_runs("1.0.3");
}

#[test]
fn a_guard_that_somebody_installed_during_a_trial_is_the_way_back() {
    let bad = Guard {
        check_fails: true,
        ..version("1.0.6")
    };
    for judged in [true, false] {
        let sim = Sim::new(&old());
        if judged {
            sim.update(&new()).unwrap();
        } else {
            prepare(&sim, &sim.paths, &sim.binary(&new())).unwrap();
        }
        sim.install(&sim.binary(&version("1.0.5")), true).unwrap();
        sim.start_units(false);
        sim.update(&bad).unwrap();
        sim.assert_runs("1.0.5");
    }
    // Nor does a restart undo it.
    let sim = Sim::new(&old());
    prepare(&sim, &sim.paths, &sim.binary(&new())).unwrap();
    sim.install(&sim.binary(&version("1.0.5")), true).unwrap();
    sim.reboot();
    sim.assert_runs("1.0.5");
}

/// `install` would make a new one that enforces.
#[test]
fn a_configuration_that_is_gone_comes_back_with_the_guard() {
    let monitor = include_str!("../../egress.example.json").replace("\"enforce\"", "\"monitor\"");
    for boots in [1, 2] {
        let sim = Sim::new(&old());
        fs::write(&sim.paths.config, &monitor).unwrap();
        sim.update(&Guard {
            apply_fails_at_boot: true,
            ..new()
        })
        .unwrap();
        fs::remove_file(&sim.paths.config).unwrap();
        if boots == 2 {
            // The second one puts the files back before the guard starts.
            assert!(sim.cut(8, || sim.reboot()));
        }
        sim.reboot();
        sim.assert_runs("1.0.3");
        assert_eq!(fs::read_to_string(&sim.paths.config).unwrap(), monitor);
    }

    // While the new guard is installed, too.
    let sim = Sim::new(&old());
    prepare(&sim, &sim.paths, &sim.binary(&new())).unwrap();
    fs::remove_file(&sim.paths.config).unwrap();
    sim.run_judge();
    sim.assert_runs("1.0.3");
    assert!(there(&sim.paths.config));
}

#[test]
fn the_rules_from_before_get_a_second_try_at_boot() {
    let sim = Sim::new(&old());
    sim.update(&Guard {
        apply_fails_at_boot: true,
        ..new()
    })
    .unwrap();
    sim.busy.set(2);
    // `go_on_booting` asserts that the rules are there before the networks.
    sim.reboot();
    sim.assert_runs("1.0.3");

    // It ends if that never works: a gateway without networks is no better.
    let sim = Sim::new(&old());
    sim.update(&new()).unwrap();
    sim.busy.set(u32::MAX);
    sim.reboot();
    sim.assert_installed("1.0.4");
}

#[test]
fn nothing_changes_while_the_old_units_still_run() {
    let sim = Sim::new(&old());
    sim.stuck.set(true);
    sim.update(&new()).unwrap();
    sim.assert_runs("1.0.3");
    assert!(!sim.called(&format!("restart {GUARD_UNIT}")));
    assert_eq!(sim.state(), Some(State::Interrupted));

    // A guard that is on trial stays so.
    let sim = Sim::new(&old());
    sim.update(&Guard {
        apply_fails_at_boot: true,
        ..new()
    })
    .unwrap();
    sim.stuck.set(true);
    sim.update(&version("1.0.5")).unwrap();
    sim.assert_installed("1.0.4");
    sim.stuck.set(false);
    sim.reboot();
    sim.assert_runs("1.0.3");

    // The way back doesn't wait for them.
    let sim = Sim::new(&old());
    sim.update(&Guard {
        apply_fails_at_boot: true,
        ..new()
    })
    .unwrap();
    sim.stuck.set(true);
    sim.reboot();
    sim.assert_runs("1.0.3");
}

#[test]
fn the_watcher_from_before_starts_after_one_that_crashed() {
    let sim = Sim::new(&old());
    sim.update(&Guard {
        watcher_crashes: true,
        ..new()
    })
    .unwrap();
    sim.assert_runs("1.0.3");
}

/// The edge would bring a version again if nothing said that it was there, or that it failed.
#[test]
fn an_older_guard_installed_by_hand_keeps_the_result_of_the_newer_one() {
    let by_hand = |sim: &Sim, version: &str| {
        let binary = sim.binary(&self::version(version));
        sim.install(&binary, true).unwrap();
        installed_by_hand(&sim.paths.config, version).unwrap();
        let last = sim.paths.outcome().unwrap().unwrap();
        (last.version, last.state)
    };
    let sim = Sim::new(&old());
    sim.update(&Guard {
        check_fails: true,
        ..new()
    })
    .unwrap();
    assert_eq!(by_hand(&sim, "1.0.3"), ("1.0.4".into(), State::Failed));
    // The one that failed, and a newer one.
    assert_eq!(by_hand(&sim, "1.0.4"), ("1.0.4".into(), State::Ok));
    assert_eq!(by_hand(&sim, "1.0.3"), ("1.0.4".into(), State::Ok));
    assert_eq!(by_hand(&sim, "1.0.5"), ("1.0.5".into(), State::Ok));
    assert_eq!(by_hand(&sim, "1.0.4"), ("1.0.5".into(), State::Ok));

    // During a trial: the newest one that was there counts. The one on trial can still go back.
    let sim = Sim::new(&old());
    sim.update(&new()).unwrap();
    assert_eq!(by_hand(&sim, "1.0.4"), ("1.0.4".into(), State::Trial));
    assert_eq!(by_hand(&sim, "1.0.3"), ("1.0.4".into(), State::Trial));
    assert_eq!(by_hand(&sim, "1.0.5"), ("1.0.5".into(), State::Ok));
    assert_eq!(by_hand(&sim, "1.0.4"), ("1.0.5".into(), State::Ok));
    // One that was only cut off would be tried again.
    let interrupted = |sim: &Sim| sim.paths.report("1.0.6", State::Interrupted, None).unwrap();
    interrupted(&sim);
    assert_eq!(by_hand(&sim, "1.0.4"), ("1.0.6".into(), State::Failed));
    // The judge installs guards too.
    interrupted(&sim);
    let mut trial = sim.paths.trial().unwrap().unwrap();
    for phase in [Phase::Switching, Phase::GoingBack] {
        trial.phase = phase;
        sim.paths.save(&trial).unwrap();
        assert_eq!(by_hand(&sim, "1.0.4"), ("1.0.6".into(), State::Interrupted));
    }
    // Without a result, as after a first installation.
    let sim = Sim::new(&new());
    assert_eq!(by_hand(&sim, "1.0.4"), ("1.0.4".into(), State::Ok));
}

#[test]
fn a_change_of_the_configuration_during_a_trial_stays() {
    let sim = Sim::new(&old());
    sim.update(&Guard {
        apply_fails_at_boot: true,
        ..new()
    })
    .unwrap();
    let changed = include_str!("../../egress.example.json").replace("880", "881");
    fs::write(&sim.paths.config, &changed).unwrap();
    sim.reboot();
    sim.assert_runs("1.0.3");
    assert_eq!(fs::read_to_string(&sim.paths.config).unwrap(), changed);

    // Also a mode that somebody set together with something that the guard from before can't read.
    let sim = Sim::new(&Guard {
        refuses: Some("881".to_string()),
        ..old()
    });
    sim.update(&Guard {
        apply_fails_at_boot: true,
        ..new()
    })
    .unwrap();
    let changed = changed.replace("\"enforce\"", "\"monitor\"");
    fs::write(&sim.paths.config, &changed).unwrap();
    sim.reboot();
    sim.assert_runs("1.0.3");
    let back = load_config(&sim.paths.config).unwrap();
    assert_eq!(back.mode, crate::config::Mode::Monitor);
    assert!(!fs::read_to_string(&sim.paths.config).unwrap().contains("881"));
}

#[test]
fn a_damaged_guard_is_not_one_that_somebody_installed() {
    for damage in [
        |guard: &Path| fs::write(guard, "cut off").unwrap(),
        |guard: &Path| fs::remove_file(guard).unwrap(),
    ] {
        let sim = Sim::new(&old());
        sim.update(&new()).unwrap();
        damage(&sim.paths.installed());
        sim.reboot();
        sim.assert_runs("1.0.3");
    }
}

/// Without a result the edge would ask for the failed version again and again.
#[test]
fn a_failure_that_cannot_be_reported_keeps_the_trial_open() {
    let sim = Sim::new(&old());
    let result = sim.paths.dir.join(RESULT);
    fs::create_dir(&result).unwrap();
    let bad = Guard {
        check_fails: true,
        ..new()
    };
    sim.update(&bad).unwrap();
    sim.assert_installed("1.0.3");
    sim.update(&bad).unwrap_err();
    fs::remove_dir(&result).unwrap();
    sim.run_judge();
    sim.assert_runs("1.0.3");
    assert_eq!(sim.state(), Some(State::Failed));
}

/// The power fails before every step in turn, once and then again before every step of the boot after it.
#[test]
fn a_power_cut_at_any_step_leaves_one_whole_guard() {
    let guards = [
        (new(), "1.0.4"),
        (
            Guard {
                check_fails: true,
                ..new()
            },
            "1.0.3",
        ),
        (
            Guard {
                no_lan_after_boot: true,
                ..new()
            },
            "1.0.3",
        ),
    ];
    for (guard, last) in guards {
        // One run without a power cut, then the update and its boot, cut at each step.
        for again in [None, Some(0), Some(2), Some(5), Some(9), Some(14)] {
            for steps in 0.. {
                let sim = Sim::new(&old());
                let cut = sim.cut(steps, || {
                    sim.update(&guard).unwrap();
                    sim.reboot();
                });
                if !cut {
                    sim.assert_runs(last);
                    break;
                }
                if let Some(again) = again {
                    sim.cut(again, || sim.reboot());
                }
                sim.reboot();
                let installed = sim.installed().version;
                sim.assert_installed(&installed);
                assert!(!sim.wants(UPDATE_UNIT).is_symlink(), "{steps} {again:?}");
                assert!(installed == "1.0.3" || last == "1.0.4", "{steps} {again:?}");
                // Files may be left of an update that hadn't begun or had ended. They disturb nothing.
                if installed == "1.0.3" {
                    sim.update(&new()).unwrap();
                    sim.reboot();
                }
                sim.assert_runs("1.0.4");
            }
        }
    }
}

/// The edge tries an interrupted update again. A guard that takes the gateway down each time must not
/// get a third time.
#[test]
fn an_update_is_cut_off_twice_at_most() {
    // The first moment at which the new guard is installed.
    let steps = (0..)
        .find(|&steps| {
            let sim = Sim::new(&old());
            assert!(sim.cut(steps, || sim.update(&new()).unwrap()));
            sim.installed().version == "1.0.4"
        })
        .unwrap();
    let sim = Sim::new(&old());
    // Switching the guard off is no time of these.
    sim.update(&new()).unwrap();
    sim.switch_off();
    sim.reboot();
    assert_eq!(sim.state(), Some(State::Interrupted));
    sim.enable(GUARD_UNIT);
    sim.start_units(false);
    for state in [State::Interrupted, State::Failed] {
        assert!(sim.cut(steps, || sim.update(&new()).unwrap()));
        sim.reboot();
        sim.assert_runs("1.0.3");
        assert_eq!(sim.state(), Some(state));
    }
}

#[test]
fn the_unit_starts_before_the_guard_and_the_networks() {
    let sim = Sim::new(&old());
    sim.update(&new()).unwrap();
    let unit = fs::read_to_string(sim.paths.systemd.join(UPDATE_UNIT)).unwrap();
    for line in [
        format!(
            "Before={GUARD_UNIT} sysinit.target network-init.service udapi-server.service shutdown.target"
        ),
        format!(
            "ExecStart={} --config {} judge-update",
            sim.paths.judge().display(),
            sim.paths.config.display()
        ),
        "Type=notify".to_string(),
        "WantedBy=sysinit.target".to_string(),
    ] {
        assert!(unit.lines().any(|l| l == line), "{line}\n{unit}");
    }
}

#[test]
fn a_guard_that_is_only_enabled_or_only_running_is_not_updated() {
    let sim = Sim::new(&old());
    sim.active.borrow_mut().remove(GUARD_UNIT);
    sim.update(&new()).unwrap_err();
    sim.active.borrow_mut().insert(GUARD_UNIT.to_string());
    fs::remove_file(sim.wants(GUARD_UNIT)).unwrap();
    sim.update(&new()).unwrap_err();
    assert_eq!(sim.installed().version, "1.0.3");
    assert!(!there(&sim.paths.dir.join(DIR)));
}

/// As systemd does after the judge was killed.
#[test]
fn a_judge_that_starts_again_in_the_same_boot_goes_on() {
    let sim = Sim::new(&old());
    sim.update(&new()).unwrap();
    // The trial needs a boot. That this one is still good doesn't end it.
    sim.run_judge();
    assert_eq!(sim.state(), Some(State::Trial));
    assert_eq!(sim.paths.trial().unwrap().unwrap().phase, Phase::Restart);

    // And in that boot, from the moment on at which the networks start.
    let mut cuts = 0;
    for steps in 0.. {
        let sim = Sim::new(&old());
        sim.update(&new()).unwrap();
        if !sim.cut(steps, || sim.reboot()) {
            break;
        }
        let open = sim.paths.trial().unwrap();
        if !sim.booting.get() && open.is_some_and(|trial| trial.phase == Phase::Booted) {
            sim.run_judge();
            sim.assert_runs("1.0.4");
            assert_eq!(sim.state(), Some(State::Ok), "{steps}");
            cuts += 1;
        }
    }
    assert!(cuts > 0);
}

/// The guard installed now is on trial itself, and never went through a boot.
#[test]
fn a_restart_before_a_further_update_began_ends_the_open_trial() {
    let sim = Sim::new(&old());
    sim.update(&new()).unwrap();
    prepare(&sim, &sim.paths, &sim.binary(&version("1.0.5"))).unwrap();
    sim.reboot();
    sim.assert_runs("1.0.3");
}

#[test]
fn a_cut_off_update_of_another_version_does_not_count() {
    // The first moment at which the new guard is installed.
    let steps = (0..)
        .find(|&steps| {
            let sim = Sim::new(&old());
            assert!(sim.cut(steps, || sim.update(&new()).unwrap()));
            sim.installed().version == "1.0.4"
        })
        .unwrap();
    let sim = Sim::new(&old());
    for guard in [new(), version("1.0.5")] {
        assert!(sim.cut(steps, || sim.update(&guard).unwrap()));
        sim.reboot();
        sim.assert_runs("1.0.3");
        assert_eq!(sim.state(), Some(State::Interrupted), "{}", guard.version);
    }
}

/// The new guard's entries tell what it set up in UniFi.
#[test]
fn a_ledger_that_can_be_read_stays_as_it_is() {
    let sim = Sim::new(&old());
    sim.update(&Guard {
        apply_fails_at_boot: true,
        ..new()
    })
    .unwrap();
    let path = state_path_for(&sim.paths.config);
    let mut ledger = StateLedger::new(ManagedOwner::Guard);
    ledger.backstop_snat_targets.insert([192, 0, 2, 1].into());
    let ledger = serde_json::to_string(&ledger).unwrap();
    fs::write(&path, &ledger).unwrap();
    sim.reboot();
    sim.assert_runs("1.0.3");
    assert_eq!(fs::read_to_string(&path).unwrap(), ledger);
}

/// Somebody may restart the gateway because of the fault. A fault seen only once may come from that restart.
#[test]
fn a_fault_seen_twice_counts_after_a_power_cut() {
    let bad = Guard {
        check_fails: true,
        ..new()
    };
    for steps in 0.. {
        let sim = Sim::new(&old());
        sim.calls.borrow_mut().clear();
        if !sim.cut(steps, || sim.update(&bad).unwrap()) {
            break;
        }
        let check = format!("start {CHECK_UNIT}");
        // The first one was with the old guard.
        let checks = sim.calls.borrow().iter().filter(|call| **call == check).count();
        sim.reboot();
        sim.assert_installed("1.0.3");
        assert_eq!(
            sim.state() == Some(State::Failed),
            checks > 2,
            "{steps}: {checks}"
        );
    }
}
