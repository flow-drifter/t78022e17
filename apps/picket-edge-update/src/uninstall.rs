//! `picket-edge-update uninstall [--yes]`, run by hand as root: takes the edge off the gateway.
//! Without `--yes` it only says what it would do.
//!
//! The order keeps DNS working and every failed step repeatable:
//!
//! 1. `picket-edge-helper dns-bypass on`: clients' DNS goes to the gateway's own resolver, past
//!    the redirects in UniFi, before the edge that answers them stops.
//! 2. The edge stops: running, it would put back what the next step removes.
//! 3. What needs the edge's stored state, its keys and the network, by the edge's own commands:
//!    `cleanup-unifi`, then `remove-ap-guards`. A failure stops here and deletes nothing.
//! 4. The firewall rules (`picket-edge-helper remove`), then the units. Once the redirects are
//!    gone, the bypass has nothing left to bypass.
//! 5. The files and accounts. The installer's own directory goes last, so that until then
//!    `bin/current/picket-edge-update uninstall` can finish a run cut short.
//!
//! It deletes only fixed names and what the edge's settings name, and there only a directory that
//! belongs to Picket's account and holds no mount.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use crate::accounts::{self, HELPER_GID, HELPER_UID, PICKET, PICKET_GID, PICKET_HELPER, PICKET_UID};
use crate::error::{Context, Error, Result};
use crate::fsx::{self, Dir, Root};
use crate::hostinfo;
use crate::install::{SSD_MARKER, parse_id};
use crate::lock::{self, LOCK_WAIT};
use crate::platform::{LAYOUT, Purpose, SSD_ID, SsdMount, UNIT_DIR, check_root_only, load_settings};
use crate::system::System;
use crate::systemd::Systemd;
use crate::units::{self, HELPER, UPDATE_SERVICE};
use crate::update::read_current;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UninstallOptions {
    pub yes: bool,
    /// Leave the `Picket:Default:` and `Picket:Allow:` groups and tags in UniFi.
    pub keep_profile_objects: bool,
    /// Go on when UniFi can't be cleaned up.
    pub ignore_unifi_errors: bool,
    /// Go on when an access point can't be cleaned.
    pub ignore_ap_errors: bool,
    /// Remove the DNS bypass although a redirect is still in the gateway's firewall.
    pub ignore_redirects: bool,
    /// Go on although the gateway's own guard will block the resolver clients are left with.
    pub ignore_gateway_guard: bool,
}

/// The unit of a gateway's own `picket-unifi-guard`, which exempts the `picket` account by name.
/// Its `uninstall` removes the unit but keeps its directory, so that says nothing.
pub(crate) const GUARD_UNIT: &str = "/etc/systemd/system/picket-unifi-guard.service";
/// The data directory's name while it is being deleted: a rename is all or nothing, so a run cut
/// short never leaves half the state for the next one to read.
const DELETING: &str = ".uninstalled";
const MAX_NAMES: usize = 100_000;
/// The access points and the UniFi objects can be found only from the edge's data.
const NO_STATE: &str = "the edge's data directory can't be opened, so what it made in UniFi and on access \
     points can't be looked up. If it is on a drive of its own, mount that; else check both by hand";
const GUARD_BLOCKS: &str = "picket-unifi-guard is installed on this gateway. While it enforces its rules it \
     blocks what UniFi's own resolver forwards, so clients left with that resolver lose DNS. Give clients an \
     outside DNS server or remove the guard as its README says, then add --ignore-gateway-guard if it stays";
const NO_HELPER: &str = "picket-edge-helper.service is missing or masked, and without it DNS would stop with \
     the edge. Unmask it or run `/data/picket/bin/current/picket-edge-update install`, then uninstall again";
const LEFT_RULES: &str = "A PicketEdge: NAT rule left in UniFi stops DNS on its network once the edge is \
     removed, until it is deleted there.";
const REDIRECTS_LEFT: &str = "UniFi may not have applied the deletion yet, which can take several minutes. \
     Picket's units and data were kept. The edge is stopped, and clients' DNS goes to the gateway's own \
     resolver, unfiltered. Wait a few minutes and run the same command again; it finishes the job. If the \
     rules stay, look for them in UniFi: a PicketEdge: NAT rule must be deleted there first, or DNS stops on \
     its network. Only if every rule named belongs to another DNS server on this gateway, add \
     --ignore-redirects";
const KEEP_PICKET: &str = "To keep Picket instead, run `/data/picket/bin/current/picket-edge-update install`, \
     then `/data/picket/bin/current/picket-edge-helper dns-bypass off`";

/// A directory to delete: `parent/name`.
struct Tree {
    parent: Dir,
    name: String,
}

impl Tree {
    fn path(&self) -> PathBuf {
        self.parent.logical_at(&self.name)
    }

    fn delete(&self) -> Result<()> {
        self.parent
            .remove(&self.name)
            .and_then(|_| self.parent.sync())
            .with_context(|| format!("can't delete {}", self.path().display()))
    }
}

/// What is on this gateway to remove.
#[derive(Default)]
struct Found {
    /// The installed version's binaries.
    release: Option<PathBuf>,
    units: Vec<String>,
    ssd: Option<Tree>,
    data: Option<Tree>,
    /// Whether the edge's data is there to work from, deletable or not.
    has_state: bool,
    /// The rest of the install directory, in the order it goes.
    dirs: Vec<Tree>,
    install_dir: Option<Tree>,
    /// Users and groups with Picket's names and IDs.
    accounts: Vec<&'static str>,
    guard: bool,
    /// What stays, and why.
    left: Vec<String>,
}

pub fn uninstall(
    root: &Root,
    sys: &dyn System,
    opts: &UninstallOptions,
    say: &mut dyn FnMut(&str),
) -> Result<()> {
    if !sys.is_root() {
        crate::bail!("uninstall must run as root");
    }
    if !sys.booted_with_systemd() {
        crate::bail!("uninstall needs a system booted with systemd");
    }
    // Everything below is opened, run and deleted through this path. install never makes it a link.
    if std::fs::symlink_metadata(root.real(LAYOUT.install_dir)).is_ok_and(|m| !m.is_dir()) {
        crate::bail!(
            "{} is a link or not a directory; nothing was changed",
            LAYOUT.install_dir
        );
    }
    // Held to the end, so no update or install runs meanwhile.
    let _lock = match Dir::open(root, LAYOUT.bin_dir) {
        Ok(bin) if opts.yes => Some(
            lock::acquire(&bin, sys, LOCK_WAIT)
                .map_err(|e| Error::msg(format!("{e}; nothing was changed")))?,
        ),
        _ => None,
    };
    let found = Found::read(root, sys)?;
    if found.is_empty() {
        for l in &found.left {
            say(&format!("Left: {l}"));
        }
        say("Picket's edge isn't installed here; nothing to remove.");
        return Ok(());
    }
    let run = Run {
        root,
        sys,
        opts,
        found,
    };
    if opts.yes {
        run.apply(say)
    } else {
        run.preview(say)
    }
}

impl Found {
    fn read(root: &Root, sys: &dyn System) -> Result<Found> {
        let mut f = Found {
            guard: std::fs::symlink_metadata(root.real(GUARD_UNIT)).is_ok(),
            ..Default::default()
        };
        if let Ok(bin) = Dir::open(root, LAYOUT.bin_dir) {
            f.release = read_current(&bin)
                .ok()
                .flatten()
                .map(|v| Path::new(LAYOUT.bin_dir).join(v));
        }
        f.read_units(root)?;
        f.read_dirs(root, sys)?;
        for (name, uid, gid) in [
            (PICKET_HELPER, HELPER_UID, HELPER_GID),
            (PICKET, PICKET_UID, PICKET_GID),
        ] {
            let user = accounts::lookup_user(root, name);
            let group = accounts::lookup_group(root, name);
            if user.is_none() && group.is_none() {
                continue;
            }
            if user.is_some_and(|u| u != (uid, gid)) || group.is_some_and(|g| g != gid) {
                f.left
                    .push(format!("the account {name}: its IDs aren't Picket's"));
            } else if name == PICKET && f.guard {
                f.left.push(format!(
                    "the account {name}: picket-unifi-guard on this gateway uses it"
                ));
            } else {
                f.accounts.push(name);
            }
        }
        Ok(f)
    }

    fn read_units(&mut self, root: &Root) -> Result<()> {
        let dir = match units::open_unit_dir(root) {
            Ok(d) => d,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e).with_context(|| format!("can't open {UNIT_DIR}")),
        };
        for (name, unit) in units::scan_installed(&dir)? {
            if unit.is_mask() {
                self.left
                    .push(format!("{UNIT_DIR}/{name}: a mask, which install never makes"));
            } else {
                self.units.push(name);
            }
        }
        for name in dir.names(MAX_NAMES)? {
            if name.strip_suffix(".d").is_some_and(units::is_managed_name) {
                self.left
                    .push(format!("{UNIT_DIR}/{name}: settings somebody added to the unit"));
            }
        }
        Ok(())
    }

    fn read_dirs(&mut self, root: &Root, sys: &dyn System) -> Result<()> {
        let settings = load_settings(root, &LAYOUT, sys, Purpose::Units, None)?;
        let mounts = hostinfo::parse_mountinfo(&sys.mountinfo().context("can't read the mount table")?);
        let mut tree = |path: &Path, uid: u32| -> Result<Option<Tree>> {
            let (Some(parent), Some(name)) = (path.parent(), path.file_name().and_then(OsStr::to_str)) else {
                return Ok(None);
            };
            let parent = match fsx::resolve_dir(root, parent) {
                Ok(d) => d,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(e) => return Err(e).with_context(|| format!("can't open {}", parent.display())),
            };
            let Some(meta) = parent.lstat(name)? else {
                return Ok(None);
            };
            let real = parent.logical_at(name);
            let why = if !meta.file_type().is_dir() {
                "it isn't a directory"
            } else if sys.owner(&meta, &real).0 != uid {
                "it doesn't belong to Picket's account"
            } else if mounts
                .iter()
                .any(|m| Path::new(&m.mount_point).starts_with(&real))
            {
                "something is mounted there; delete its contents by hand"
            } else {
                return Ok(Some(Tree {
                    parent,
                    name: name.to_owned(),
                }));
            };
            self.left.push(format!("{}: {why}", path.display()));
            Ok(None)
        };
        let data = Path::new(&settings.data_dir);
        self.data = tree(data, PICKET_UID)?;
        self.has_state = fsx::resolve_dir(root, data).is_ok();
        self.dirs.extend(tree(
            Path::new(&format!("{}{DELETING}", settings.data_dir)),
            PICKET_UID,
        )?);
        self.dirs.extend(tree(Path::new(LAYOUT.helper_dir), HELPER_UID)?);
        self.dirs.extend(tree(Path::new(LAYOUT.config_dir), 0)?);
        self.dirs.extend(tree(Path::new(LAYOUT.bin_dir), 0)?);
        self.install_dir = tree(Path::new(LAYOUT.install_dir), 0)?;

        let Some(ssd) = settings.ssd_dir.as_deref() else {
            return Ok(());
        };
        if settings.ssd_mount == SsdMount::FallbackParent {
            crate::bail!(
                "the SSD that holds {ssd} isn't mounted, so Picket's data on it can't be deleted. \
                 Nothing was changed. Mount it, or leave that data on the drive with \
                 `/data/picket/bin/current/picket-edge setup --ssd-dir none`, then uninstall again"
            );
        }
        if let Some(t) = tree(Path::new(ssd), PICKET_UID)? {
            // The settings' checks (another filesystem, none of root's paths) and the id `install`
            // wrote on both sides say the folder is this gateway's.
            let id = |d: std::io::Result<Dir>, name: &str| {
                d.ok()
                    .and_then(|d| d.read_bounded(name, 256, true).ok())
                    .and_then(|b| parse_id(&b))
            };
            let marker = id(t.parent.subdir(&t.name), SSD_MARKER);
            let ours = marker.is_some() && marker == id(fsx::resolve_dir(root, data), SSD_ID);
            if ours && matches!(settings.ssd_mount, SsdMount::Resolved(_)) {
                self.ssd = Some(t);
            } else {
                self.left.push(format!(
                    "{ssd}: its {SSD_MARKER} doesn't show that it is this gateway's"
                ));
            }
        }
        Ok(())
    }

    fn is_empty(&self) -> bool {
        self.release.is_none()
            && self.units.is_empty()
            && self.ssd.is_none()
            && self.data.is_none()
            && self.dirs.is_empty()
            && self.install_dir.is_none()
            && self.accounts.is_empty()
    }
}

struct Run<'a> {
    root: &'a Root,
    sys: &'a dyn System,
    opts: &'a UninstallOptions,
    found: Found,
}

impl Run<'_> {
    /// Runs one of the installed release's programs and passes its output on.
    fn release(
        &self,
        program: &str,
        args: &[&str],
        user: Option<(u32, u32)>,
        say: &mut dyn FnMut(&str),
    ) -> Result<()> {
        let Some(dir) = &self.found.release else {
            crate::bail!(
                "{}/current names no installed release, so {program} can't run; run install again first",
                LAYOUT.bin_dir
            );
        };
        // As install accepts them: only root may have put them there, since root runs them.
        for path in [PathBuf::from(LAYOUT.bin_dir), dir.clone(), dir.join(program)] {
            let meta = std::fs::symlink_metadata(self.root.real(&path))
                .with_context(|| format!("can't run {}", path.display()))?;
            check_root_only(self.sys, &meta, &path, false).map_err(|why| {
                Error::msg(format!(
                    "{program} isn't run, because {why}; run install again first"
                ))
            })?;
        }
        let what = format!("{program} {}", args.first().copied().unwrap_or_default());
        let out = self
            .sys
            .run(&self.root.real(dir.join(program)), args, user)
            .with_context(|| format!("can't run {what}"))?;
        for line in out.stdout.lines().chain(out.stderr.lines()) {
            say(&format!("  {line}"));
        }
        if !out.success() {
            crate::bail!("{what} failed");
        }
        Ok(())
    }

    /// Whether a step with this program is due. The units go only after every such step succeeded;
    /// without them, a program that is gone was deleted by a run cut short.
    fn can_run(&self, program: &str) -> bool {
        !self.found.units.is_empty()
            || self.found.release.as_ref().is_some_and(|d| {
                // Any other error is for the run of the program to report.
                !std::fs::symlink_metadata(self.root.real(d.join(program)))
                    .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
            })
    }

    /// The edge's own commands, as its own user: root needn't trust what the edge wrote.
    fn edge(&self, command: &str, extra: &[&str], say: &mut dyn FnMut(&str)) -> Result<()> {
        let mut args = vec![command];
        args.extend(extra);
        if self.opts.yes {
            args.push("--yes");
        }
        self.release("picket-edge", &args, Some((PICKET_UID, PICKET_GID)), say)
    }

    fn cleanup_unifi(&self, say: &mut dyn FnMut(&str)) -> Result<()> {
        let extra: &[&str] = if self.opts.keep_profile_objects {
            &[]
        } else {
            &["--include-profile-objects"]
        };
        self.edge("cleanup-unifi", extra, say)
    }

    fn preview(&self, say: &mut dyn FnMut(&str)) -> Result<()> {
        let f = &self.found;
        let mut failed = Vec::new();
        if f.has_state && self.can_run("picket-edge") {
            say("In UniFi:");
            if let Err(e) = self.cleanup_unifi(say) {
                failed.push(e.to_string());
            }
            if !self.opts.keep_profile_objects {
                say(
                    "  A Picket:Default: or Picket:Allow: group or tag listed for deletion goes with its \
                     members. --keep-profile-objects keeps them all.",
                );
            }
            say("On access points:");
            if let Err(e) = self.edge("remove-ap-guards", &[], say) {
                failed.push(e.to_string());
            }
        } else if !f.units.is_empty() {
            failed.push(NO_STATE.into());
        }
        if !f.units.is_empty() && !f.units.iter().any(|u| u == HELPER) {
            failed.push(NO_HELPER.into());
        }
        if f.guard && !self.opts.ignore_gateway_guard {
            failed.push(GUARD_BLOCKS.into());
        }
        say("On this gateway:");
        say("  Picket's firewall rules, chains and ipsets");
        for u in &f.units {
            say(&format!("  {UNIT_DIR}/{u}"));
        }
        for t in f.ssd.iter().chain(&f.data).chain(&f.dirs).chain(&f.install_dir) {
            say(&format!("  {}", t.path().display()));
        }
        for a in &f.accounts {
            say(&format!("  the user and group {a}"));
        }
        self.closing(say);
        if !failed.is_empty() {
            crate::bail!(
                "nothing was changed, and `uninstall --yes` would stop: {}",
                failed.join("; ")
            );
        }
        say("Nothing was changed. Run `uninstall --yes` to remove all this.");
        Ok(())
    }

    fn apply(&self, say: &mut dyn FnMut(&str)) -> Result<()> {
        let f = &self.found;
        let sd = Systemd { sys: self.sys };
        let has = |unit: &str| f.units.iter().any(|u| u == unit);
        if f.guard && !f.units.is_empty() && !self.opts.ignore_gateway_guard {
            crate::bail!("nothing was changed: {GUARD_BLOCKS}");
        }

        if !f.units.is_empty() {
            if !has(HELPER) {
                crate::bail!("nothing was changed: {NO_HELPER}");
            }
            say("Sending clients' DNS to the gateway's own resolver");
            // Enabled too: after a reboot nothing else would start it, and the bypass would be gone.
            sd.enable(HELPER)
                .and_then(|()| sd.start(HELPER))
                .and_then(|()| self.release("picket-edge-helper", &["dns-bypass", "on"], None, say))
                .context(
                    "nothing was removed, because DNS would stop with the edge. \
                     `/data/picket/bin/current/picket-edge-update install` repairs the helper",
                )?;
        }
        say("Stopping the edge");
        for u in f.units.iter().filter(|u| u.as_str() != HELPER) {
            if u == UPDATE_SERVICE {
                // It could only be waiting for the lock this run holds.
                let out = self.sys.systemctl(&["stop", u])?;
                if !out.success() {
                    crate::bail!("can't stop {u}: {}", out.stderr.trim());
                }
            } else {
                sd.disable_now(u)
                    .with_context(|| format!("nothing was removed. {KEEP_PICKET}"))?;
            }
        }

        if f.has_state && self.can_run("picket-edge") {
            say("Removing Picket's objects from UniFi");
            let done = self.cleanup_unifi(say);
            self.go_on(done, self.opts.ignore_unifi_errors, "--ignore-unifi-errors", say)?;
            say("Removing picket-unifi-guard from access points");
            let done = self.edge("remove-ap-guards", &[], say);
            self.go_on(done, self.opts.ignore_ap_errors, "--ignore-ap-errors", say)?;
        } else if !f.units.is_empty() {
            let ignore = self.opts.ignore_unifi_errors && self.opts.ignore_ap_errors;
            let flags = "--ignore-unifi-errors --ignore-ap-errors";
            self.go_on(Err(Error::msg(NO_STATE)), ignore, flags, say)?;
        }

        if has(HELPER) {
            // With the helper still running: it keeps the bypass in place.
            say("Waiting for UniFi to drop the redirects, for up to 4 minutes");
            let args = ["wait-redirects-gone", "--state-dir", LAYOUT.helper_dir];
            if let Err(e) = self.release("picket-edge-helper", &args, None, say) {
                // Without the bypass, a redirect to the edge would lead nowhere.
                if !self.opts.ignore_redirects {
                    crate::bail!("{e}. {REDIRECTS_LEFT}. {KEEP_PICKET}");
                }
                say(&format!(
                    "WARNING: {e}; going on because of --ignore-redirects. {LEFT_RULES}"
                ));
            }
            sd.disable_now(HELPER)?;
        }
        if self.can_run("picket-edge-helper") {
            say("Removing the firewall rules");
            let args = ["remove", "--state-dir", LAYOUT.helper_dir];
            self.release("picket-edge-helper", &args, None, say)
                .context("Picket's units and data were kept; run uninstall again")?;
        }
        self.restore_xtables_lock()?;
        self.delete_units(&sd)?;
        self.delete_files(say)?;
        self.closing(say);
        say("Picket's edge is removed.");
        Ok(())
    }

    /// Stops at a failed step that needs the edge's data, unless told to go on without it.
    fn go_on(&self, done: Result<()>, ignore: bool, flag: &str, say: &mut dyn FnMut(&str)) -> Result<()> {
        match done {
            Err(e) if ignore => {
                say(&format!("WARNING: {e}; going on because of {flag}. {LEFT_RULES}"));
                Ok(())
            }
            Err(e) => crate::bail!(
                "{e}. Picket's units and data were kept. The edge is stopped, and clients' DNS goes to \
                 the gateway's own resolver, unfiltered. Fix the cause and run `uninstall --yes` again, \
                 or add {flag} to go on without it. {LEFT_RULES} {KEEP_PICKET}"
            ),
            Ok(()) => Ok(()),
        }
    }

    /// The helper's unit gave its group read access to iptables' lock file.
    fn restore_xtables_lock(&self) -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let Ok((file, meta)) = Dir::open_follow(self.root, "/run")?.open_regular("xtables.lock") else {
            return Ok(());
        };
        let path = Path::new("/run/xtables.lock");
        if self.sys.owner(&meta, path).1 == HELPER_GID {
            self.sys.chown(&file, path, 0, 0)?;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        Ok(())
    }

    fn delete_units(&self, sd: &Systemd<'_>) -> Result<()> {
        if self.found.units.is_empty() {
            return Ok(());
        }
        let dir = units::open_unit_dir(self.root)?;
        // The helper's last: while any other is left, the next run needs it.
        let (helper, rest): (Vec<_>, Vec<_>) = self.found.units.iter().partition(|u| *u == HELPER);
        for u in rest.into_iter().chain(helper) {
            dir.remove(u).with_context(|| format!("can't delete {u}"))?;
        }
        dir.sync()?;
        sd.daemon_reload()?;
        // systemd goes on listing a unit it had to kill as failed, though its file is gone. It
        // fails for the units it has forgotten, which is what this is for.
        let mut args = vec!["reset-failed"];
        args.extend(self.found.units.iter().map(String::as_str));
        self.sys.systemctl(&args)?;
        Ok(())
    }

    fn delete_files(&self, say: &mut dyn FnMut(&str)) -> Result<()> {
        let f = &self.found;
        say("Deleting Picket's files and accounts");
        if let Some(ssd) = &f.ssd {
            // The marker goes last: without it the next run couldn't tell the folder is ours.
            let dir = ssd.parent.subdir(&ssd.name)?;
            for name in dir.names(MAX_NAMES)?.iter().filter(|n| *n != SSD_MARKER) {
                dir.remove(name)
                    .with_context(|| format!("can't delete {}", dir.logical_at(name).display()))?;
            }
            self.sys.checkpoint("uninstall_ssd")?;
            ssd.delete()?;
        }
        if let Some(data) = &f.data {
            let deleting = Tree {
                parent: data.parent.try_clone()?,
                name: format!("{}{DELETING}", data.name),
            };
            // One left by a run cut short, after which install made a new data directory.
            if f.dirs.iter().any(|d| d.path() == deleting.path()) {
                deleting.delete()?;
            }
            data.parent
                .rename(&data.name, &deleting.name)
                .with_context(|| format!("can't rename {}", data.path().display()))?;
            self.sys.checkpoint("uninstall_data")?;
            deleting.delete()?;
        }
        for name in &f.accounts {
            self.delete_account(name)?;
        }
        self.sys.checkpoint("uninstall_dirs")?;
        for d in &f.dirs {
            d.delete()?;
        }
        if let Some(d) = &f.install_dir {
            let rest = d.parent.subdir(&d.name)?.names(MAX_NAMES)?;
            if rest.is_empty() {
                d.delete()?;
            } else {
                say(&format!(
                    "Left: {}, which holds files that aren't Picket's: {}",
                    d.path().display(),
                    rest.join(", ")
                ));
            }
        }
        Ok(())
    }

    /// `userdel` also deletes the user's own group where the system is set up so.
    fn delete_account(&self, name: &str) -> Result<()> {
        let tool = |program: &str| -> Result<()> {
            let out = self
                .sys
                .run(Path::new(program), &[name], None)
                .with_context(|| format!("can't run {program} {name}"))?;
            if !out.success() {
                crate::bail!(
                    "{program} {name} failed: {}. Picket's data is deleted; run uninstall again to finish",
                    out.stderr.trim()
                );
            }
            Ok(())
        };
        if accounts::lookup_user(self.root, name).is_some() {
            tool("userdel")?;
        }
        if accounts::lookup_group(self.root, name).is_some() {
            tool("groupdel")?;
        }
        Ok(())
    }

    fn closing(&self, say: &mut dyn FnMut(&str)) {
        for l in &self.found.left {
            say(&format!("Left: {l}"));
        }
        say(
            "After the removal, clients use the DNS server their network gives them. For most networks \
             that is this gateway, where UniFi's own resolver answers, without Picket's filtering. Change \
             the DNS setting of devices that use Picket's DoH or DoT names.",
        );
        if self.found.guard {
            say(
                "WARNING: picket-unifi-guard on this gateway stays, and while it enforces its rules it \
                 blocks what UniFi's own resolver forwards.",
            );
        }
        say("Then delete this edge in Core, and its API key in UniFi.");
    }
}
