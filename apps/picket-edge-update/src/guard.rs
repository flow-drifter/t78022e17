//! Hands a new `picket-unifi-guard` to the one installed on this gateway.
//!
//! The edge asks for it with `releases/guard.json`, once it runs and has the signed guard of its own
//! release. This only checks that and starts the guard's `update`. The trial, the decision after a restart
//! and the way back are the guard's own: it tells how it went in its `guard-update.json`, which the edge reads.

use std::path::Path;

use picket_release::{GUARD_BINARY, GuardManifest};

use crate::api::{Pending, compare_versions};
use crate::error::{Context, Result};
use crate::fsx::Dir;
use crate::lock::{self, LOCK_WAIT};
use crate::platform::LAYOUT;
use crate::system::System;
use crate::uninstall::GUARD_UNIT;
use crate::update::{Env, PENDING_MAX, load_env_settings, parse_pending_bytes};
use crate::{bail, log};

/// Next to `pending.json` and of the same form. `picket-edge-update.path` waits for it too.
pub const REQUEST: &str = "guard.json";
/// Where the edge keeps the guards it downloaded, each in a directory named after its manifest's digest.
const DOWNLOADS: [&str; 2] = ["ap-guards", "bin"];
/// The copy in `bin/` that root checks and runs.
const COPY: &str = ".picket-unifi-guard";
pub(crate) const INSTALLED: &str = "/data/picket-unifi-guard/picket-unifi-guard";

/// Acts on `guard.json` if there is one, and deletes it: the edge asks again if it has to. Fails only if
/// it stays, as the path unit then starts this again.
pub fn run(env: &Env) -> Result<()> {
    let bin = Dir::open(env.root, LAYOUT.bin_dir)?;
    // Not while an `install` or `uninstall` by hand changes this gateway.
    let _lock = lock::acquire(&bin, env.sys, LOCK_WAIT).context("can't take the lock")?;
    let settings = load_env_settings(env)?;
    let data = Dir::open(env.root, &settings.data_dir)?;
    let releases = match data.subdir("releases") {
        Ok(dir) => dir,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    if releases.lstat(REQUEST)?.is_none() {
        return Ok(());
    }
    let done = if let Some(why) = &settings.unread {
        Err(crate::error::Error::msg(why.clone()))
    } else if settings.updates_enabled {
        hand_over(env, &bin, &data, &releases, &settings.release_keys)
    } else {
        Err(crate::error::Error::msg("updates_enabled is false in edge.json"))
    };
    match done {
        Ok(version) => log(&format!(
            "handed picket-unifi-guard {version} to the one installed"
        )),
        Err(e) => log(&format!("the guard on this gateway isn't updated: {e}")),
    }
    bin.remove(COPY)?;
    releases.remove(REQUEST)?;
    Ok(())
}

fn hand_over(env: &Env, bin: &Dir, data: &Dir, releases: &Dir, keys: &[String]) -> Result<String> {
    let request = releases
        .read_bounded(REQUEST, PENDING_MAX, true)
        .context(REQUEST)?;
    let Pending {
        version,
        blake3,
        manifest,
        minisig,
        ..
    } = parse_pending_bytes(&request).context(REQUEST)?;
    // The edge has started with this release and works. A guard of another one isn't the one to install.
    if version != crate::release_version() {
        bail!(
            "it is a guard of another release than {}",
            crate::release_version()
        );
    }
    let signed = GuardManifest::verify(
        manifest.as_bytes(),
        minisig.as_bytes(),
        keys,
        &version,
        &env.sys.host_arch(),
    )?;
    if signed.id().to_hex().as_str() != blake3 {
        bail!("the guard's manifest isn't the one asked for");
    }
    if std::fs::symlink_metadata(env.root.real(GUARD_UNIT)).is_err() {
        bail!("no guard is installed");
    }
    let installed = version_of(env.sys, &env.root.real(INSTALLED))?;
    if compare_versions(&installed, &version) != Some(std::cmp::Ordering::Less) {
        bail!("the guard installed is {installed}, which isn't older than {version}");
    }

    let downloads = DOWNLOADS
        .iter()
        .copied()
        .chain([blake3.as_str()])
        .try_fold(data.try_clone()?, |dir, name| dir.subdir(name))?;
    let bytes = downloads
        .read_bounded(GUARD_BINARY, signed.size(), false)
        .context(GUARD_BINARY)?;
    if !signed.matches(&bytes[..])? {
        bail!("the downloaded guard isn't the signed one");
    }
    bin.write_atomic(env.sys, COPY, &bytes, 0o755, (0, 0))?;
    // It returns once the installed guard has prepared the update and its judge runs, in a unit of its own.
    let copy = env.root.real(bin.logical_at(COPY));
    let out = env.sys.run(&copy, &["update", "--no-wait"], None)?;
    if !out.success() {
        bail!("{}", crate::printable(out.stderr.trim()));
    }
    Ok(version)
}

fn version_of(sys: &dyn System, guard: &Path) -> Result<String> {
    let out = sys.run(guard, &["--version"], None)?;
    match out.stdout.split_whitespace().last() {
        Some(version) if out.success() => Ok(version.to_owned()),
        _ => bail!("the installed guard doesn't tell its version"),
    }
}
