//! Default paths and the `data_dir` layout.

use std::path::{Path, PathBuf};

use picket_edge_update::platform::SSD_ID;

/// Default runtime directory (the unit's `RuntimeDirectory=picket`).
pub const DEFAULT_RUNTIME_DIR: &str = "/run/picket";

/// The admin socket's file name inside the runtime directory.
pub const ADMIN_SOCKET: &str = "edge.sock";

/// The installed layout's `bin/` directory, found from our own executable: an installed edge runs
/// as `<install>/bin/<version>/picket-edge` next to `<install>/bin/current`. Anything else (a
/// development build) has no install directory, so no updater result to import (edge.md §14).
pub fn install_bin_dir() -> Option<PathBuf> {
    let exe = std::fs::read_link("/proc/self/exe").ok()?;
    install_bin_dir_from(&exe)
}

/// Fails if this is an installed edge of another release than `bin/current` names: the updater
/// switched releases, or back, as it started. It must not go on beside the one that is to run, and
/// write the state that one goes on with. The unit starts through `bin/current`, so its next start
/// passes.
pub fn ensure_current() -> anyhow::Result<()> {
    if let Ok(exe) = std::fs::read_link("/proc/self/exe")
        && let Some(bin) = install_bin_dir_from(&exe)
        && let Ok(current) = std::fs::read_link(bin.join("current"))
        && let (Some(ours), Some(current)) =
            (version_dir(&exe).and_then(Path::file_name), current.file_name())
    {
        anyhow::ensure!(
            ours == current,
            "{} is no longer the current release ({} is): the next start runs that one",
            ours.display(),
            current.display()
        );
    }
    Ok(())
}

/// The directory of `exe`, also once that is deleted.
fn version_dir(exe: &Path) -> Option<&Path> {
    let s = exe.to_str()?;
    Path::new(s.strip_suffix(" (deleted)").unwrap_or(s)).parent()
}

pub fn install_bin_dir_from(exe: &Path) -> Option<PathBuf> {
    let version_dir = version_dir(exe)?;
    let bin = version_dir.parent()?;
    let current = bin.join("current");
    std::fs::symlink_metadata(&current).ok()?;
    Some(bin.to_path_buf())
}

/// Paths inside `data_dir` (edge.md §2).
#[derive(Clone, Debug)]
pub struct DataLayout {
    pub root: PathBuf,
}

impl DataLayout {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }
    pub fn identity_dir(&self) -> PathBuf {
        self.root.join("identity")
    }
    pub fn state_json(&self) -> PathBuf {
        self.root.join("state.json")
    }
    /// Managed UniFi resource state ledger (`unifi-state.json`).
    pub fn unifi_state_json(&self) -> PathBuf {
        self.root.join("unifi-state.json")
    }
    pub fn config_dir(&self) -> PathBuf {
        self.root.join("config")
    }
    pub fn bundles_dir(&self) -> PathBuf {
        self.root.join("bundles")
    }
    pub fn verdicts_dir(&self) -> PathBuf {
        self.root.join("verdicts")
    }
    pub fn tls_dir(&self) -> PathBuf {
        self.root.join("tls")
    }
    pub fn spool_dir(&self) -> PathBuf {
        self.root.join("spool")
    }
    pub fn allows_json(&self) -> PathBuf {
        self.root.join("allows.json")
    }
    /// How the service's last run ended, as systemd told `picket-edge note-exit` ([`crate::oom`]).
    pub fn exit_note(&self) -> PathBuf {
        self.root.join("exit.json")
    }
    pub fn ssd_id(&self) -> PathBuf {
        self.root.join(SSD_ID)
    }
    pub fn releases_dir(&self) -> PathBuf {
        self.root.join("releases")
    }
}

/// Paths under `ssd_dir` (edge-unifi.md §1).
#[derive(Clone, Debug)]
pub struct SsdLayout {
    pub root: PathBuf,
}

impl SsdLayout {
    pub fn marker(&self) -> PathBuf {
        self.root.join(".picket-ssd")
    }
    pub fn bundles_dir(&self) -> PathBuf {
        self.root.join("bundles")
    }
    pub fn spool_dir(&self) -> PathBuf {
        self.root.join("spool")
    }
    pub fn verdicts_dir(&self) -> PathBuf {
        self.root.join("verdicts")
    }
    /// The service's diagnostics while the SSD passes ([`crate::diag_log`]).
    pub fn logs_dir(&self) -> PathBuf {
        self.root.join("logs")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn install_dir() {
        let d = tempfile::tempdir().unwrap();
        let bin = d.path().join("bin");
        std::fs::create_dir_all(bin.join("1.4.0")).unwrap();
        let exe = bin.join("1.4.0/picket-edge");
        assert_eq!(install_bin_dir_from(&exe), None);
        std::os::unix::fs::symlink("1.4.0", bin.join("current")).unwrap();
        assert_eq!(install_bin_dir_from(&exe), Some(bin.clone()));
        let deleted = PathBuf::from(format!("{} (deleted)", exe.display()));
        assert_eq!(install_bin_dir_from(&deleted), Some(bin));
    }
}
