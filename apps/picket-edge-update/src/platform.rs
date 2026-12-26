//! The install's paths, and what the updater reads from `edge.json`: `data_dir`, `ssd_dir`
//! and `release_keys` only (edge.md §2; edge-unifi.md §2, §9).

use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::error::{Context, Result};
use crate::fsx::{self, Dir, ReadError, Root};
use crate::system::System;

/// Where systemd units go: they survive firmware upgrades there and load before `/data` is
/// mounted.
pub const UNIT_DIR: &str = "/etc/systemd/system";

/// The fixed paths of an install on a UniFi gateway.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Layout {
    /// The root-owned install directory; `bin/` lives under it.
    pub install_dir: &'static str,
    pub bin_dir: &'static str,
    /// The config directory: `edge.json` and `sysusers.conf`.
    pub config_dir: &'static str,
    pub edge_json: &'static str,
    /// `<helper_dir>`, the helper's `--state-dir`.
    pub helper_dir: &'static str,
    pub default_data_dir: &'static str,
}

pub const LAYOUT: Layout = Layout {
    install_dir: "/data/picket",
    bin_dir: "/data/picket/bin",
    config_dir: "/data/picket/etc",
    edge_json: "/data/picket/etc/edge.json",
    helper_dir: "/data/picket/helper",
    default_data_dir: "/data/picket/var",
};

/// Refuses a host that isn't a UniFi gateway: one without the UniFi OS configuration directory.
pub fn check_host(root: &Root) -> Result<()> {
    let marker = root.real("/data/udapi-config/ubios-udapi-server");
    match std::fs::metadata(&marker) {
        Ok(m) if m.is_dir() => Ok(()),
        Err(e)
            if !matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            ) =>
        {
            Err(e).with_context(|| format!("can't inspect the UniFi marker {}", marker.display()))
        }
        _ => crate::bail!("this isn't a UniFi gateway: {} is missing", marker.display()),
    }
}

// Compiled-in default `release_keys` (build-and-test.md §1), populated at build time from
// `PICKET_RELEASE_PUB` / `PICKET_RELEASE_PUB_FILE`.
include!(concat!(env!("OUT_DIR"), "/release_keys.rs"));

/// `ssd_dir` in `edge.json` that turns the SSD off.
pub const SSD_NONE: &str = "none";
/// The SSD directory UniFi uses without an `ssd_dir`, once `install` has recorded a drive there:
/// UniFi OS keeps `/srv` as a link to `.srv` on its drive, mounted at `/volume/<uuid>`.
pub const AUTO_SSD_DIR: &str = "/srv/picket";
/// The id `install` gives this gateway's drive, under `data_dir`. Without an `ssd_dir`, its
/// presence is what makes `units` and picket-edge use [`AUTO_SSD_DIR`].
pub const SSD_ID: &str = "ssd-id";

/// The compiled-in minisign public key lines.
pub fn default_release_keys() -> Vec<String> {
    RELEASE_KEYS.iter().map(|k| (*k).to_owned()).collect()
}

/// What the updater takes from `edge.json`, with defaults filled in.
/// How `picket-edge.service` emits `ReadWritePaths=-…` for `ssd_dir`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum SsdMount {
    /// SSD is not currently mounted: fall back to `ssd_dir`'s configured parent so a drive
    /// mounted later becomes visible at the next start (only used when the parent and any
    /// dangling symlink target pass root-overlap checks).
    #[default]
    FallbackParent,
    /// Validated non-root SSD mount point (safe to grant `ReadWritePaths=-<path>`).
    Resolved(String),
    /// Target or containing mount is unsafe (overlaps a root-owned path or `data_dir`, shares
    /// `data_dir`'s filesystem, or failed validation): omit `ReadWritePaths` for the SSD.
    Forbidden,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    pub data_dir: String,
    /// The SSD directory: `edge.json`'s, or [`AUTO_SSD_DIR`] with `ssd_auto`.
    pub ssd_dir: Option<String>,
    /// `edge.json` names no `ssd_dir`, so the drive must pass the stricter rules of
    /// [`crate::hostinfo::auto_ssd_mount_usable`].
    pub ssd_auto: bool,
    /// Resolved SSD mount state for `ReadWritePaths=-<path>`.
    pub ssd_mount: SsdMount,
    /// minisign public keys (base64).
    pub release_keys: Vec<String>,
    /// Whether an update the edge asks for may be installed. `install` by hand always may.
    pub updates_enabled: bool,
    /// Why defaults replaced something from `edge.json`, for the journal.
    pub notes: Vec<String>,
    /// Why `edge.json`, though it is there, couldn't be read (`Update` only). The keys it may name are
    /// unknown then, so no release is judged by the others.
    pub unread: Option<String>,
}

impl Settings {
    pub fn defaults(layout: &Layout) -> Settings {
        Settings {
            data_dir: layout.default_data_dir.to_string(),
            ssd_dir: None,
            ssd_auto: false,
            ssd_mount: SsdMount::FallbackParent,
            release_keys: default_release_keys(),
            updates_enabled: true,
            notes: Vec::new(),
            unread: None,
        }
    }

    /// The SSD's mount point for systemd `ReadWritePaths=-…`: the resolved mount point when
    /// known, `None` when forbidden, or `ssd_dir`'s parent when simply unmounted (edge-unifi.md §1).
    pub fn ssd_mount(&self) -> Option<String> {
        match &self.ssd_mount {
            SsdMount::Resolved(m) => Some(m.clone()),
            SsdMount::Forbidden => None,
            SsdMount::FallbackParent => {
                let ssd = self.ssd_dir.as_deref()?;
                Path::new(ssd).parent().map(|p| p.to_string_lossy().into_owned())
            }
        }
    }
}

/// Checks that a mount point (or fallback parent) is safe to place in systemd's
/// `ReadWritePaths=-<path>`: valid path syntax and no overlap with any root-owned directory in
/// `layout` or with `data_dir` (configured or resolved).
pub fn check_ssd_mount_point(
    layout: &Layout,
    mount_point: &str,
    data_dir: &str,
    resolved_data: &str,
) -> Result<()> {
    check_dir_setting("ssd_mount", mount_point)?;
    check_ssd_dir(layout, mount_point, data_dir)?;
    if resolved_data != data_dir {
        check_ssd_dir(layout, mount_point, resolved_data)?;
    }
    Ok(())
}

/// Checks whether falling back to `ssd_dir`'s configured parent (when the SSD is simply unmounted)
/// is safe: both the configured parent and any dangling symlink target must avoid root-owned paths
/// and `data_dir`.
pub fn unmounted_ssd_mount_state(
    root: &Root,
    layout: &Layout,
    ssd_dir: &str,
    data_dir: &str,
    resolved_data: &str,
) -> SsdMount {
    let path = Path::new(ssd_dir);
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return SsdMount::Forbidden;
    };
    let Some(parent_s) = parent.to_str() else {
        return SsdMount::Forbidden;
    };
    if check_ssd_mount_point(layout, parent_s, data_dir, resolved_data).is_err() {
        return SsdMount::Forbidden;
    }
    let Ok(resolved_parent) = fsx::resolve_logical_allowing_missing(root, parent) else {
        return SsdMount::Forbidden;
    };
    let Some(resolved_parent_s) = resolved_parent.to_str() else {
        return SsdMount::Forbidden;
    };
    if check_ssd_mount_point(layout, resolved_parent_s, data_dir, resolved_data).is_err() {
        return SsdMount::Forbidden;
    }
    let resolved_ssd = resolved_parent.join(name);
    let Some(resolved_ssd_s) = resolved_ssd.to_str() else {
        return SsdMount::Forbidden;
    };
    if check_ssd_dir(layout, resolved_ssd_s, data_dir).is_err() {
        return SsdMount::Forbidden;
    }
    if resolved_data != data_dir && check_ssd_dir(layout, resolved_ssd_s, resolved_data).is_err() {
        return SsdMount::Forbidden;
    }
    SsdMount::FallbackParent
}

/// Opens `parent`, `ssd_dir`'s parent. Every directory on the way must be one only root can change, as
/// for `data_dir`; [`std::io::ErrorKind::PermissionDenied`] says which isn't.
pub fn open_ssd_parent(root: &Root, sys: &dyn System, parent: &Path) -> std::io::Result<Dir> {
    fsx::resolve_existing_dir_checked(root, parent, &mut |d| {
        check_root_only(sys, &d.metadata()?, d.logical(), false)
            .map_err(|why| std::io::Error::new(std::io::ErrorKind::PermissionDenied, why))
    })
}

/// Resolves `ssd_dir`'s parent (following symlinks inside `root`) to its containing non-root SSD
/// mount point from `mountinfo`, verifying the opened directory's mount ID matches that visible
/// mount, its filesystem differs from `data_dir`'s, and neither the target nor the containing
/// mount point overlaps root-owned directories or `data_dir`. With `auto`, the mount must also
/// pass [`crate::hostinfo::auto_ssd_mount_usable`] and hold the folder `install` made.
pub fn resolve_ssd_mount(
    root: &Root,
    layout: &Layout,
    sys: &dyn System,
    ssd_dir: &str,
    auto: bool,
    data_dir: &str,
) -> SsdMount {
    let path = Path::new(ssd_dir);
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return SsdMount::Forbidden;
    };
    let data_dir_handle = fsx::resolve_dir(root, Path::new(data_dir)).ok();
    let resolved_data = data_dir_handle
        .as_ref()
        .and_then(|d| d.logical().to_str().map(str::to_string))
        .unwrap_or_else(|| data_dir.to_string());
    let parent_dir = match open_ssd_parent(root, sys, parent) {
        Ok(d) => d,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return unmounted_ssd_mount_state(root, layout, ssd_dir, data_dir, &resolved_data);
        }
        Err(_) => return SsdMount::Forbidden,
    };
    let Some(resolved_parent_s) = parent_dir.logical().to_str() else {
        return SsdMount::Forbidden;
    };
    let resolved_ssd = parent_dir.logical().join(name);
    let Some(resolved_ssd_s) = resolved_ssd.to_str() else {
        return SsdMount::Forbidden;
    };
    if check_ssd_dir(layout, resolved_ssd_s, data_dir).is_err() {
        return SsdMount::Forbidden;
    }
    if resolved_data != data_dir && check_ssd_dir(layout, resolved_ssd_s, &resolved_data).is_err() {
        return SsdMount::Forbidden;
    }
    let Ok(text) = sys.mountinfo() else {
        return SsdMount::Forbidden;
    };
    let mounts = crate::hostinfo::parse_mountinfo(&text);
    let usable = if auto {
        crate::hostinfo::auto_ssd_mount_usable(&mounts, resolved_parent_s, &resolved_data)
    } else {
        crate::hostinfo::ssd_mount_usable(&mounts, resolved_parent_s, &resolved_data)
    };
    let m = match usable {
        Ok(m) => m,
        Err(crate::hostinfo::SsdMountError::Unmounted(_)) => {
            return unmounted_ssd_mount_state(root, layout, ssd_dir, data_dir, &resolved_data);
        }
        Err(
            crate::hostinfo::SsdMountError::UnsupportedFilesystem(_)
            | crate::hostinfo::SsdMountError::SameFilesystem(_)
            | crate::hostinfo::SsdMountError::NotAutomatic(_),
        ) => return SsdMount::Forbidden,
    };
    let Ok(parent_meta) = parent_dir.metadata() else {
        return SsdMount::Forbidden;
    };
    let Some(parent_mnt) = sys.mount_id(parent_dir.file(), &parent_meta, parent_dir.logical()) else {
        return SsdMount::Forbidden;
    };
    if parent_mnt != m.id {
        return SsdMount::Forbidden;
    }
    if let Some(dd) = &data_dir_handle
        && let Ok(dm) = dd.metadata()
        && let Some(data_mnt) = sys.mount_id(dd.file(), &dm, dd.logical())
        && (data_mnt == parent_mnt
            || crate::hostinfo::mount_by_id(&mounts, data_mnt).is_some_and(|d| d.dev == m.dev))
    {
        return SsdMount::Forbidden;
    }
    if check_ssd_mount_point(layout, &m.mount_point, data_dir, &resolved_data).is_err() {
        return SsdMount::Forbidden;
    }
    let Some(name_s) = name.to_str() else {
        return SsdMount::Forbidden;
    };
    match parent_dir.subdir(name_s) {
        Ok(leaf) => {
            let Ok(leaf_meta) = leaf.metadata() else {
                return SsdMount::Forbidden;
            };
            if sys.mount_id(leaf.file(), &leaf_meta, leaf.logical()) != Some(m.id) {
                return SsdMount::Forbidden;
            }
            // By its user alone, as `install` accepts an existing folder.
            if sys.owner(&leaf_meta, leaf.logical()).0 != crate::accounts::PICKET_UID {
                return SsdMount::Forbidden;
            }
        }
        // picket-edge can write `ssd-id` itself, but only `install` can make this folder, so without
        // it the drive isn't one `install` prepared.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && !auto => {}
        Err(_) => return SsdMount::Forbidden,
    }
    SsdMount::Resolved(m.mount_point.clone())
}

/// Whether `lstat` finds `<data_dir>/ssd-id`: `install` recorded a drive. Any entry counts, and so
/// does any error but "not found", so a damaged file shows up as a fault and doesn't hide the
/// drive. picket-edge decides the same way.
fn ssd_recorded(root: &Root, data_dir: &str) -> bool {
    match fsx::resolve_dir(root, Path::new(data_dir)) {
        Ok(d) => ssd_recorded_in(&d),
        Err(e) => e.kind() != std::io::ErrorKind::NotFound,
    }
}

/// [`ssd_recorded`] for an open `data_dir`.
pub fn ssd_recorded_in(data: &Dir) -> bool {
    !matches!(data.lstat(SSD_ID), Ok(None))
}

/// Who reads the settings: the update run must survive a bad `edge.json`, and trusts its
/// `release_keys` only if picket-edge can't have written them (security.md §3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Purpose {
    Install,
    Units,
    Update,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct EdgeJson {
    data_dir: Option<String>,
    ssd_dir: Option<String>,
    release_keys: Option<Vec<String>>,
    updates_enabled: Option<bool>,
}

const EDGE_JSON_MAX: u64 = 1024 * 1024;
const MAX_KEYS: usize = 64;

/// Checks a directory from `edge.json` before it reaches a unit file or a path: absolute,
/// normalised, and only characters that need no quoting or escaping in a unit file (no spaces,
/// `%` specifiers, quotes or newlines).
pub fn check_dir_setting(field: &str, value: &str) -> Result<()> {
    let ok_chars = value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"/._+-".contains(&b));
    if value.len() > 512 || !ok_chars || !fsx::is_normal_absolute(Path::new(value)) || value == "/" {
        crate::bail!(
            "edge.json: {field} {value:?} must be an absolute, normalised path of letters, digits and ._+-"
        );
    }
    if field == "ssd_dir" && Path::new(value).parent() == Some(Path::new("/")) {
        crate::bail!(
            "edge.json: ssd_dir {value:?} must be a folder under the SSD's mount point, not under /"
        );
    }
    Ok(())
}

fn overlaps(a: &Path, b: &Path) -> bool {
    a.starts_with(b) || b.starts_with(a)
}

/// `data_dir` belongs to the edge (`picket:picket`), so it may not overlap a root-owned path: one
/// holding `bin/`, the config directory, `<helper_dir>` or the units would let the edge replace
/// what root runs or trusts, or take the helper's state (edge.md §2, security.md §3). It may sit
/// under the install directory, as on UniFi, but not contain it.
pub fn check_data_dir(layout: &Layout, data_dir: &str) -> Result<()> {
    let d = Path::new(data_dir);
    if Path::new(layout.install_dir).starts_with(d) {
        crate::bail!("edge.json: data_dir {data_dir:?} contains {}", layout.install_dir);
    }
    for p in [layout.bin_dir, layout.config_dir, layout.helper_dir, UNIT_DIR] {
        if overlaps(d, Path::new(p)) {
            crate::bail!("edge.json: data_dir {data_dir:?} overlaps {p}, which root owns");
        }
    }
    Ok(())
}

/// `ssd_dir` belongs to the edge too: it may overlap neither a root-owned path nor `data_dir`.
pub fn check_ssd_dir(layout: &Layout, ssd_dir: &str, data_dir: &str) -> Result<()> {
    let s = Path::new(ssd_dir);
    for p in [
        layout.install_dir,
        layout.bin_dir,
        layout.config_dir,
        layout.helper_dir,
        UNIT_DIR,
    ] {
        if overlaps(s, Path::new(p)) {
            crate::bail!("edge.json: ssd_dir {ssd_dir:?} overlaps {p}, which root owns");
        }
    }
    if overlaps(s, Path::new(data_dir)) {
        crate::bail!("edge.json: ssd_dir {ssd_dir:?} overlaps data_dir {data_dir:?}");
    }
    Ok(())
}

/// Reads the settings. `Install` and `Units` refuse a bad `edge.json`; `Update` falls back to the
/// defaults and notes why, or says that it can't be read ([`Settings::unread`]). `data_dir`, if given, takes the place of the file's: an update keeps the
/// directory it runs in, whatever `edge.json` says since.
pub fn load_settings(
    root: &Root,
    layout: &Layout,
    sys: &dyn System,
    purpose: Purpose,
    data_dir: Option<&str>,
) -> Result<Settings> {
    let mut s = Settings::defaults(layout);
    let mut parsed = match read_edge_json(root, layout) {
        Ok(None) => EdgeJson::default(),
        Ok(Some(bytes)) if purpose != Purpose::Update => {
            parse_edge_json(&bytes).with_context(|| format!("{} is invalid", layout.edge_json))?
        }
        Ok(Some(bytes)) => match parse_edge_json(&bytes) {
            Ok(p) => p,
            Err(e) => {
                s.notes.push(format!(
                    "{} is invalid ({e}); using the defaults",
                    layout.edge_json
                ));
                // A mistake in another field doesn't allow what this one forbids.
                let fields: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or_default();
                s.updates_enabled = fields["updates_enabled"].as_bool().unwrap_or(true);
                return Ok(s);
            }
        },
        Err(e) if purpose != Purpose::Update => return Err(e),
        Err(e) => {
            s.unread = Some(e.to_string());
            return Ok(s);
        }
    };
    if let Some(d) = data_dir {
        parsed.data_dir = Some(d.to_string());
    }
    let ssd_dir = parsed.ssd_dir.as_ref().filter(|v| *v != SSD_NONE);
    for (field, value) in [("data_dir", parsed.data_dir.as_ref()), ("ssd_dir", ssd_dir)] {
        if let Some(v) = value {
            if let Err(e) = check_dir_setting(field, v) {
                if purpose != Purpose::Update {
                    return Err(e);
                }
                s.notes.push(format!("{e}; using the default"));
                continue;
            }
            match field {
                "data_dir" => s.data_dir = v.clone(),
                _ => s.ssd_dir = Some(v.clone()),
            }
        }
    }
    if let Err(e) = check_data_dir(layout, &s.data_dir) {
        if purpose != Purpose::Update {
            return Err(e);
        }
        s.notes.push(format!("{e}; using the default"));
        s.data_dir = layout.default_data_dir.to_string();
    }
    s.updates_enabled = parsed.updates_enabled.unwrap_or(true);
    load_ssd(root, layout, sys, purpose, parsed.ssd_dir.is_none(), &mut s)?;
    if let Some(mut keys) = parsed.release_keys {
        if keys.len() > MAX_KEYS {
            // Trusting none is safer than falling back: verification then fails, visibly.
            s.notes.push(format!(
                "{}: more than {MAX_KEYS} release_keys; using none",
                layout.edge_json
            ));
            keys.clear();
        }
        match purpose {
            Purpose::Update => match edge_json_trusted(root, layout, sys) {
                Ok(()) => s.release_keys = keys,
                Err(NotTrusted::Unread(why)) => s.unread = Some(why),
                Err(NotTrusted::Refused(why)) => s.notes.push(format!(
                    "not trusting release_keys in {}: {why}; using the compiled-in key",
                    layout.edge_json
                )),
            },
            _ => s.release_keys = keys,
        }
    }
    Ok(s)
}

/// The SSD part of [`load_settings`]: checks `s.ssd_dir` against `s.data_dir`, and finds the drive
/// an `edge.json` without an `ssd_dir` (`unset`) uses.
fn load_ssd(
    root: &Root,
    layout: &Layout,
    sys: &dyn System,
    purpose: Purpose,
    unset: bool,
    s: &mut Settings,
) -> Result<()> {
    if let Some(ssd) = s.ssd_dir.clone() {
        if let Err(e) = check_ssd_dir(layout, &ssd, &s.data_dir) {
            if purpose != Purpose::Update {
                return Err(e);
            }
            s.notes.push(format!("{e}; ignoring it"));
            s.ssd_dir = None;
        } else if purpose == Purpose::Units {
            s.ssd_mount = resolve_ssd_mount(root, layout, sys, &ssd, false, &s.data_dir);
        }
    }
    // An update renders no units of its own, so it needs no SSD.
    if unset && purpose != Purpose::Update {
        if purpose == Purpose::Install {
            s.ssd_dir = Some(AUTO_SSD_DIR.into());
            s.ssd_auto = true;
        } else if ssd_recorded(root, &s.data_dir) {
            s.ssd_dir = Some(AUTO_SSD_DIR.into());
            s.ssd_auto = true;
            s.ssd_mount = resolve_ssd_mount(root, layout, sys, AUTO_SSD_DIR, true, &s.data_dir);
        }
    }
    Ok(())
}

fn parse_edge_json(bytes: &[u8]) -> serde_json::Result<EdgeJson> {
    serde_json::from_slice(bytes)
}

/// Reads `edge.json` without following a link; `None` if there is none.
fn read_edge_json(root: &Root, layout: &Layout) -> Result<Option<Vec<u8>>> {
    let dir = match Dir::open(root, layout.config_dir) {
        Ok(d) => d,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("can't open {}", layout.config_dir)),
    };
    match dir.read_bounded("edge.json", EDGE_JSON_MAX, false) {
        Ok(b) => Ok(Some(b)),
        Err(ReadError::Missing) => Ok(None),
        Err(e) => Err(e).with_context(|| format!("can't read {}", layout.edge_json)),
    }
}

/// Why the updater doesn't take `edge.json`'s keys.
#[derive(Debug)]
pub enum NotTrusted {
    /// Someone other than root could have written them.
    Refused(String),
    /// That couldn't be looked at.
    Unread(String),
}

/// `edge.json` and every directory above it must be root-owned and writable by root alone, so
/// picket-edge can't have chosen the keys the updater trusts (edge.md §2, security.md §3).
pub fn edge_json_trusted(
    root: &Root,
    layout: &Layout,
    sys: &dyn System,
) -> std::result::Result<(), NotTrusted> {
    let dir = Dir::open(root, layout.config_dir)
        .map_err(|e| NotTrusted::Unread(format!("{}: {e}", layout.config_dir)))?;
    let (file, meta) = dir
        .open_regular("edge.json")
        .map_err(|e| NotTrusted::Unread(format!("{}: {e}", layout.edge_json)))?;
    drop(file);
    check_root_only(sys, &meta, Path::new(layout.edge_json), false).map_err(NotTrusted::Refused)?;
    if meta.nlink() != 1 {
        return Err(NotTrusted::Refused(format!(
            "{} has more than one hard link",
            layout.edge_json
        )));
    }
    let mut p = PathBuf::from(layout.config_dir);
    loop {
        let meta = std::fs::symlink_metadata(root.real(&p))
            .map_err(|e| NotTrusted::Unread(format!("{}: {e}", p.display())))?;
        if !meta.file_type().is_dir() {
            return Err(NotTrusted::Refused(format!("{} isn't a directory", p.display())));
        }
        check_root_only(sys, &meta, &p, false).map_err(NotTrusted::Refused)?;
        if !p.pop() {
            break;
        }
    }
    Ok(())
}

/// Root owns it and nobody else can write it. With `sticky_ok`, a directory others may write
/// passes if it has the sticky bit (like `/tmp`): others can't rename or delete root's entries
/// there.
pub fn check_root_only(
    sys: &dyn System,
    meta: &std::fs::Metadata,
    logical: &Path,
    sticky_ok: bool,
) -> std::result::Result<(), String> {
    let (uid, _) = sys.owner(meta, logical);
    if uid != 0 {
        return Err(format!("{} is owned by uid {uid}, not root", logical.display()));
    }
    let sticky = sticky_ok && meta.file_type().is_dir() && meta.mode() & 0o1000 != 0;
    if meta.mode() & 0o022 != 0 && !sticky {
        return Err(format!(
            "{} is writable by group or others (mode {:o})",
            logical.display(),
            meta.mode() & 0o7777
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_keys_are_valid_minisign_keys() {
        let keys = default_release_keys();
        for k in &keys {
            assert!(minisign_verify::PublicKey::from_base64(k).is_ok(), "{k:?}");
        }
    }

    #[test]
    fn dir_settings() {
        for ok in ["/data/picket/var", "/volume1/.picket", "/var/lib/picket"] {
            check_dir_setting("data_dir", ok).unwrap();
        }
        check_dir_setting("ssd_dir", "/volume1/.picket").unwrap();
        for bad in [
            "",
            "/",
            "relative",
            "/a b",
            "/a\nExecStartPre=+/bin/sh",
            "/a/../b",
            "/a/",
            "/a%i",
            "/a\"b",
        ] {
            assert!(check_dir_setting("data_dir", bad).is_err(), "{bad:?}");
        }
        assert!(check_dir_setting("ssd_dir", "/.picket").is_err());
    }

    #[test]
    fn edge_dirs_never_overlap_root_owned_paths() {
        let u = LAYOUT;
        check_data_dir(&u, "/data/picket/var").unwrap();
        check_data_dir(&u, "/data/picket/var2").unwrap();
        check_data_dir(&u, "/data/picket/helperx").unwrap();
        for bad in [
            "/data",
            "/data/picket",
            "/data/picket/bin",
            "/data/picket/bin/x",
            "/data/picket/etc",
            "/data/picket/helper",
            "/data/picket/helper/x",
            "/etc",
            "/etc/systemd/system/x",
        ] {
            assert!(check_data_dir(&u, bad).is_err(), "{bad}");
        }
        check_ssd_dir(&u, "/volume1/.picket", "/data/picket/var").unwrap();
        for bad in [
            "/data/picket/x",
            "/data/picket/bin/ssd",
            "/data/picket/var/ssd",
            "/etc/systemd",
        ] {
            assert!(check_ssd_dir(&u, bad, "/data/picket/var").is_err(), "{bad}");
        }
        assert!(check_ssd_dir(&u, "/volume1/.picket", "/volume1/.picket/var").is_err());
    }

    /// `install` and `units` refuse an overlapping directory; an update falls back to the
    /// default and notes why, so it still ends its request.
    #[test]
    fn overlapping_dirs_per_purpose() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Root::new(tmp.path());
        let layout = LAYOUT;
        std::fs::create_dir_all(tmp.path().join("data/picket/etc")).unwrap();
        std::fs::write(
            tmp.path().join("data/picket/etc/edge.json"),
            r#"{"data_dir": "/data/picket/helper", "ssd_dir": "/data/picket/helper/ssd"}"#,
        )
        .unwrap();
        let sys = crate::system::RealSystem::default();
        for p in [Purpose::Install, Purpose::Units] {
            let e = load_settings(&root, &layout, &sys, p, None)
                .unwrap_err()
                .to_string();
            assert!(e.contains("overlaps /data/picket/helper"), "{e}");
        }
        let s = load_settings(&root, &layout, &sys, Purpose::Update, None).unwrap();
        assert_eq!(s.data_dir, "/data/picket/var");
        assert_eq!(s.ssd_dir, None);
        assert_eq!(s.notes.len(), 2, "{:?}", s.notes);
    }

    #[test]
    fn only_a_unifi_gateway_is_accepted() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Root::new(tmp.path());
        assert!(
            check_host(&root)
                .unwrap_err()
                .to_string()
                .contains("isn't a UniFi gateway")
        );
        let marker = tmp.path().join("data/udapi-config/ubios-udapi-server");
        std::fs::create_dir_all(&marker).unwrap();
        check_host(&root).unwrap();

        // An unreadable marker (e.g. symlink loop / ELOOP) is an error too.
        std::fs::remove_dir(&marker).unwrap();
        std::os::unix::fs::symlink(&marker, &marker).unwrap();
        let err = check_host(&root).unwrap_err();
        assert!(
            err.to_string().contains("UniFi marker"),
            "expected UniFi marker error, got: {err}"
        );
    }
}
