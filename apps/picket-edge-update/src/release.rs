//! Receive only signed sizes, directly into root-owned files. The unprivileged
//! edge owns the network connection and never has a writable executable handle.

use std::fs::{File, Permissions};
use std::io::{self, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

pub use picket_release::BINARIES;
use picket_release::Manifest;

use crate::api::Pending;
use crate::fsx::Dir;
use crate::system::System;

/// The edge and admin socket use group picket. The helper has it as a
/// supplementary group. Only root may change the installed release.
pub(crate) const INSTALLED_MODE: u32 = 0o750;

const INCOMING: &str = ".incoming";
pub const SOCKET: &str = ".update.sock";
pub const HANDOFF: &str = ".update-handoff.json";

/// The running edge's offline policy, tied to the release and this updater run.
/// The digest is opaque to the installer. Only the edge compares policies.
#[derive(serde::Serialize, serde::Deserialize)]
pub struct Handoff {
    pub version: String,
    pub manifest: String,
    pub result_id: String,
    pub policy: [u8; 32],
}
const STALL: Duration = Duration::from_secs(30);
// Leave time for a competing installer to acquire bin/.lock.
const TRANSFER: Duration = Duration::from_secs(240);

pub fn authenticate(pending: &Pending, keys: &[String], arch: &str) -> io::Result<Manifest> {
    let release = Manifest::verify(
        pending.manifest.as_bytes(),
        pending.minisig.as_bytes(),
        keys,
        &pending.version,
        arch,
    )?;
    if release.id().to_hex().as_str() != pending.blake3 {
        return Err(io::Error::other("release manifest differs from the offer"));
    }
    Ok(release)
}

fn open(dir: &Dir, name: &str) -> io::Result<File> {
    dir.open_regular(name)
        .map(|(file, _)| file)
        .map_err(|e| io::Error::other(e.to_string()))
}

fn missing(dir: &Dir, manifest: &Manifest) -> io::Result<Vec<(u8, &'static str, u64)>> {
    let mut needed = Vec::new();
    for (i, (name, size)) in (0u8..).zip(manifest.files()) {
        if dir.lstat(name)?.is_some() {
            if manifest.matches(name, open(dir, name)?)? {
                continue;
            }
            dir.remove(name)?;
        }
        needed.push((i, name, size));
    }
    Ok(needed)
}

fn check_space(available: u64, required: u64) -> io::Result<()> {
    // Leave room for directory entries, the unit snapshot and the result.
    if available < required + (1 << 20) {
        return Err(io::Error::new(
            io::ErrorKind::StorageFull,
            "insufficient space for edge update",
        ));
    }
    Ok(())
}

fn receive(stream: &mut UnixStream, out: &mut File, mut remaining: u64, deadline: Instant) -> io::Result<()> {
    let mut buf = [0u8; 32 << 10];
    stream.set_read_timeout(Some(STALL))?;
    while remaining > 0 {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "release transfer deadline",
            ));
        }
        if left < STALL {
            stream.set_read_timeout(Some(left))?;
        }
        let limit = usize::try_from(remaining).unwrap_or(usize::MAX).min(buf.len());
        let count = stream.read(&mut buf[..limit])?;
        if count == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "short executable"));
        }
        out.write_all(&buf[..count])?;
        remaining -= count as u64;
    }
    out.sync_all()
}

/// Undo publication without copying the executables. A previous recovery
/// may already have renamed the directory before the snapshot was removed.
pub(crate) fn restage(bin: &Dir, version: &str) -> io::Result<()> {
    if bin.lstat(version)?.is_some() {
        let dir = bin.subdir(version)?;
        dir.file().set_permissions(Permissions::from_mode(0o700))?;
        bin.rename(version, INCOMING)?;
        bin.sync()?;
    }
    Ok(())
}

/// Keep the socket open until restart so the source holds activation steady.
pub fn stage(
    bin: &Dir,
    sys: &dyn System,
    gid: u32,
    version: &str,
    manifest: &Manifest,
    result_id: &str,
) -> io::Result<(bool, Option<UnixStream>)> {
    let existed = bin.lstat(version)?.is_some();
    // A retry after publication, or a requested rollback to the retained release.
    let installed = if let Ok(dir) = bin.subdir(version)
        && manifest.verify_files(|name| open(&dir, name)).is_ok()
    {
        dir.sync()?;
        bin.remove(INCOMING)?;
        bin.sync()?;
        true
    } else {
        false
    };
    // After an acknowledged handoff the edge has no reason to reconnect.
    // Recovery can reuse a complete transfer and its recorded policy.
    let mut stream = match sys.release_stream(bin, gid) {
        Ok(mut stream) => {
            bin.remove(HANDOFF)?;
            stream.set_write_timeout(Some(STALL))?;
            stream.write_all(manifest.id().as_bytes())?;
            Some(stream)
        }
        Err(e) if e.kind() == io::ErrorKind::TimedOut => None,
        Err(e) => return Err(e),
    };
    if !installed {
        transfer(bin, sys, gid, manifest, stream.as_mut())?;
    }
    // A source that cannot restart offline leaves the files in private staging.
    let handoff = offline_handoff(bin, stream.as_mut(), version, manifest, result_id)?;
    if !installed {
        if existed {
            bin.remove(version)?;
        }
        bin.rename(INCOMING, version)?;
        bin.sync()?;
    }
    bin.write_atomic(sys, HANDOFF, &serde_json::to_vec(&handoff)?, 0o640, (0, gid))?;
    if let Some(sender) = &mut stream {
        sender.write_all(&[u8::MAX])?;
    }
    Ok((!existed, stream))
}

fn offline_handoff(
    bin: &Dir,
    stream: Option<&mut UnixStream>,
    version: &str,
    manifest: &Manifest,
    result_id: &str,
) -> io::Result<Handoff> {
    let digest = manifest.id().to_hex().to_string();
    let policy = if let Some(sender) = stream {
        sender.set_read_timeout(Some(STALL))?;
        sender.write_all(&[u8::MAX])?;
        let mut policy = [0; 32];
        sender.read_exact(&mut policy)?;
        policy
    } else {
        // Recovery without a sender needs both the verified files and the
        // running edge's approval from the interrupted handoff.
        let bytes = bin
            .read_bounded(HANDOFF, 1024, true)
            .map_err(|e| io::Error::other(e.to_string()))?;
        let previous: Handoff = serde_json::from_slice(&bytes)?;
        if previous.manifest != digest || previous.version != version {
            return Err(io::Error::other("offline handoff belongs to another release"));
        }
        previous.policy
    };
    Ok(Handoff {
        version: version.to_owned(),
        manifest: digest,
        result_id: result_id.to_owned(),
        policy,
    })
}

fn transfer(
    bin: &Dir,
    sys: &dyn System,
    gid: u32,
    manifest: &Manifest,
    mut stream: Option<&mut UnixStream>,
) -> io::Result<()> {
    if bin.lstat(INCOMING)?.is_none() {
        bin.mkdir(INCOMING, 0o700)?;
        bin.sync()?;
    }
    let dir = bin.subdir(INCOMING)?;
    sys.chown(dir.file(), dir.logical(), 0, gid)?;
    dir.file().set_permissions(Permissions::from_mode(0o700))?;
    let needed = missing(&dir, manifest)?;
    let stat = rustix::fs::fstatvfs(dir.file())?;
    check_space(
        stat.f_bavail.saturating_mul(stat.f_frsize),
        needed.iter().map(|(_, _, size)| size).sum(),
    )?;
    let deadline = Instant::now() + TRANSFER;
    for (index, name, size) in needed {
        let stream = stream.as_deref_mut().ok_or(io::ErrorKind::TimedOut)?;
        let mut out = dir.create_new(name, 0o600)?;
        stream.write_all(&[index])?;
        receive(stream, &mut out, size, deadline)?;
        let mut end = [0];
        stream.read_exact(&mut end)?;
        if end != [index] {
            return Err(io::Error::other("invalid end of executable"));
        }
        dir.sync()?;
    }
    manifest.verify_files(|name| open(&dir, name))?;
    for name in BINARIES {
        let file = open(&dir, name)?;
        sys.chown(&file, &dir.logical_at(name), 0, gid)?;
        file.set_permissions(Permissions::from_mode(INSTALLED_MODE))?;
        file.sync_all()?;
    }
    dir.file()
        .set_permissions(Permissions::from_mode(INSTALLED_MODE))?;
    dir.sync()
}

#[cfg(test)]
mod tests {
    #[test]
    fn space_for_metadata_is_required_before_requesting_bytes() {
        assert_eq!(
            super::check_space(1 << 20, 1).unwrap_err().kind(),
            std::io::ErrorKind::StorageFull
        );
        super::check_space((1 << 20) + 1, 1).unwrap();
    }
}
