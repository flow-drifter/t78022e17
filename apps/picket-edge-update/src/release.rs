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

/// Only root may change the installed release. Anyone may run it: the reader of names isn't in group
/// picket, which gives access to the edge's admin socket.
pub(crate) const INSTALLED_MODE: u32 = 0o755;

const INCOMING: &str = ".incoming";
pub const SOCKET: &str = ".update.sock";
pub const HANDOFF: &str = ".update-handoff.json";

/// The running edge's offline policy, tied to the release and this updater run.
/// The digest is opaque to the installer. Only the edge compares policies.
#[derive(serde::Serialize, serde::Deserialize)]
pub struct Handoff {
    pub version: String,
    pub result_id: String,
    pub policy: [u8; 32],
    /// One bit per listener in the policy's configuration order.
    pub bound_listeners: u64,
}
const STALL: Duration = Duration::from_secs(30);
// Leave time for a competing installer to acquire bin/.lock.
const EXCHANGE: Duration = Duration::from_secs(240);

/// The connection to the edge while the updater asks for files and the policy. Each read and write
/// may take [`STALL`], and all of them together end at the deadline.
struct Exchange {
    stream: UnixStream,
    deadline: Instant,
}

impl Exchange {
    fn wait(&self) -> io::Result<Option<Duration>> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "release transfer deadline",
            ));
        }
        Ok(Some(left.min(STALL)))
    }

    /// The connection for the acknowledgement, which has [`STALL`] of its own.
    fn finish(self) -> io::Result<UnixStream> {
        self.stream.set_read_timeout(Some(STALL))?;
        self.stream.set_write_timeout(Some(STALL))?;
        Ok(self.stream)
    }
}

impl Read for Exchange {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.stream.set_read_timeout(self.wait()?)?;
        self.stream.read(buf)
    }
}

impl Write for Exchange {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.stream.set_write_timeout(self.wait()?)?;
        self.stream.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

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

fn receive(stream: &mut Exchange, out: &mut File, mut remaining: u64) -> io::Result<()> {
    let mut buf = [0u8; 32 << 10];
    while remaining > 0 {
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
        // If the rename fails, a later handoff can still reuse the published
        // directory with its installed permissions.
        bin.rename(version, INCOMING)?;
        dir.file().set_permissions(Permissions::from_mode(0o700))?;
        bin.sync()?;
    }
    Ok(())
}

/// The caller acknowledges over the returned socket once it has saved the
/// rollback snapshot, then keeps it open until restart to hold activation steady.
pub fn stage(
    bin: &Dir,
    sys: &dyn System,
    gid: u32,
    version: &str,
    manifest: &Manifest,
    result_id: &str,
) -> io::Result<(bool, UnixStream)> {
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
    // A socket loss releases the running edge's activation lock. Reuse
    // verified files, but ask the live edge for its current policy on every run.
    let mut stream = Exchange {
        stream: sys.release_stream(bin, gid)?,
        deadline: Instant::now() + EXCHANGE,
    };
    stream.write_all(manifest.id().as_bytes())?;
    if !installed {
        transfer(bin, sys, gid, manifest, &mut stream)?;
    }
    stream.write_all(&[u8::MAX])?;
    let mut policy = [0; 32];
    stream.read_exact(&mut policy)?;
    let mut listeners = [0; 8];
    stream.read_exact(&mut listeners)?;
    let stream = stream.finish()?;
    let handoff = Handoff {
        version: version.to_owned(),
        result_id: result_id.to_owned(),
        policy,
        bound_listeners: u64::from_le_bytes(listeners),
    };
    if !installed {
        if existed {
            bin.remove(version)?;
        }
        bin.rename(INCOMING, version)?;
        bin.sync()?;
    }
    bin.write_atomic(sys, HANDOFF, &serde_json::to_vec(&handoff)?, 0o640, (0, gid))?;
    Ok((!existed, stream))
}

fn transfer(
    bin: &Dir,
    sys: &dyn System,
    gid: u32,
    manifest: &Manifest,
    stream: &mut Exchange,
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
    for (index, name, size) in needed {
        let mut out = dir.create_new(name, 0o600)?;
        stream.write_all(&[index])?;
        receive(stream, &mut out, size)?;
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
        file.set_permissions(Permissions::from_mode(INSTALLED_MODE))?; // NOSONAR: the reader of names runs them outside group picket
        file.sync_all()?;
    }
    dir.file()
        .set_permissions(Permissions::from_mode(INSTALLED_MODE))?; // NOSONAR: as its files
    dir.sync()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exchange(left: Duration) -> (Exchange, UnixStream) {
        let (stream, edge) = UnixStream::pair().unwrap();
        let deadline = Instant::now() + left;
        (Exchange { stream, deadline }, edge)
    }

    #[test]
    fn each_read_and_write_gets_the_smaller_of_the_stall_time_and_the_time_left() {
        for (left, most) in [(STALL * 3, STALL), (STALL / 2, STALL / 2)] {
            let (mut x, mut edge) = exchange(left);
            edge.write_all(&[1]).unwrap();
            x.read_exact(&mut [0]).unwrap();
            x.write_all(&[2]).unwrap();
            let set = [x.stream.read_timeout(), x.stream.write_timeout()].map(|t| t.unwrap().unwrap());
            assert!(set.iter().all(|t| *t <= most), "{set:?}");
            // The acknowledgement comes after the snapshot and doesn't inherit what was left.
            let stream = x.finish().unwrap();
            assert_eq!(stream.write_timeout().unwrap(), Some(STALL));
        }
    }

    #[test]
    fn past_the_deadline_nothing_more_is_read_or_written() {
        let (mut x, mut edge) = exchange(Duration::ZERO);
        // The bytes are there: it isn't the wait for them that ends it.
        edge.write_all(&[7; 40]).unwrap();
        assert_eq!(
            x.read_exact(&mut [0; 40]).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        assert_eq!(x.write_all(&[1]).unwrap_err().kind(), io::ErrorKind::TimedOut);
    }

    #[test]
    fn space_for_metadata_is_required_before_requesting_bytes() {
        assert_eq!(
            check_space(1 << 20, 1).unwrap_err().kind(),
            io::ErrorKind::StorageFull
        );
        check_space((1 << 20) + 1, 1).unwrap();
    }
}
