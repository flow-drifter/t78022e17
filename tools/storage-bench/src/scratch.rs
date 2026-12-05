//! The directories the benchmark writes: each layout's store under `run --dir`, and the Core
//! instance `prod-build` builds in (under `prod-build --dir`).
//!
//! A directory is the benchmark's when it holds [`MARKER`], a zero-byte regular file the
//! benchmark put there while the directory was empty. Every opening takes Core's directory lock
//! ([`instance::lock_data_dir`], an exclusive `flock` on the directory) before it inspects or
//! removes anything, and holds it while the store is open: a benchmark never wipes a directory
//! a live Core or another benchmark process holds. A reset empties the directory in place: the
//! locked inode and its marker stay, so a reset or an initialization that stops part-way leaves
//! a directory the next run still recognizes as its own (#64).

use std::path::Path;

use anyhow::{Context, Result, anyhow, bail};
use picket_core::instance::{self, DataDirLock};

/// The ownership marker.
pub const MARKER: &str = ".storage-bench";

/// The `core` layout's marker before [`MARKER`]: still the benchmark's, so a store an older
/// build left (an interrupted crash test, say) opens and recovers; a reset replaces it.
const LEGACY_MARKERS: &[&str] = &[".storage-bench-core"];

/// How [`prepare`] treats the directory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Open {
    /// Created when missing, claimed when empty, emptied when the benchmark's.
    Fresh,
    /// Must be the benchmark's; left as it is.
    Existing,
}

/// Locks `root` and checks it is the benchmark's, as `open` says; returns the held lock.
///
/// Refused, changing nothing: an empty path, a path that is not a directory (a symlink to one
/// included), a directory another process holds the lock of, one holding a Core instance (its
/// marker or an interrupted `init`'s file), and a non-empty one without [`MARKER`].
pub fn prepare(root: &Path, open: Open) -> Result<DataDirLock> {
    if root.as_os_str().is_empty() {
        bail!("--dir must not be empty");
    }
    // Without trailing separators or `.` components: `link/` and `link/.` stat as the directory
    // a symlink names, `link` as the symlink, which is refused.
    let root = &root.components().collect::<std::path::PathBuf>();
    match std::fs::symlink_metadata(root) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && open == Open::Fresh => {
            std::fs::create_dir_all(root).with_context(|| format!("create {}", root.display()))?;
        }
        Err(e) => return Err(e).with_context(|| format!("stat {}", root.display())),
        Ok(md) if !md.is_dir() => bail!("{} exists and is not a directory", root.display()),
        Ok(_) => {}
    }
    // Locked before anything in it is looked at or removed.
    let lock = instance::lock_data_dir(root).map_err(|e| anyhow!("lock {}: {e}", root.display()))?;
    let entries = std::fs::read_dir(root)
        .with_context(|| format!("read {}", root.display()))?
        .collect::<std::io::Result<Vec<_>>>()?;
    if entries
        .iter()
        .any(|e| e.file_name() == instance::MARKER || e.file_name() == instance::INIT_FILE)
    {
        bail!(
            "refusing to use {}: it holds a live Core instance; choose a dedicated scratch directory",
            root.display()
        );
    }
    let marker = |e: &&std::fs::DirEntry, names: &[&str]| {
        names.iter().any(|n| e.file_name() == *n)
            && std::fs::symlink_metadata(e.path()).is_ok_and(|md| md.is_file() && md.len() == 0)
    };
    let current = entries.iter().any(|e| marker(&e, &[MARKER]));
    let owned = current || entries.iter().any(|e| marker(&e, LEGACY_MARKERS));
    match (open, owned) {
        (Open::Fresh, false) if entries.is_empty() => {
            std::fs::File::create_new(root.join(MARKER))
                .with_context(|| format!("write {MARKER} in {}", root.display()))?;
            // Durable before anything is written beside it, so no crash leaves the directory
            // with the benchmark's files and without the proof they are the benchmark's.
            picket_core::util::fsync_dir(root)?;
        }
        (Open::Fresh, false) => bail!(
            "refusing to use non-empty directory {} without the benchmark's {MARKER} marker",
            root.display()
        ),
        (Open::Existing, false) => bail!(
            "{} is not a benchmark store: it has no {MARKER} marker",
            root.display()
        ),
        (Open::Fresh, true) => {
            // A directory in it that some process holds the lock of (`prod-build`'s Core
            // instance, opened by a Core) stops the reset before anything is removed.
            let mut held = Vec::new();
            for entry in &entries {
                if entry.file_type()?.is_dir() {
                    let p = entry.path();
                    held.push(instance::lock_data_dir(&p).map_err(|e| anyhow!("lock {}: {e}", p.display()))?);
                }
            }
            // Owned by a legacy marker only: the current one goes in first, so the directory
            // is never without one.
            if !current {
                std::fs::File::create_new(root.join(MARKER))
                    .with_context(|| format!("write {MARKER} in {}", root.display()))?;
                picket_core::util::fsync_dir(root)?;
            }
            for entry in entries {
                if entry.file_name() == MARKER {
                    continue;
                }
                let p = entry.path();
                if entry.file_type()?.is_dir() {
                    std::fs::remove_dir_all(&p).with_context(|| format!("remove dir {}", p.display()))?;
                } else {
                    std::fs::remove_file(&p).with_context(|| format!("remove file {}", p.display()))?;
                }
            }
            drop(held);
        }
        (Open::Existing, true) => {}
    }
    Ok(lock)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(picket_core::store::sort::temp_name(name))
    }

    #[test]
    fn a_reset_keeps_the_locked_directory_and_its_marker() {
        let root = temp("scratch-reset");
        let lock = prepare(&root, Open::Fresh).unwrap();
        let inode = |p: &Path| {
            use std::os::unix::fs::MetadataExt;
            std::fs::metadata(p).unwrap().ino()
        };
        let before = inode(&root);
        std::fs::create_dir_all(root.join("feeds/a")).unwrap();
        std::fs::write(root.join("feeds/a/seg"), b"x").unwrap();
        std::fs::write(root.join("core.db"), b"x").unwrap();
        // Held: no second opening of either kind touches it.
        for open in [Open::Fresh, Open::Existing] {
            let err = prepare(&root, open).unwrap_err();
            assert!(err.to_string().contains("lock"), "{err}");
            assert!(root.join("core.db").exists());
        }
        drop(lock);
        drop(prepare(&root, Open::Existing).unwrap());
        assert!(
            root.join("core.db").exists(),
            "an existing store is left as it is"
        );
        // A directory in it that another opening holds stops a reset before it removes anything.
        let inner = instance::lock_data_dir(&root.join("feeds")).unwrap();
        let err = prepare(&root, Open::Fresh).unwrap_err();
        assert!(err.to_string().contains("feeds"), "{err}");
        assert!(root.join("core.db").exists() && root.join("feeds/a/seg").exists());
        drop(inner);
        let lock = prepare(&root, Open::Fresh).unwrap();
        assert_eq!(inode(&root), before, "the same directory, emptied in place");
        let left: Vec<_> = std::fs::read_dir(&root)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(left, vec![std::ffi::OsString::from(MARKER)]);
        drop(lock);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn what_is_not_the_benchmark_s_is_refused_and_left_alone() {
        // An empty path never resolves to the working directory.
        assert!(prepare(Path::new(""), Open::Fresh).is_err());
        assert!(std::fs::symlink_metadata(MARKER).is_err());

        // A non-empty directory without the marker.
        let other = temp("scratch-other");
        std::fs::create_dir_all(&other).unwrap();
        std::fs::write(other.join("important.txt"), b"keep").unwrap();
        for open in [Open::Fresh, Open::Existing] {
            let err = prepare(&other, open).unwrap_err();
            assert!(err.to_string().contains(MARKER), "{err}");
        }
        assert_eq!(std::fs::read(other.join("important.txt")).unwrap(), b"keep");

        // A Core instance, even one in a directory that has the marker.
        std::fs::write(other.join(MARKER), b"").unwrap();
        std::fs::write(other.join(instance::MARKER), b"{}").unwrap();
        for open in [Open::Fresh, Open::Existing] {
            let err = prepare(&other, open).unwrap_err();
            assert!(err.to_string().contains("live Core instance"), "{err}");
        }
        assert_eq!(std::fs::read(other.join("important.txt")).unwrap(), b"keep");

        // A marker that is not a zero-byte file proves nothing.
        std::fs::remove_file(other.join(instance::MARKER)).unwrap();
        std::fs::write(other.join(MARKER), b"not empty").unwrap();
        assert!(prepare(&other, Open::Fresh).is_err());
        assert_eq!(std::fs::read(other.join("important.txt")).unwrap(), b"keep");
        std::fs::remove_dir_all(&other).unwrap();

        // A symlink to a benchmark directory, however it is spelled.
        let target = temp("scratch-target");
        drop(prepare(&target, Open::Fresh).unwrap());
        std::fs::write(target.join("core.db"), b"keep").unwrap();
        let link = temp("scratch-link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        for spelled in [link.clone(), link.join(""), link.join(".")] {
            assert!(prepare(&spelled, Open::Fresh).is_err(), "{}", spelled.display());
        }
        assert_eq!(std::fs::read(target.join("core.db")).unwrap(), b"keep");
        std::fs::remove_file(&link).unwrap();
        std::fs::remove_dir_all(&target).unwrap();

        // A store an older build marked: opened as it is, and reset under the current marker.
        let legacy = temp("scratch-legacy");
        std::fs::create_dir_all(&legacy).unwrap();
        std::fs::write(legacy.join(".storage-bench-core"), b"").unwrap();
        std::fs::write(legacy.join("core.db"), b"kept").unwrap();
        drop(prepare(&legacy, Open::Existing).unwrap());
        assert_eq!(std::fs::read(legacy.join("core.db")).unwrap(), b"kept");
        drop(prepare(&legacy, Open::Fresh).unwrap());
        let left: Vec<_> = std::fs::read_dir(&legacy)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(left, vec![std::ffi::OsString::from(MARKER)]);
        std::fs::remove_dir_all(&legacy).unwrap();

        // A missing directory is created only for a fresh store.
        let missing = temp("scratch-missing");
        assert!(prepare(&missing, Open::Existing).is_err());
        assert!(std::fs::symlink_metadata(&missing).is_err());
        drop(prepare(&missing, Open::Fresh).unwrap());
        std::fs::remove_dir_all(&missing).unwrap();
    }
}
