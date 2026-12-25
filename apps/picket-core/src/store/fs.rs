//! The file system as the store uses it: create, write, sync, rename, sync a directory, unlink,
//! open, read at an offset (decision 0003, Files).
//!
//! [`RealFs`] is the operating system. `MemFs` is the test implementation: it keeps what was
//! synced apart from what was only written, can fail at any call, and hands out the image a
//! power cut would leave, which is what the crash matrix starts again from.

use std::io;
use std::path::Path;
use std::sync::Arc;

/// A file being written. Nothing of it is durable before [`FileWrite::sync`] returns.
pub trait FileWrite: Send {
    fn write_all(&mut self, buf: &[u8]) -> io::Result<()>;
    /// Hands what was written to the operating system, so a reader of the file sees it. Not
    /// durable: a temporary file needs no more.
    fn flush(&mut self) -> io::Result<()>;
    /// Flushes and syncs the file's data and length.
    fn sync(&mut self) -> io::Result<()>;
}

/// An open file, read at offsets from any thread.
pub trait FileRead: Send + Sync {
    /// Fills `buf` from `off`; a short file is an error.
    fn read_at(&self, off: u64, buf: &mut [u8]) -> io::Result<()>;
    fn size(&self) -> io::Result<u64>;
}

/// The store's file system. Paths are absolute.
pub trait Fs: Send + Sync + std::fmt::Debug {
    /// Creates (or truncates) a file for writing.
    fn create(&self, path: &Path) -> io::Result<Box<dyn FileWrite>>;
    fn open(&self, path: &Path) -> io::Result<Arc<dyn FileRead>>;
    /// Renames a file, replacing the target. Durable after [`Fs::sync_dir`] of the target's
    /// directory (and the source's, when they differ).
    fn rename(&self, from: &Path, to: &Path) -> io::Result<()>;
    /// Makes the directory's entries (creations, renames, unlinks) durable.
    fn sync_dir(&self, dir: &Path) -> io::Result<()>;
    /// Removes a file. A missing file is not an error.
    fn unlink(&self, path: &Path) -> io::Result<()>;
    /// Creates a directory and its missing parents.
    fn create_dir_all(&self, dir: &Path) -> io::Result<()>;
    /// Removes an empty directory. A missing directory is not an error.
    fn remove_dir(&self, dir: &Path) -> io::Result<()>;
    /// The names of the directory's entries (files and directories), sorted. A missing directory
    /// lists as empty.
    fn list(&self, dir: &Path) -> io::Result<Vec<String>>;
    /// The length of a file, `None` when it does not exist.
    fn file_len(&self, path: &Path) -> io::Result<Option<u64>>;
}

/// A shared file system handle.
pub type FsRef = Arc<dyn Fs>;

/// Reads `len` bytes at `off` into `buf` (resized).
pub fn read_exact_at(file: &dyn FileRead, off: u64, len: usize, buf: &mut Vec<u8>) -> io::Result<()> {
    buf.clear();
    buf.resize(len, 0);
    file.read_at(off, buf)
}

// --- the operating system ------------------------------------------------------------------------

/// The real file system.
#[derive(Clone, Copy, Debug, Default)]
pub struct RealFs;

/// Bytes a real file's writer holds before it writes them out.
const WRITE_BUF: usize = 64 * 1024;

struct RealWrite {
    file: io::BufWriter<std::fs::File>,
}

impl FileWrite for RealWrite {
    fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        io::Write::write_all(&mut self.file, buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        io::Write::flush(&mut self.file)
    }

    fn sync(&mut self) -> io::Result<()> {
        io::Write::flush(&mut self.file)?;
        self.file.get_ref().sync_all()
    }
}

struct RealRead {
    file: std::fs::File,
}

impl FileRead for RealRead {
    fn read_at(&self, off: u64, buf: &mut [u8]) -> io::Result<()> {
        std::os::unix::fs::FileExt::read_exact_at(&self.file, buf, off)
    }

    fn size(&self) -> io::Result<u64> {
        Ok(self.file.metadata()?.len())
    }
}

impl Fs for RealFs {
    fn create(&self, path: &Path) -> io::Result<Box<dyn FileWrite>> {
        use std::os::unix::fs::OpenOptionsExt;
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        Ok(Box::new(RealWrite {
            file: io::BufWriter::with_capacity(WRITE_BUF, file),
        }))
    }

    fn open(&self, path: &Path) -> io::Result<Arc<dyn FileRead>> {
        Ok(Arc::new(RealRead {
            file: std::fs::File::open(path)?,
        }))
    }

    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        std::fs::rename(from, to)
    }

    fn sync_dir(&self, dir: &Path) -> io::Result<()> {
        std::fs::File::open(dir)?.sync_all()
    }

    fn unlink(&self, path: &Path) -> io::Result<()> {
        match std::fs::remove_file(path) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }

    fn create_dir_all(&self, dir: &Path) -> io::Result<()> {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)
    }

    fn remove_dir(&self, dir: &Path) -> io::Result<()> {
        match std::fs::remove_dir(dir) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }

    fn list(&self, dir: &Path) -> io::Result<Vec<String>> {
        let rd = match std::fs::read_dir(dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        let mut names = Vec::new();
        for entry in rd {
            names.push(entry?.file_name().to_string_lossy().into_owned());
        }
        names.sort();
        Ok(names)
    }

    fn file_len(&self, path: &Path) -> io::Result<Option<u64>> {
        match std::fs::metadata(path) {
            Ok(m) => Ok(Some(m.len())),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }
}

// --- the test file system ------------------------------------------------------------------------

#[cfg(any(test, feature = "memfs"))]
pub use mem::{Fault, MemFs, Op};

#[cfg(any(test, feature = "memfs"))]
mod mem {
    use std::collections::{BTreeMap, BTreeSet, HashMap};
    use std::path::PathBuf;
    use std::sync::Mutex;

    use super::*;

    /// The calls a test can fail at.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
    pub enum Op {
        Create,
        Write,
        Sync,
        Rename,
        SyncDir,
        Unlink,
        CreateDir,
        RemoveDir,
        Read,
    }

    /// What happens at the chosen call.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Fault {
        /// That call fails; later calls work (a transient error).
        Error,
        /// That call fails as a device that cannot read or write the bytes does (`EIO`); later
        /// calls work.
        Device,
        /// That call and every later one fail (the power is cut before the call takes effect).
        Crash,
    }

    #[derive(Default)]
    struct Node {
        data: Vec<u8>,
        /// The bytes a power cut keeps: the content as of the last sync.
        synced: Vec<u8>,
        /// Live directory entries pointing at this node (`0` once unlinked/replaced).
        links: usize,
        /// Open [`MemWrite`] / [`MemRead`] handles keeping this node allocated.
        open_handles: usize,
    }

    #[derive(Default)]
    struct Mem {
        nodes: HashMap<u64, Node>,
        next_node: u64,
        /// What a reader sees now.
        live: BTreeMap<PathBuf, u64>,
        dirs: BTreeSet<PathBuf>,
        /// What a power cut keeps: entries as of the last sync of their directory.
        durable: BTreeMap<PathBuf, u64>,
        durable_dirs: BTreeSet<PathBuf>,
        /// Calls of the counted kinds so far.
        count: u64,
        counted: BTreeSet<Op>,
        fail_at: Option<(u64, Fault)>,
        crashed: bool,
        /// Bytes all files together may hold; a write past it fails like a full disk.
        quota: Option<u64>,
        /// High-water mark of `used()` since the last `reset_peak()`.
        peak_used: u64,
        /// Paths whose write failed with `StorageFull` due to `quota`.
        quota_failures: Vec<PathBuf>,
        log: Vec<(Op, PathBuf)>,
        /// Bytes written to and read from each path, by the name the file was opened under.
        traffic: BTreeMap<(Op, PathBuf), u64>,
    }

    impl Mem {
        fn step(&mut self, op: Op, path: &Path) -> io::Result<()> {
            if self.crashed {
                return Err(io::Error::other("injected: the power is cut"));
            }
            if !self.counted.contains(&op) {
                return Ok(());
            }
            let n = self.count;
            self.count += 1;
            self.log.push((op, path.to_path_buf()));
            match self.fail_at {
                Some((at, Fault::Crash)) if at == n => {
                    self.crashed = true;
                    Err(io::Error::other("injected: the power is cut"))
                }
                Some((at, Fault::Error)) if at == n => Err(io::Error::other("injected: I/O error")),
                Some((at, Fault::Device)) if at == n => {
                    Err(io::Error::from_raw_os_error(rustix::io::Errno::IO.raw_os_error()))
                }
                _ => Ok(()),
            }
        }

        fn used(&self) -> u64 {
            self.nodes
                .values()
                .filter(|n| n.links > 0 || n.open_handles > 0)
                .map(|n| n.data.len() as u64)
                .sum()
        }

        fn release_link(&mut self, id: u64) {
            if let Some(n) = self.nodes.get_mut(&id) {
                n.links = n.links.saturating_sub(1);
            }
        }
    }

    /// An in-memory file system with the durability rules of a real one: a file's bytes survive a
    /// power cut only up to its last sync, and a name (a creation, a rename, an unlink) only
    /// after its directory was synced.
    #[derive(Clone, Default)]
    pub struct MemFs {
        mem: Arc<Mutex<Mem>>,
    }

    impl std::fmt::Debug for MemFs {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("MemFs").finish_non_exhaustive()
        }
    }

    fn lock(m: &Mutex<Mem>) -> std::sync::MutexGuard<'_, Mem> {
        m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    impl MemFs {
        /// An empty file system that counts every mutating call except writes.
        pub fn new() -> MemFs {
            let fs = MemFs::default();
            lock(&fs.mem).counted = [
                Op::Create,
                Op::Sync,
                Op::Rename,
                Op::SyncDir,
                Op::Unlink,
                Op::CreateDir,
                Op::RemoveDir,
            ]
            .into_iter()
            .collect();
            fs
        }

        /// Chooses the calls that count (and can fail).
        pub fn count_only(&self, ops: &[Op]) {
            lock(&self.mem).counted = ops.iter().copied().collect();
        }

        /// Fails the `n`th counted call from now (0 is the next one).
        pub fn fail_at(&self, n: u64, fault: Fault) {
            let mut m = lock(&self.mem);
            m.fail_at = Some((m.count + n, fault));
        }

        /// Stops failing.
        pub fn heal(&self) {
            lock(&self.mem).fail_at = None;
        }

        /// Counted calls so far.
        pub fn calls(&self) -> u64 {
            lock(&self.mem).count
        }

        /// The counted calls so far, in order.
        pub fn log(&self) -> Vec<(Op, PathBuf)> {
            lock(&self.mem).log.clone()
        }

        /// The bytes written ([`Op::Write`]) and read ([`Op::Read`]) since the last call, by the
        /// path the file was opened under: a file renamed later keeps its first name here.
        pub fn take_traffic(&self) -> BTreeMap<(Op, PathBuf), u64> {
            std::mem::take(&mut lock(&self.mem).traffic)
        }

        /// Paths whose `write_all` failed with `StorageFull` because of `quota`, in order.
        pub fn quota_failures(&self) -> Vec<PathBuf> {
            lock(&self.mem).quota_failures.clone()
        }

        /// Total bytes currently allocated across files reachable by live paths or open handles
        /// (excluding nodes retained solely for crash simulation), matching quota accounting.
        pub fn used_bytes(&self) -> u64 {
            lock(&self.mem).used()
        }

        /// Resets the high-water mark to the current `used_bytes()`.
        pub fn reset_peak(&self) {
            let mut m = lock(&self.mem);
            m.peak_used = m.used();
        }

        /// High-water mark of `used_bytes()` observed since `reset_peak()`.
        pub fn peak_bytes(&self) -> u64 {
            let m = lock(&self.mem);
            m.peak_used.max(m.used())
        }

        /// Limits the bytes all files together may hold.
        pub fn set_quota(&self, bytes: Option<u64>) {
            lock(&self.mem).quota = bytes;
        }

        /// The file system a power cut now would leave: synced bytes under durable names.
        pub fn crash_image(&self) -> MemFs {
            let m = lock(&self.mem);
            let mut out = Mem {
                counted: m.counted.clone(),
                durable_dirs: m.durable_dirs.clone(),
                dirs: m.durable_dirs.clone(),
                ..Mem::default()
            };
            for (path, node) in &m.durable {
                // A name whose directory never became durable is gone with the directory.
                let kept = path
                    .parent()
                    .is_none_or(|p| m.durable_dirs.contains(p) || p == Path::new("/"));
                let Some(n) = m.nodes.get(node) else { continue };
                if !kept {
                    continue;
                }
                let id = out.next_node;
                out.next_node += 1;
                out.nodes.insert(
                    id,
                    Node {
                        data: n.synced.clone(),
                        synced: n.synced.clone(),
                        links: 1,
                        open_handles: 0,
                    },
                );
                out.live.insert(path.clone(), id);
                out.durable.insert(path.clone(), id);
            }
            out.peak_used = out.used();
            MemFs {
                mem: Arc::new(Mutex::new(out)),
            }
        }

        /// Every file's path, sorted.
        pub fn files(&self) -> Vec<PathBuf> {
            lock(&self.mem).live.keys().cloned().collect()
        }

        /// A file's current bytes.
        pub fn read(&self, path: &Path) -> Option<Vec<u8>> {
            let m = lock(&self.mem);
            m.live
                .get(path)
                .and_then(|n| m.nodes.get(n))
                .map(|n| n.data.clone())
        }

        /// Replaces a file's bytes, synced (a test damaging a file in place).
        pub fn overwrite(&self, path: &Path, data: &[u8]) {
            let mut m = lock(&self.mem);
            if let Some(id) = m.live.get(path).copied()
                && let Some(n) = m.nodes.get_mut(&id)
            {
                n.data = data.to_vec();
                n.synced = data.to_vec();
                let cur = m.used();
                if cur > m.peak_used {
                    m.peak_used = cur;
                }
            }
        }
    }

    struct MemWrite {
        mem: Arc<Mutex<Mem>>,
        node: u64,
        path: PathBuf,
    }

    impl FileWrite for MemWrite {
        fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
            let mut m = lock(&self.mem);
            m.step(Op::Write, &self.path)?;
            if let Some(q) = m.quota
                && m.used().saturating_add(buf.len() as u64) > q
            {
                m.quota_failures.push(self.path.clone());
                return Err(io::Error::new(
                    io::ErrorKind::StorageFull,
                    "injected: no space left",
                ));
            }
            if let Some(n) = m.nodes.get_mut(&self.node) {
                n.data.extend_from_slice(buf);
            }
            *m.traffic.entry((Op::Write, self.path.clone())).or_default() += buf.len() as u64;
            let cur = m.used();
            if cur > m.peak_used {
                m.peak_used = cur;
            }
            Ok(())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }

        fn sync(&mut self) -> io::Result<()> {
            let mut m = lock(&self.mem);
            m.step(Op::Sync, &self.path)?;
            if let Some(n) = m.nodes.get_mut(&self.node) {
                n.synced = n.data.clone();
            }
            Ok(())
        }
    }

    impl Drop for MemWrite {
        fn drop(&mut self) {
            let mut m = lock(&self.mem);
            if let Some(n) = m.nodes.get_mut(&self.node) {
                n.open_handles = n.open_handles.saturating_sub(1);
            }
        }
    }

    struct MemRead {
        mem: Arc<Mutex<Mem>>,
        node: u64,
        path: PathBuf,
    }

    impl Drop for MemRead {
        fn drop(&mut self) {
            let mut m = lock(&self.mem);
            if let Some(n) = m.nodes.get_mut(&self.node) {
                n.open_handles = n.open_handles.saturating_sub(1);
            }
        }
    }

    impl FileRead for MemRead {
        fn read_at(&self, off: u64, buf: &mut [u8]) -> io::Result<()> {
            let mut m = lock(&self.mem);
            m.step(Op::Read, &self.path)?;
            let Some(n) = m.nodes.get(&self.node) else {
                return Err(io::Error::from(io::ErrorKind::NotFound));
            };
            let start = usize::try_from(off).map_err(|_| io::Error::from(io::ErrorKind::UnexpectedEof))?;
            let src = start
                .checked_add(buf.len())
                .and_then(|end| n.data.get(start..end))
                .ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))?;
            buf.copy_from_slice(src);
            *m.traffic.entry((Op::Read, self.path.clone())).or_default() += buf.len() as u64;
            Ok(())
        }

        fn size(&self) -> io::Result<u64> {
            let m = lock(&self.mem);
            Ok(m.nodes.get(&self.node).map_or(0, |n| n.data.len() as u64))
        }
    }

    impl Fs for MemFs {
        fn create(&self, path: &Path) -> io::Result<Box<dyn FileWrite>> {
            let mut m = lock(&self.mem);
            m.step(Op::Create, path)?;
            if let Some(dir) = path.parent()
                && !m.dirs.contains(dir)
            {
                return Err(io::Error::new(io::ErrorKind::NotFound, "no such directory"));
            }
            // A new node: a reader that holds the old file keeps its bytes, as with a real
            // unlinked inode.
            let id = m.next_node;
            m.next_node += 1;
            m.nodes.insert(
                id,
                Node {
                    data: Vec::new(),
                    synced: Vec::new(),
                    links: 1,
                    open_handles: 1,
                },
            );
            if let Some(old_id) = m.live.insert(path.to_path_buf(), id) {
                m.release_link(old_id);
            }
            Ok(Box::new(MemWrite {
                mem: self.mem.clone(),
                node: id,
                path: path.to_path_buf(),
            }))
        }

        fn open(&self, path: &Path) -> io::Result<Arc<dyn FileRead>> {
            let mut m = lock(&self.mem);
            if m.crashed {
                return Err(io::Error::other("injected: the power is cut"));
            }
            match m.live.get(path).copied() {
                Some(id) => {
                    if let Some(n) = m.nodes.get_mut(&id) {
                        n.open_handles += 1;
                    }
                    Ok(Arc::new(MemRead {
                        mem: self.mem.clone(),
                        node: id,
                        path: path.to_path_buf(),
                    }))
                }
                None => Err(io::Error::from(io::ErrorKind::NotFound)),
            }
        }

        fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
            let mut m = lock(&self.mem);
            m.step(Op::Rename, to)?;
            if let Some(dir) = to.parent()
                && !m.dirs.contains(dir)
            {
                return Err(io::Error::new(io::ErrorKind::NotFound, "no such directory"));
            }
            match m.live.remove(from) {
                Some(id) => {
                    if let Some(old_id) = m.live.insert(to.to_path_buf(), id) {
                        m.release_link(old_id);
                    }
                    Ok(())
                }
                None => Err(io::Error::from(io::ErrorKind::NotFound)),
            }
        }

        fn sync_dir(&self, dir: &Path) -> io::Result<()> {
            let mut m = lock(&self.mem);
            m.step(Op::SyncDir, dir)?;
            if !m.dirs.contains(dir) {
                return Err(io::Error::from(io::ErrorKind::NotFound));
            }
            let child = |p: &PathBuf| p.parent() == Some(dir);
            let stale: Vec<PathBuf> = m.durable.keys().filter(|p| child(p)).cloned().collect();
            for p in stale {
                m.durable.remove(&p);
            }
            let now: Vec<(PathBuf, u64)> = m
                .live
                .iter()
                .filter(|(p, _)| child(p))
                .map(|(p, n)| (p.clone(), *n))
                .collect();
            m.durable.extend(now);
            let gone: Vec<PathBuf> = m.durable_dirs.iter().filter(|p| child(p)).cloned().collect();
            for p in gone {
                m.durable_dirs.remove(&p);
            }
            let sub: Vec<PathBuf> = m.dirs.iter().filter(|p| child(p)).cloned().collect();
            m.durable_dirs.extend(sub);
            Ok(())
        }

        fn unlink(&self, path: &Path) -> io::Result<()> {
            let mut m = lock(&self.mem);
            m.step(Op::Unlink, path)?;
            if let Some(old_id) = m.live.remove(path) {
                m.release_link(old_id);
            }
            Ok(())
        }

        fn create_dir_all(&self, dir: &Path) -> io::Result<()> {
            let mut m = lock(&self.mem);
            m.step(Op::CreateDir, dir)?;
            let mut at = Some(dir);
            while let Some(d) = at {
                m.dirs.insert(d.to_path_buf());
                at = d.parent();
            }
            Ok(())
        }

        fn remove_dir(&self, dir: &Path) -> io::Result<()> {
            let mut m = lock(&self.mem);
            m.step(Op::RemoveDir, dir)?;
            let busy = m.live.keys().any(|p| p.parent() == Some(dir))
                || m.dirs.iter().any(|p| p.parent() == Some(dir));
            if busy {
                return Err(io::Error::new(
                    io::ErrorKind::DirectoryNotEmpty,
                    "directory not empty",
                ));
            }
            m.dirs.remove(dir);
            Ok(())
        }

        fn list(&self, dir: &Path) -> io::Result<Vec<String>> {
            let m = lock(&self.mem);
            if m.crashed {
                return Err(io::Error::other("injected: the power is cut"));
            }
            let mut names: Vec<String> = m
                .live
                .keys()
                .chain(m.dirs.iter())
                .filter(|p| p.parent() == Some(dir))
                .filter_map(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
                .collect();
            names.sort();
            names.dedup();
            Ok(names)
        }

        fn file_len(&self, path: &Path) -> io::Result<Option<u64>> {
            let m = lock(&self.mem);
            if m.crashed {
                return Err(io::Error::other("injected: the power is cut"));
            }
            Ok(m.live
                .get(path)
                .and_then(|n| m.nodes.get(n))
                .map(|n| n.data.len() as u64))
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn p(s: &str) -> PathBuf {
            PathBuf::from(s)
        }

        #[test]
        fn a_power_cut_keeps_only_synced_bytes_under_synced_names() {
            let fs = MemFs::new();
            fs.create_dir_all(&p("/d/staging")).unwrap();
            fs.create_dir_all(&p("/d/feeds")).unwrap();
            fs.sync_dir(&p("/")).unwrap();
            fs.sync_dir(&p("/d")).unwrap();

            // Written and synced, but its name never was: gone.
            let mut a = fs.create(&p("/d/staging/a")).unwrap();
            a.write_all(b"aaaa").unwrap();
            a.sync().unwrap();
            // Synced under a durable name, then appended without a sync: the synced prefix stays.
            let mut b = fs.create(&p("/d/staging/b")).unwrap();
            b.write_all(b"bb").unwrap();
            b.sync().unwrap();
            fs.rename(&p("/d/staging/b"), &p("/d/feeds/b")).unwrap();
            fs.sync_dir(&p("/d/feeds")).unwrap();
            b.write_all(b"XX").unwrap();

            assert_eq!(fs.read(&p("/d/feeds/b")).unwrap(), b"bbXX");
            let after = fs.crash_image();
            assert_eq!(after.files(), vec![p("/d/feeds/b")]);
            assert_eq!(after.read(&p("/d/feeds/b")).unwrap(), b"bb");
        }

        #[test]
        fn an_unlink_or_rename_is_not_durable_before_the_directory_sync() {
            let fs = MemFs::new();
            fs.create_dir_all(&p("/d")).unwrap();
            fs.sync_dir(&p("/")).unwrap();
            let mut f = fs.create(&p("/d/old")).unwrap();
            f.write_all(b"1").unwrap();
            f.sync().unwrap();
            fs.sync_dir(&p("/d")).unwrap();

            fs.rename(&p("/d/old"), &p("/d/new")).unwrap();
            assert_eq!(fs.crash_image().files(), vec![p("/d/old")]);
            fs.sync_dir(&p("/d")).unwrap();
            assert_eq!(fs.crash_image().files(), vec![p("/d/new")]);

            fs.unlink(&p("/d/new")).unwrap();
            assert_eq!(fs.crash_image().files(), vec![p("/d/new")]);
            fs.sync_dir(&p("/d")).unwrap();
            assert!(fs.crash_image().files().is_empty());
        }

        #[test]
        fn a_reader_keeps_a_replaced_or_unlinked_file() {
            let fs = MemFs::new();
            fs.create_dir_all(&p("/d")).unwrap();
            let mut f = fs.create(&p("/d/x")).unwrap();
            f.write_all(b"first").unwrap();
            let r = fs.open(&p("/d/x")).unwrap();
            fs.unlink(&p("/d/x")).unwrap();
            let mut g = fs.create(&p("/d/x")).unwrap();
            g.write_all(b"second!").unwrap();
            let mut buf = [0u8; 5];
            r.read_at(0, &mut buf).unwrap();
            assert_eq!(&buf, b"first");
            assert_eq!(fs.open(&p("/d/x")).unwrap().size().unwrap(), 7);
            assert!(r.read_at(3, &mut buf).is_err());
        }

        #[test]
        fn faults_fail_one_call_or_every_call_from_there() {
            let fs = MemFs::new();
            fs.create_dir_all(&p("/d")).unwrap();
            fs.fail_at(1, Fault::Error);
            let mut f = fs.create(&p("/d/x")).unwrap();
            f.write_all(b"1").unwrap();
            assert!(f.sync().is_err());
            f.sync().unwrap();

            fs.fail_at(0, Fault::Crash);
            assert!(fs.sync_dir(&p("/d")).is_err());
            assert!(fs.create(&p("/d/y")).is_err());
            assert!(fs.open(&p("/d/x")).is_err());
            // The image is what was durable when the power went: the file's name never was.
            assert!(fs.crash_image().files().is_empty());
        }

        #[test]
        fn a_quota_fails_writes_like_a_full_disk() {
            let fs = MemFs::new();
            fs.create_dir_all(&p("/d")).unwrap();
            fs.set_quota(Some(6));
            let mut f = fs.create(&p("/d/x")).unwrap();
            f.write_all(b"1234").unwrap();
            let e = f.write_all(b"5678").unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::StorageFull);
            assert_eq!(fs.quota_failures(), vec![p("/d/x")]);
            fs.unlink(&p("/d/x")).unwrap();
        }

        #[test]
        fn used_and_peak_bytes_track_live_paths_and_open_handles() {
            let fs = MemFs::new();
            fs.create_dir_all(&p("/d")).unwrap();
            fs.sync_dir(&p("/")).unwrap();

            // Write N bytes, sync (so crash_image retains the durable node), close, and unlink:
            // live allocation drops to 0 even before sync_dir, while crash_image still sees it.
            {
                let mut a = fs.create(&p("/d/a")).unwrap();
                a.write_all(&[1u8; 100]).unwrap();
                a.sync().unwrap();
            }
            fs.sync_dir(&p("/d")).unwrap();
            assert_eq!(fs.used_bytes(), 100);
            assert_eq!(fs.peak_bytes(), 100);

            // An open reader keeps an unlinked file allocated until the handle drops.
            let r = fs.open(&p("/d/a")).unwrap();
            fs.unlink(&p("/d/a")).unwrap();
            assert_eq!(fs.used_bytes(), 100);
            drop(r);
            assert_eq!(fs.used_bytes(), 0);
            let recovered = fs.crash_image();
            assert_eq!(recovered.read(&p("/d/a")).unwrap().len(), 100);
            // Unlinking a restored file before any reset_peak/peak_bytes read keeps the restored
            // allocation reflected in peak_bytes().
            recovered.unlink(&p("/d/a")).unwrap();
            assert_eq!(recovered.used_bytes(), 0);
            assert_eq!(recovered.peak_bytes(), 100);

            // Writing a second sequential 100-byte file reports peak == 100, not 200.
            {
                let mut b = fs.create(&p("/d/b")).unwrap();
                b.write_all(&[2u8; 100]).unwrap();
            }
            assert_eq!(fs.used_bytes(), 100);
            assert_eq!(fs.peak_bytes(), 100);
            fs.unlink(&p("/d/b")).unwrap();
            assert_eq!(fs.used_bytes(), 0);
        }
    }
}
