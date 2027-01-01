//! What a git server answers to a `fetch` (protocol v2): commits and trees, or one file. It is untrusted input:
//! everything is bounded, every object is named by the hash of what was read, and nothing panics.
//!
//! - [`Snapshot`]: the newest commits of a branch with their trees, without the files (`filter blob:none`). It is held in
//!   memory, up to [`MAX_ANSWER`] and [`MAX_UNPACKED`].
//! - [`blob`]: one file, in pieces, so that it never is in memory as a whole.
//!
//! Requests name `ofs-delta`, so a delta's base is an object before it in the same pack. Objects are put together
//! in the order of the pack, without recursion. A delta against an object outside the pack (`REF_DELTA`) is refused.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{self, BufRead, Read};

use flate2::bufread::ZlibDecoder;
use jiff::Timestamp;
use sha1::{Digest, Sha1};

use crate::pktline::{self, write_line};

/// The largest answer with commits and trees.
pub const MAX_ANSWER: usize = 32 << 20;
/// The most bytes its objects may have together, the deltas included.
const MAX_UNPACKED: usize = 128 << 20;
const MAX_OBJECTS: u32 = 300_000;
/// The most commits that a file's changes are looked for in.
const MAX_COMMITS: usize = 5000;
/// The most lines before the pack.
const MAX_LINES: usize = 100_000;
/// The most files and folders of one listing, and the most bytes of their paths.
pub const MAX_ENTRIES: usize = 200_000;
const MAX_PATHS: usize = 32 << 20;

/// Why an answer isn't read.
#[derive(Debug, thiserror::Error)]
pub enum PackError {
    #[error("git refused it: {0}")]
    Refused(String),
    #[error("git's answer has more than {0}")]
    TooLarge(&'static str),
    #[error("git's answer can't be read: {0}")]
    Bad(&'static str),
    #[error("git's answer can't be read: {0}")]
    Io(#[source] io::Error),
}

impl From<io::Error> for PackError {
    /// With what [`Answer`] had to put into an [`io::Error`] taken out again.
    fn from(e: io::Error) -> Self {
        match e.downcast::<Self>() {
            Ok(own) => own,
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Self::Bad("it is cut short"),
            Err(e) => Self::Io(e),
        }
    }
}

/// An object's SHA-1. GitHub and GitLab have no other kind in use.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Oid([u8; 20]);

impl Oid {
    pub fn parse(hex: &str) -> Option<Self> {
        let mut id = [0; 20];
        hex::decode_to_slice(hex, &mut id).ok()?;
        Some(Self(id))
    }

    fn of(kind: &str, data: &[u8]) -> Self {
        let mut h = hasher(kind, data.len() as u64);
        h.update(data);
        Self(h.finalize().into())
    }
}

impl std::fmt::Display for Oid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}

impl std::fmt::Debug for Oid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self}")
    }
}

/// The hash that names an object of `len` bytes, before the bytes.
fn hasher(kind: &str, len: u64) -> Sha1 {
    let mut h = Sha1::new(); // NOSONAR: git's object id, not a security hash
    h.update(format!("{kind} {len}\0"));
    h
}

/// The `fetch` request for the commit `want` and the `depth` - 1 before it, with their trees and without files;
/// or, without a `depth`, for the object `want` alone.
pub fn request(want: &str, depth: Option<u32>) -> Vec<u8> {
    let mut out = Vec::new();
    write_line(&mut out, "command=fetch\n");
    out.extend_from_slice(b"0001");
    write_line(&mut out, "ofs-delta\n");
    write_line(&mut out, "no-progress\n");
    if let Some(depth) = depth {
        write_line(&mut out, "filter blob:none\n");
        write_line(&mut out, &format!("deepen {depth}\n"));
    }
    write_line(&mut out, &format!("want {want}\n"));
    write_line(&mut out, "done\n");
    out.extend_from_slice(b"0000");
    out
}

/// The pack in an answer, which is cut into frames of several channels.
struct Answer<R> {
    from: R,
    /// Bytes of the pack left in this frame.
    left: usize,
    ended: bool,
    /// The commits whose parents the server left out.
    shallow: HashSet<Oid>,
}

fn frame(from: &mut impl Read) -> Result<usize, PackError> {
    let mut head = [0; 4];
    from.read_exact(&mut head)?;
    pktline::length(head).map_err(|_| PackError::Bad("a pkt-line has a bad length header"))
}

fn refused(text: &[u8]) -> PackError {
    let text = String::from_utf8_lossy(text);
    PackError::Refused(picket_provider_sdk::sanitize_for_message(text.trim(), 200))
}

impl<R: Read> Answer<R> {
    /// Reads up to the pack.
    fn open(mut from: R) -> Result<Self, PackError> {
        let mut shallow = HashSet::new();
        let mut line = Vec::new();
        for _ in 0..MAX_LINES {
            let n = match frame(&mut from)? {
                0 | 2 => break,
                1 => continue,
                n => n - 4,
            };
            line.resize(n, 0);
            from.read_exact(&mut line)?;
            let text = line.strip_suffix(b"\n").unwrap_or(&line);
            if let Some(why) = text.strip_prefix(b"ERR ") {
                return Err(refused(why));
            }
            if text == b"packfile" {
                return Ok(Self {
                    from,
                    left: 0,
                    ended: false,
                    shallow,
                });
            }
            let id = text.strip_prefix(b"shallow ").map(std::str::from_utf8);
            if let Some(id) = id {
                let id = id.ok().and_then(Oid::parse);
                shallow.insert(id.ok_or(PackError::Bad("a shallow line has no object id"))?);
            }
        }
        Err(PackError::Bad("it has no pack"))
    }

    /// Goes to the next frame with bytes of the pack.
    fn advance(&mut self) -> Result<(), PackError> {
        while self.left == 0 && !self.ended {
            let n = match frame(&mut self.from)? {
                0..=2 => {
                    self.ended = true;
                    return Ok(());
                }
                n => n - 4,
            };
            let mut band = [0];
            if n == 0 {
                continue;
            }
            self.from.read_exact(&mut band)?;
            match band[0] {
                1 => self.left = n - 1,
                2 => {
                    let skipped = io::copy(&mut self.from.by_ref().take(n as u64 - 1), &mut io::sink())?;
                    if skipped != n as u64 - 1 {
                        return Err(PackError::Bad("it is cut short"));
                    }
                }
                3 => {
                    let mut why = vec![0; (n - 1).min(1000)];
                    self.from.read_exact(&mut why)?;
                    return Err(refused(&why));
                }
                _ => return Err(PackError::Bad("it has an unknown channel")),
            }
        }
        Ok(())
    }
}

impl<R: Read> Read for Answer<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.advance().map_err(io::Error::other)?;
        let n = buf.len().min(self.left);
        if n == 0 {
            return Ok(0);
        }
        let n = self.from.read(&mut buf[..n])?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        self.left -= n;
        Ok(n)
    }
}

/// A reader that hashes what is taken from it, and knows how far it is.
struct Hashed<R> {
    from: R,
    hash: Sha1,
    at: u64,
}

impl<R: BufRead> Read for Hashed<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.fill_buf()?.read(buf)?;
        self.consume(n);
        Ok(n)
    }
}

impl<R: BufRead> BufRead for Hashed<R> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        self.from.fill_buf()
    }

    fn consume(&mut self, n: usize) {
        // The same bytes as at the last call, which the reader still holds.
        if let Ok(taken) = self.from.fill_buf() {
            self.hash.update(&taken[..n]);
        }
        self.from.consume(n);
        self.at += n as u64;
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Commit,
    Tree,
    Blob,
    /// How far back the base starts.
    Delta(u64),
}

/// The objects of a pack, one after the other.
struct Pack<R> {
    from: Hashed<R>,
    left: u32,
}

impl<R: BufRead> Pack<R> {
    fn open(from: R) -> Result<Self, PackError> {
        let hash = Sha1::new(); // NOSONAR: the pack format's checksum, not a security hash
        let mut from = Hashed { from, hash, at: 0 };
        let mut head = [0; 12];
        from.read_exact(&mut head)?;
        let [b'P', b'A', b'C', b'K', 0, 0, 0, 2, count @ ..] = head else {
            return Err(PackError::Bad("it isn't a pack of version 2"));
        };
        let left = u32::from_be_bytes(count);
        Ok(Self { from, left })
    }

    fn byte(&mut self) -> Result<u8, PackError> {
        let mut b = [0];
        self.from.read_exact(&mut b)?;
        Ok(b[0])
    }

    /// The next object: where it starts, what it is, and how many bytes its content has, which comes next.
    /// `None` after the last one, if the pack's checksum is right.
    fn next(&mut self) -> Result<Option<(u64, Kind, u64)>, PackError> {
        let Some(left) = self.left.checked_sub(1) else {
            let want = self.from.hash.clone().finalize();
            let mut sum = [0; 20];
            self.from.read_exact(&mut sum)?;
            return if sum[..] == want[..] {
                Ok(None)
            } else {
                Err(PackError::Bad("its checksum is wrong"))
            };
        };
        self.left = left;
        let start = self.from.at;
        let first = self.byte()?;
        let (mut size, mut shift, mut more) = (u64::from(first & 15), 4, first & 128 != 0);
        while more {
            let b = self.byte()?;
            if shift > 50 {
                return Err(PackError::Bad("an object's size is too long"));
            }
            size |= u64::from(b & 127) << shift;
            (shift, more) = (shift + 7, b & 128 != 0);
        }
        let kind = match (first >> 4) & 7 {
            1 => Kind::Commit,
            2 => Kind::Tree,
            3 => Kind::Blob,
            6 => {
                let mut b = self.byte()?;
                let mut back = u64::from(b & 127);
                while b & 128 != 0 {
                    b = self.byte()?;
                    if back > 1 << 50 {
                        return Err(PackError::Bad("a delta's base is too far away"));
                    }
                    back = ((back + 1) << 7) | u64::from(b & 127);
                }
                Kind::Delta(back)
            }
            _ => return Err(PackError::Bad("it has an object of a kind that wasn't asked for")),
        };
        Ok(Some((start, kind, size)))
    }

    /// The content of the object that [`Self::next`] gave, which has `size` bytes, in memory.
    fn content(&mut self, size: usize) -> Result<Vec<u8>, PackError> {
        let mut out = Vec::with_capacity(size);
        // One byte more than there may be: the end of the compressed stream is read too, with its checksum.
        ZlibDecoder::new(&mut self.from)
            .take(size as u64 + 1)
            .read_to_end(&mut out)?;
        if out.len() == size {
            Ok(out)
        } else {
            Err(PackError::Bad("an object hasn't the size it says"))
        }
    }
}

/// Takes `n` bytes from what may still be unpacked.
fn take(left: &mut usize, n: u64) -> Result<usize, PackError> {
    let n = usize::try_from(n).unwrap_or(usize::MAX);
    *left = left
        .checked_sub(n)
        .ok_or(PackError::TooLarge("128 MiB of commits and folders"))?;
    Ok(n)
}

/// A number at the start of a delta.
fn number(delta: &mut &[u8]) -> Option<u64> {
    let (mut n, mut shift) = (0, 0);
    loop {
        let (b, rest) = delta.split_first()?;
        *delta = rest;
        n |= u64::from(b & 127) << shift;
        if b & 128 == 0 {
            return Some(n);
        }
        shift += 7;
        if shift > 56 {
            return None;
        }
    }
}

/// The object that `delta` makes of `base`.
fn apply(base: &[u8], mut delta: &[u8], left: &mut usize) -> Result<Vec<u8>, PackError> {
    const BAD: PackError = PackError::Bad("a delta doesn't fit its base");
    let d = &mut delta;
    if number(d) != Some(base.len() as u64) {
        return Err(BAD);
    }
    let size = take(left, number(d).ok_or(BAD)?)?;
    let mut out = Vec::with_capacity(size);
    while let Some((&op, rest)) = d.split_first() {
        *d = rest;
        let part = if op & 128 != 0 {
            let mut arg = |bits: std::ops::Range<u32>| {
                let mut n = 0;
                for (i, bit) in bits.enumerate() {
                    if op & (1 << bit) != 0 {
                        let (b, rest) = d.split_first()?;
                        *d = rest;
                        n |= usize::from(*b) << (8 * i);
                    }
                }
                Some(n)
            };
            let from = arg(0..4).ok_or(BAD)?;
            let n = match arg(4..7).ok_or(BAD)? {
                0 => 0x10000,
                n => n,
            };
            base.get(from..from.saturating_add(n)).ok_or(BAD)?
        } else {
            let (part, rest) = d.split_at_checked(usize::from(op)).ok_or(BAD)?;
            *d = rest;
            part
        };
        if part.is_empty() || out.len() + part.len() > size {
            return Err(BAD);
        }
        out.extend_from_slice(part);
    }
    if out.len() == size { Ok(out) } else { Err(BAD) }
}

/// Reads the file `want` from an answer to its [`request`], and gives it to `write` piece by piece. An error at the
/// end, when it turns out not to be that file, is one all the same.
pub fn blob(
    answer: impl Read,
    want: Oid,
    mut write: impl FnMut(&[u8]) -> io::Result<()>,
) -> Result<(), PackError> {
    let mut pack = Pack::open(io::BufReader::new(Answer::open(answer)?))?;
    let Some((_, Kind::Blob, size)) = pack.next()? else {
        return Err(PackError::Bad("it isn't a file"));
    };
    let mut hash = hasher("blob", size);
    let mut from = ZlibDecoder::new(&mut pack.from);
    let (mut buf, mut read) = (vec![0; 64 * 1024], 0);
    loop {
        let n = from.read(&mut buf)?;
        if n == 0 {
            break;
        }
        read += n as u64;
        if read > size {
            break;
        }
        hash.update(&buf[..n]);
        write(&buf[..n])?;
    }
    if read != size || want.0[..] != hash.finalize()[..] {
        return Err(PackError::Bad("it is another file than the one asked for"));
    }
    match pack.next()? {
        None => Ok(()),
        Some(_) => Err(PackError::Bad("it has more than the file")),
    }
}

/// A commit, as far as it counts here.
struct Commit {
    tree: Oid,
    parents: Vec<Oid>,
    /// The committer's date.
    time: Timestamp,
}

fn commit(data: &[u8]) -> Option<Commit> {
    let id = |v: &[u8]| Oid::parse(std::str::from_utf8(v).ok()?);
    let (mut tree, mut parents, mut time) = (None, Vec::new(), None);
    for line in data.split(|b| *b == b'\n').take_while(|l| !l.is_empty()) {
        if let Some(v) = line.strip_prefix(b"tree ") {
            tree = tree.or(Some(id(v)?));
        } else if let Some(v) = line.strip_prefix(b"parent ") {
            parents.push(id(v)?);
        } else if let Some(v) = line.strip_prefix(b"committer ") {
            // `<name> <<address>> <seconds since 1970> <zone>`, and the name can hold anything.
            let at = v.iter().rposition(|b| *b == b'>')?;
            let seconds = std::str::from_utf8(&v[at + 1..]).ok()?;
            let seconds = seconds.split_ascii_whitespace().next()?.parse().ok()?;
            time = Some(Timestamp::from_second(seconds).ok()?);
        }
    }
    Some(Commit {
        tree: tree?,
        parents,
        time: time?,
    })
}

/// An entry of a tree.
struct Entry<'a> {
    name: &'a [u8],
    id: Oid,
    what: What,
}

#[derive(PartialEq, Eq)]
enum What {
    Folder,
    File,
    /// A symlink or a submodule.
    Other,
}

/// The entries of the tree `data`. `None` in the place of one that can't be read, and nothing after it.
fn entries(mut data: &[u8]) -> impl Iterator<Item = Option<Entry<'_>>> {
    std::iter::from_fn(move || {
        if data.is_empty() {
            return None;
        }
        let mut next = || {
            let space = data.iter().position(|b| *b == b' ')?;
            let end = space + data[space..].iter().position(|b| *b == 0)?;
            let (mode, name) = (&data[..space], &data[space + 1..end]);
            let (id, rest) = data[end + 1..].split_first_chunk()?;
            data = rest;
            let what = match mode {
                b"40000" | b"040000" => What::Folder,
                m if m.starts_with(b"100") => What::File,
                _ => What::Other,
            };
            Some(Entry {
                name,
                id: Oid(*id),
                what,
            })
        };
        let entry = next();
        if entry.is_none() {
            data = &[];
        }
        Some(entry)
    })
}

/// What [`Snapshot::changes`] looks for.
#[derive(Clone, Copy)]
pub struct Asked {
    /// The file's content last taken: what was before it doesn't count.
    pub last: Option<Oid>,
    /// Nor do commits older than this, and what is before the first of them.
    pub since: Option<Timestamp>,
    /// So many changes are enough.
    pub most: usize,
    /// Whether a commit without a parent is a change of each file that it has. It can be a rewritten history.
    pub first: bool,
}

/// The times of a file's changes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Changes {
    /// Newest first.
    pub times: Vec<Timestamp>,
    /// The commits end before all was found that was asked for: the time of the oldest one.
    pub cut: Option<Timestamp>,
    /// Without any change since [`Asked::since`]: the time of the first commit from before that, which has the file as it
    /// is now.
    pub before: Option<Timestamp>,
}

/// The newest commits of a branch with their trees.
pub struct Snapshot {
    head: Commit,
    head_id: Oid,
    objects: HashMap<Oid, (Kind, Vec<u8>)>,
    shallow: HashSet<Oid>,
}

const NOT_THERE: PackError = PackError::Bad("an object is missing");

impl Snapshot {
    /// Reads the answer to a [`request`] for the commit `head`.
    pub fn read(answer: &[u8], head: Oid) -> Result<Self, PackError> {
        let mut answer = io::BufReader::new(Answer::open(answer)?);
        let mut pack = Pack::open(&mut answer)?;
        if pack.left > MAX_OBJECTS {
            return Err(PackError::TooLarge("300,000 commits and folders"));
        }
        let mut left = MAX_UNPACKED;
        // Where each object starts, in the pack's order, and its id.
        let mut starts: Vec<(u64, Oid)> = Vec::new();
        let mut objects: HashMap<Oid, (Kind, Vec<u8>)> = HashMap::new();
        while let Some((start, kind, size)) = pack.next()? {
            let size = take(&mut left, size)?;
            let content = pack.content(size)?;
            let (kind, data) = match kind {
                Kind::Blob => return Err(PackError::Bad("it has files, which weren't asked for")),
                Kind::Commit | Kind::Tree => (kind, content),
                Kind::Delta(back) => {
                    let base = start
                        .checked_sub(back)
                        .and_then(|b| starts.binary_search_by_key(&b, |(s, _)| *s).ok())
                        .and_then(|i| objects.get(&starts[i].1))
                        .ok_or(PackError::Bad("a delta has no base"))?;
                    (base.0, apply(&base.1, &content, &mut left)?)
                }
            };
            let name = if kind == Kind::Commit { "commit" } else { "tree" };
            let id = Oid::of(name, &data);
            starts.push((start, id));
            objects.insert(id, (kind, data));
        }
        let shallow = std::mem::take(&mut answer.get_mut().shallow);
        Ok(Self {
            head: Self::commit(&objects, head)?,
            head_id: head,
            objects,
            shallow,
        })
    }

    fn commit(objects: &HashMap<Oid, (Kind, Vec<u8>)>, id: Oid) -> Result<Commit, PackError> {
        match objects.get(&id) {
            Some((Kind::Commit, data)) => commit(data).ok_or(PackError::Bad("a commit is malformed")),
            _ => Err(NOT_THERE),
        }
    }

    fn tree(&self, id: Oid) -> Result<impl Iterator<Item = Result<Entry<'_>, PackError>>, PackError> {
        match self.objects.get(&id) {
            Some((Kind::Tree, data)) => {
                Ok(entries(data).map(|e| e.ok_or(PackError::Bad("a folder is malformed"))))
            }
            _ => Err(NOT_THERE),
        }
    }

    /// What `name` is in the folder `tree`.
    fn entry(&self, tree: Oid, name: &str) -> Result<Option<Entry<'_>>, PackError> {
        self.tree(tree)?
            .find(|e| e.as_ref().is_ok_and(|e| e.name == name.as_bytes()) || e.is_err())
            .transpose()
    }

    /// The tree of `folder` at the head.
    fn folder(&self, folder: Option<&str>) -> Result<Option<Oid>, PackError> {
        let mut at = self.head.tree;
        for name in folder.into_iter().flat_map(|f| f.split('/')) {
            match self.entry(at, name)? {
                Some(e) if e.what == What::Folder => at = e.id,
                _ => return Ok(None),
            }
        }
        Ok(Some(at))
    }

    /// Those of the files `names` in `folder` that are there, as [`Self::files`] gives them.
    pub fn named(
        &self,
        folder: Option<&str>,
        names: impl Iterator<Item = String>,
    ) -> Result<Option<BTreeMap<String, Oid>>, PackError> {
        let Some(root) = self.folder(folder)? else {
            return Ok(None);
        };
        let mut files = BTreeMap::new();
        for name in names {
            let path: Vec<&str> = name.split('/').collect();
            if let Some(blob) = self.blob_at(root, &path, &mut HashMap::new())? {
                files.insert(name, blob);
            }
        }
        Ok(Some(files))
    }

    /// The files of `folder` (`None`: of the repository) at the head, by their paths in it, with their blob ids. Left out
    /// are symlinks, submodules, and paths that [`check_path`](crate::check_path) refuses.
    ///
    /// `Ok(None)`: there is no such folder. Only folders that `reach` takes are gone into.
    pub fn files(
        &self,
        folder: Option<&str>,
        reach: impl Fn(&[&str]) -> bool,
    ) -> Result<Option<BTreeMap<String, Oid>>, PackError> {
        let Some(root) = self.folder(folder)? else {
            return Ok(None);
        };
        let mut files = BTreeMap::new();
        let mut folders = vec![(String::new(), root)];
        // The limit is for the whole path, as the modules check it.
        let most = crate::MAX_PATH.saturating_sub(folder.map_or(0, |f| f.len() + 1));
        // One folder can be in many places, so a small answer can have any number of paths.
        let (mut seen, mut bytes) = (0, 0);
        while let Some((prefix, id)) = folders.pop() {
            for e in self.tree(id)? {
                let e = e?;
                seen += 1;
                bytes += prefix.len() + e.name.len();
                if seen > MAX_ENTRIES || bytes > MAX_PATHS {
                    return Err(PackError::TooLarge(
                        "200,000 files and folders, or 32 MiB of paths",
                    ));
                }
                let Ok(name) = std::str::from_utf8(e.name) else {
                    continue;
                };
                let path = format!("{prefix}{name}");
                if path.len() > most || crate::check_path(&path).is_err() || name.contains('/') {
                    continue;
                }
                match e.what {
                    What::File => {
                        files.insert(path, e.id);
                    }
                    What::Folder if reach(&path.split('/').collect::<Vec<_>>()) => {
                        folders.push((path + "/", e.id));
                    }
                    What::Folder | What::Other => {}
                }
            }
        }
        Ok(Some(files))
    }

    /// The blob id of the file `path` in the repository at the commit with the tree `root`. `seen` has the answers for
    /// trees that were looked at for this path, as most commits leave most folders as they are.
    fn blob_at(
        &self,
        root: Oid,
        path: &[&str],
        seen: &mut HashMap<(usize, Oid), Option<Oid>>,
    ) -> Result<Option<Oid>, PackError> {
        let mut at = root;
        for (i, name) in path.iter().enumerate() {
            let next = match seen.get(&(i, at)) {
                Some(next) => *next,
                None => {
                    let want = if i + 1 == path.len() {
                        What::File
                    } else {
                        What::Folder
                    };
                    let next = self.entry(at, name)?.filter(|e| e.what == want).map(|e| e.id);
                    seen.insert((i, at), next);
                    next
                }
            };
            match next {
                Some(next) => at = next,
                None => return Ok(None),
            }
        }
        Ok(Some(at))
    }

    /// When the file `path` in the repository changed, along the first parents: that is when the change came to the
    /// branch.
    pub fn changes(&self, path: &str, asked: &Asked) -> Result<Changes, PackError> {
        let path: Vec<&str> = path.split('/').collect();
        let mut seen = HashMap::new();
        let mut out = Changes::default();
        let mut id = self.head_id;
        let mut blob = self.blob_at(self.head.tree, &path, &mut seen)?;
        let mut commits = 0;
        loop {
            commits += 1;
            let at = Self::commit(&self.objects, id)?;
            if out.times.len() >= asked.most || (blob.is_some() && blob == asked.last) {
                return Ok(out);
            }
            if asked.since.is_some_and(|s| at.time < s) {
                out.before = out.times.is_empty().then_some(at.time);
                return Ok(out);
            }
            // Before the next question: a server names the last commit it gives as shallow, also one that is the first.
            let Some(parent) = at.parents.first().copied() else {
                if asked.first && blob.is_some() {
                    out.times.push(at.time);
                }
                return Ok(out);
            };
            // More than were asked for, if a server gives them, would only take memory.
            if self.shallow.contains(&id) || commits == MAX_COMMITS {
                out.cut = Some(at.time);
                return Ok(out);
            }
            let before = self.blob_at(Self::commit(&self.objects, parent)?.tree, &path, &mut seen)?;
            if before != blob {
                out.times.push(at.time);
            }
            (id, blob) = (parent, before);
        }
    }
}

#[cfg(test)]
mod tests;
