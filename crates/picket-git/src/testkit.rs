//! A fake repository that answers `ls-refs` and `fetch` with git's own objects, for tests.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::cast_possible_truncation,
    reason = "test code"
)]

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write as _;

use sha1::{Digest as _, Sha1};

/// A file: its mode and content.
pub type File = (&'static str, String);

#[derive(Clone)]
struct Object {
    /// The pack's number for the kind.
    kind: u8,
    data: Vec<u8>,
}

/// The objects of a repository.
#[derive(Clone, Default)]
pub struct Git {
    objects: BTreeMap<String, Object>,
    /// Commit → its parents and its tree.
    commits: BTreeMap<String, (Vec<String>, String)>,
    /// Requests with a `filter` aren't allowed: git ends without an answer.
    pub no_filter: bool,
    /// The pack ends early.
    pub cut_short: bool,
    /// The pack says that it has too many objects.
    pub too_large: bool,
    /// Each commit from now on has a folder `many` with a million files `0/0/0/0/0/0`, in a few objects.
    pub bloated: bool,
}

/// A time, as text, in seconds since 1970.
pub fn seconds(time: &str) -> i64 {
    time.parse::<jiff::Timestamp>().unwrap().as_second()
}

/// Plain files.
pub fn plain(list: &[(&str, &str)]) -> BTreeMap<String, File> {
    let file = |(path, body): &(&str, &str)| ((*path).to_owned(), ("100644", (*body).to_owned()));
    list.iter().map(file).collect()
}

/// One pkt-line.
pub fn pkt(line: &str) -> String {
    format!("{:04x}{line}", line.len() + 4)
}

/// The id of an object, whose `kind` is the number a pack has for it.
pub fn id_of(kind: u8, data: &[u8]) -> String {
    let name = ["commit", "tree", "blob"][usize::from(kind) - 1];
    let mut h = Sha1::new(); // NOSONAR: git's object id, not a security hash
    h.update(format!("{name} {}\0", data.len()));
    h.update(data);
    hex::encode(h.finalize())
}

/// A file's blob id.
pub fn blob_id(body: &str) -> String {
    id_of(3, body.as_bytes())
}

/// An entry of a pack without deltas.
pub fn entry(kind: u8, data: &[u8]) -> Vec<u8> {
    let (mut out, mut size) = (Vec::new(), data.len() >> 4);
    let mut byte = (kind << 4) | (data.len() & 15) as u8;
    while size > 0 {
        out.push(byte | 128);
        (byte, size) = ((size & 127) as u8, size >> 7);
    }
    out.push(byte);
    let mut z = flate2::write::ZlibEncoder::new(out, flate2::Compression::fast());
    z.write_all(data).unwrap();
    z.finish().unwrap()
}

/// A pack of `entries`, that says it has `count` of them.
pub fn pack(entries: &[Vec<u8>], count: u32) -> Vec<u8> {
    let mut out = b"PACK\0\0\0\x02".to_vec();
    out.extend(count.to_be_bytes());
    out.extend(entries.concat());
    let sum = Sha1::digest(&out); // NOSONAR: the pack format's checksum, not a security hash
    out.extend(sum);
    out
}

/// The answer to a `fetch` with `pack`, and with commits whose parents are left out.
pub fn answer(shallow: &[String], pack: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    if !shallow.is_empty() {
        out.extend(pkt("shallow-info\n").bytes());
        for id in shallow {
            out.extend(pkt(&format!("shallow {id}\n")).bytes());
        }
        out.extend(b"0001");
    }
    out.extend(pkt("packfile\n").bytes());
    out.extend(pkt("\x02Counting objects\n").bytes());
    for part in pack.chunks(1000) {
        out.extend(format!("{:04x}\x01", part.len() + 5).bytes());
        out.extend(part);
    }
    out.extend(b"0000");
    out
}

/// What a `fetch` request asks for.
pub struct Asked {
    pub want: String,
    pub depth: Option<usize>,
}

/// Reads a request's body. `None` if it is another command.
pub fn asked(body: &[u8]) -> Option<Asked> {
    let text = String::from_utf8_lossy(body);
    let after = |name: &str| {
        let rest = &text[text.find(name)? + name.len()..];
        rest.lines().next().map(str::to_owned)
    };
    text.contains("command=fetch\n").then(|| Asked {
        want: after("want ").unwrap(),
        depth: after("deepen ").map(|d| d.parse().unwrap()),
    })
}

impl Git {
    fn add(&mut self, kind: u8, data: Vec<u8>) -> String {
        let id = id_of(kind, &data);
        self.objects.insert(id.clone(), Object { kind, data });
        id
    }

    /// The folder with `files`, whose paths are in it. Returns its id.
    fn tree(&mut self, files: &BTreeMap<String, File>) -> String {
        let mut entries: BTreeMap<String, (&str, String)> = BTreeMap::new();
        let mut folders: BTreeMap<String, BTreeMap<String, File>> = BTreeMap::new();
        for (path, (mode, body)) in files {
            match path.split_once('/') {
                Some((folder, rest)) => {
                    let inside = folders.entry(folder.to_owned()).or_default();
                    inside.insert(rest.to_owned(), (mode, body.clone()));
                }
                None => {
                    let id = self.add(3, body.clone().into_bytes());
                    entries.insert(path.clone(), (mode, id));
                }
            }
        }
        for (name, files) in folders {
            let id = self.tree(&files);
            // Git sorts a folder as if its name ended in a slash.
            entries.insert(format!("{name}/"), ("40000", id));
        }
        let mut data = Vec::new();
        for (name, (mode, id)) in entries {
            data.extend(format!("{mode} {}\0", name.trim_end_matches('/')).bytes());
            data.extend(hex::decode(id).unwrap());
        }
        self.add(2, data)
    }

    /// Adds a commit with `files`, made `time` seconds after 1970. A parent can be one that this repository hasn't: then
    /// it is always left out. Returns its id.
    pub fn commit(
        &mut self,
        files: &BTreeMap<String, File>,
        parents: &[String],
        time: i64,
        text: &str,
    ) -> String {
        let mut tree = self.tree(files);
        if self.bloated {
            let mut many = self.add(3, b"x".to_vec());
            for depth in 0..6 {
                let mode = if depth == 0 { "100644" } else { "40000" };
                let id = hex::decode(&many).unwrap();
                let entries = (0..10).flat_map(|n| [format!("{mode} {n}\0").as_bytes(), &id].concat());
                let folder = entries.collect();
                many = self.add(2, folder);
            }
            let mut root = self.objects[&tree].data.clone();
            root.extend([b"40000 many\0", hex::decode(many).unwrap().as_slice()].concat());
            tree = self.add(2, root);
        }
        let mut data = format!("tree {tree}\n");
        for p in parents {
            data += &format!("parent {p}\n");
        }
        data += &format!(
            "author A <a@example.com> 1 +0000\ncommitter C <c@example.com> {time} +0100\n\n{text}\n"
        );
        let id = self.add(1, data.into_bytes());
        self.commits.insert(id.clone(), (parents.to_vec(), tree));
        id
    }

    /// A branch with `files` at its head, whose newest commits were made at `times` (newest first). Each of them changed every
    /// file. Under them is a first commit, unless the oldest of `times` is that itself (`root`). `text` tells heads with the
    /// same files and times apart. Returns the head's id.
    pub fn branch(
        &mut self,
        files: &BTreeMap<String, File>,
        times: &[i64],
        root: bool,
        text: &str,
    ) -> String {
        const QUARTER: i64 = 90 * 86_400;
        let mut times = times.to_vec();
        if !root {
            times.push(times.last().unwrap() - QUARTER);
        }
        let mut parents = Vec::new();
        for (i, time) in times.iter().enumerate().rev() {
            let mut files = files.clone();
            if i > 0 {
                for (_, body) in files.values_mut() {
                    *body = format!("old {i}\n");
                }
            }
            parents = vec![self.commit(&files, &parents, *time, text)];
        }
        parents.remove(0)
    }

    /// Everything under the folder `id` but files.
    fn folders(&self, id: &str, out: &mut BTreeSet<String>) {
        if !out.insert(id.to_owned()) {
            return;
        }
        let ids: Vec<&String> = self.objects.keys().collect();
        let data = &self.objects[id].data;
        for sub in ids.into_iter().filter(|i| self.objects[*i].kind == 2) {
            let raw = hex::decode(sub).unwrap();
            if data.windows(20).any(|w| w == raw) {
                self.folders(sub, out);
            }
        }
    }

    /// The answer to the `fetch` request `body`.
    pub fn fetch(&self, body: &[u8]) -> Vec<u8> {
        let Asked { want, depth } = asked(body).expect("a fetch request");
        if depth.is_some() && self.no_filter {
            return vec![];
        }
        if !self.objects.contains_key(&want) {
            return pkt(&format!("ERR upload-pack: not our ref {want}\n")).into_bytes();
        }
        let (mut ids, mut shallow) = (BTreeSet::new(), Vec::new());
        match depth {
            None => {
                ids.insert(want);
            }
            Some(depth) => {
                let mut at = vec![want];
                for n in 1..=depth {
                    let mut next = Vec::new();
                    for id in at {
                        let (parents, tree) = &self.commits[&id];
                        self.folders(tree, &mut ids);
                        if n == depth || parents.iter().any(|p| !self.commits.contains_key(p)) {
                            shallow.push(id.clone());
                        } else {
                            next.extend(parents.iter().cloned());
                        }
                        ids.insert(id);
                    }
                    at = next;
                }
            }
        }
        let entries: Vec<Vec<u8>> = ids
            .iter()
            .map(|id| entry(self.objects[id].kind, &self.objects[id].data))
            .collect();
        let count = if self.too_large && depth.is_some() {
            u32::MAX
        } else {
            entries.len() as u32
        };
        let mut out = answer(&shallow, &pack(&entries, count));
        if self.cut_short {
            out.truncate(out.len() - 30);
        }
        out
    }

    /// The answer to `ls-refs` for `head` as `HEAD` and each of `branches`.
    pub fn refs(head: &str, branches: &[&str]) -> String {
        let mut out = pkt(&format!("{head} HEAD symref-target:refs/heads/main\n"));
        for b in branches {
            out += &pkt(&format!("{head} refs/heads/{b}\n"));
        }
        out + "0000"
    }
}
