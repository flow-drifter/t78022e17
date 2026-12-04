//! A bundle's compiled key set in key-set files (decision 0003, The key set; decision 0060 §8):
//! what a record of a key file and of an address-run file says, the view of one bundle's files
//! (newest wins over a base and its deltas), the registry of views, the control row in
//! `core.db` (`bundle_store`), and start-up.
//!
//! | File | Records |
//! |---|---|
//! | `bundles/<dir>/<seq>-b.kv` | a base: every key of the head as of one build |
//! | `bundles/<dir>/<seq>-d.kv` | a delta: the keys one build changed, a tombstone for each it removed |
//! | `bundles/<dir>/<seq>-i.kv` | the address runs, every address shard's, written whole when one changes |
//!
//! A key record's value is a head varint, the compiled value, then what the head's bits say
//! follows: the tier as text when it is none of the three known ones, and the rank time as
//! microseconds (zigzag) or, when the text does not read back from them, as text. Bits the
//! format does not know yet must be zero. The key's shard is not stored: it follows from the
//! key's hash and the part's shard directory, which the control row holds, so a split or a
//! merge of shards rewrites no file. An address run's key is its shard's name, a zero byte and
//! its first address (16 bytes, big-endian); its value is its last address and its value.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering as Atomic};
use std::sync::{Arc, Mutex, MutexGuard, RwLock};

use anyhow::{Context, anyhow};
use picket_bundle::Value;
use picket_bundle::hash::{KeyHash, bundle_hash_seed};
use picket_bundle::ips::{IpShardId, Run};
use picket_bundle::shard_dir::{ShardDir, ShardEntry};
use picket_rules::compile::Part;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};

use super::codec::{Reader, put_bytes, put_var, unzigzag, zigzag};
use super::fs::FsRef;
use super::kv::{KvCursor, KvExpect, KvFile, KvKind, KvMeta};
use super::{Result, StoreError, corrupt};

/// The rich bit of a compiled value (`picket_bundle::Value`).
pub const RICH: u64 = 256;

// --- records -----------------------------------------------------------------------------------

const H_COLD: u64 = 1;
const H_TIER_SHIFT: u32 = 1;
const H_TIER_MASK: u64 = 3 << H_TIER_SHIFT;
const H_TIER_TEXT: u64 = 1 << 3;
const H_RANK: u64 = 1 << 4;
const H_RANK_TEXT: u64 = 1 << 5;
const H_KNOWN: u64 = (1 << 6) - 1;
const TIERS: [&str; 3] = ["hot", "cold", "auto"];

/// A key's compiled state as a key file holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyRec {
    pub part: Part,
    pub value: u64,
    pub tier: Option<String>,
    pub rank_at: Option<String>,
}

/// The microseconds of a rank time whose text they give back exactly.
fn rank_micros(s: &str) -> Option<i64> {
    let ts = picket_api::time::parse(s).ok()?;
    let us = ts.as_microsecond();
    let back = jiff::Timestamp::from_microsecond(us).ok()?;
    (picket_api::time::format_micros(&back) == s).then_some(us)
}

fn rank_text(us: i64) -> Result<String> {
    match jiff::Timestamp::from_microsecond(us) {
        Ok(ts) => Ok(picket_api::time::format_micros(&ts)),
        Err(_) => corrupt("rank time out of range"),
    }
}

/// Appends the value of a key record.
pub fn encode_rec(r: &KeyRec, out: &mut Vec<u8>) {
    let mut head = 0u64;
    if r.part == Part::Cold {
        head |= H_COLD;
    }
    let code = r.tier.as_deref().and_then(|t| TIERS.iter().position(|k| *k == t));
    match (&r.tier, code) {
        (None, _) => {}
        (Some(_), Some(i)) => head |= (i as u64 + 1) << H_TIER_SHIFT,
        (Some(_), None) => head |= H_TIER_TEXT,
    }
    let micros = r.rank_at.as_deref().map(|s| (s, rank_micros(s)));
    match micros {
        None => {}
        Some((_, Some(_))) => head |= H_RANK,
        Some((_, None)) => head |= H_RANK | H_RANK_TEXT,
    }
    put_var(out, head);
    put_var(out, r.value);
    if let (Some(t), None) = (&r.tier, code) {
        put_bytes(out, t.as_bytes());
    }
    match micros {
        Some((_, Some(us))) => put_var(out, zigzag(us)),
        Some((s, None)) => put_bytes(out, s.as_bytes()),
        None => {}
    }
}

fn text(b: &[u8]) -> Result<String> {
    match std::str::from_utf8(b) {
        Ok(s) => Ok(s.to_string()),
        Err(_) => corrupt("key record text is not UTF-8"),
    }
}

/// Reads the value of a key record.
pub fn decode_rec(b: &[u8]) -> Result<KeyRec> {
    let mut r = Reader::new(b);
    let head = r.var()?;
    if head & !H_KNOWN != 0 {
        return corrupt("key record has bits this format does not know");
    }
    let value = r.var()?;
    let code = (head & H_TIER_MASK) >> H_TIER_SHIFT;
    let tier = if head & H_TIER_TEXT != 0 {
        if code != 0 {
            return corrupt("key record names its tier twice");
        }
        Some(text(r.len_bytes()?)?)
    } else {
        match code {
            0 => None,
            c => TIERS
                .get(usize::try_from(c - 1).unwrap_or(usize::MAX))
                .map(|t| (*t).to_string()),
        }
    };
    let rank_at = match (head & H_RANK != 0, head & H_RANK_TEXT != 0) {
        (false, false) => None,
        (false, true) => return corrupt("key record has a rank form without a rank"),
        (true, false) => Some(rank_text(unzigzag(r.var()?))?),
        (true, true) => Some(text(r.len_bytes()?)?),
    };
    if !r.is_empty() {
        return corrupt("key record has trailing bytes");
    }
    Ok(KeyRec {
        part: if head & H_COLD != 0 { Part::Cold } else { Part::Hot },
        value,
        tier,
        rank_at,
    })
}

/// The key of an address run: its shard's name, a zero byte, its first address.
pub fn run_key(shard: &str, first: u128) -> Vec<u8> {
    let mut k = Vec::with_capacity(shard.len() + 17);
    k.extend_from_slice(shard.as_bytes());
    k.push(0);
    k.extend_from_slice(&first.to_be_bytes());
    k
}

/// The value of an address run: its last address and its value.
pub fn run_value(last: u128, value: u64, out: &mut Vec<u8>) {
    out.extend_from_slice(&last.to_be_bytes());
    put_var(out, value);
}

/// An address run's shard and run, from its record.
pub fn decode_run(key: &[u8], value: &[u8]) -> Result<(IpShardId, Run)> {
    let Some(at) = key.iter().position(|b| *b == 0) else {
        return corrupt("address run key without its shard");
    };
    let (name, first) = (&key[..at], &key[at + 1..]);
    let shard = std::str::from_utf8(name)
        .ok()
        .and_then(|s| s.parse::<IpShardId>().ok());
    let (Some(shard), Ok(first)) = (shard, <[u8; 16]>::try_from(first)) else {
        return corrupt("address run key does not decode");
    };
    let mut r = Reader::new(value);
    let last: [u8; 16] = r.array()?;
    let v = r.var()?;
    if !r.is_empty() {
        return corrupt("address run has trailing bytes");
    }
    Ok((
        shard,
        Run {
            first: u128::from_be_bytes(first),
            last: u128::from_be_bytes(last),
            value: Value::from_stored(v),
        },
    ))
}

// --- control row -------------------------------------------------------------------------------

/// One file of a key set, as `bundle_store.files_json` lists it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileRow {
    pub file: String,
    pub kind: String,
    pub bytes: u64,
    pub records: u64,
    pub blake3: String,
    /// When the scrub last read the file whole (seconds); `None`: not since it was written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checked_at: Option<i64>,
}

impl FileRow {
    pub fn of(file: String, m: &KvMeta) -> FileRow {
        FileRow {
            file,
            kind: m.kind.as_str().to_string(),
            bytes: m.bytes,
            records: m.records,
            blake3: hex::encode(m.blake3),
            checked_at: None,
        }
    }

    pub fn kind(&self) -> Option<KvKind> {
        KvKind::parse(&self.kind)
    }

    pub fn hash(&self) -> Vec<u8> {
        hex::decode(&self.blake3).unwrap_or_default()
    }
}

/// The shard directories of an edge bundle's head: a key's shard follows from them.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Dirs {
    pub hot: Vec<ShardEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cold: Option<Vec<ShardEntry>>,
}

/// Counts kept beside the files, exact after every commit, so that the reads that need them
/// walk nothing.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counts {
    pub hot: u64,
    pub cold: u64,
    /// Per value with the rich bit: the keys that have it.
    #[serde(default)]
    pub rich: BTreeMap<u64, u64>,
    /// The values with the rich bit among the address runs, each once per shard.
    #[serde(default)]
    pub ip_rich: Vec<(String, u64)>,
}

impl Counts {
    /// Counts a key in, or (`sign` false) out.
    pub fn count(&mut self, part: Part, value: u64, sign: bool) {
        let n = match part {
            Part::Hot => &mut self.hot,
            Part::Cold => &mut self.cold,
        };
        *n = if sign {
            n.saturating_add(1)
        } else {
            n.saturating_sub(1)
        };
        if value & RICH != 0 {
            let e = self.rich.entry(value).or_insert(0);
            *e = if sign {
                e.saturating_add(1)
            } else {
                e.saturating_sub(1)
            };
            if *e == 0 {
                self.rich.remove(&value);
            }
        }
    }
}

/// A bundle's `bundle_store` row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoreRow {
    pub bundle: String,
    pub dir: u64,
    /// The key files, the base first, then the deltas oldest first; the address-run file last.
    pub files: Vec<FileRow>,
    pub dirs: Option<Dirs>,
    pub counts: Counts,
    pub damaged: Option<String>,
}

fn int(v: u64) -> anyhow::Result<i64> {
    i64::try_from(v).map_err(|_| anyhow!("number {v} does not fit a store row"))
}

fn read_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<RawRow> {
    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?))
}

type RawRow = (String, i64, String, Option<String>, String, Option<String>);

fn parse_row((bundle, dir, files, dirs, counts, damaged): RawRow) -> anyhow::Result<StoreRow> {
    Ok(StoreRow {
        dir: u64::try_from(dir).map_err(|_| anyhow!("negative key-set directory"))?,
        files: serde_json::from_str(&files).with_context(|| format!("bundle {bundle}: key-set files"))?,
        dirs: dirs
            .map(|d| serde_json::from_str(&d))
            .transpose()
            .with_context(|| format!("bundle {bundle}: key-set shard directories"))?,
        counts: serde_json::from_str(&counts).with_context(|| format!("bundle {bundle}: key-set counts"))?,
        damaged,
        bundle,
    })
}

const COLUMNS: &str = "bundle_id, dir, files_json, dirs_json, counts_json, damaged";

/// The key-set row of `bundle`.
pub fn row(c: &Connection, bundle: &str) -> anyhow::Result<Option<StoreRow>> {
    c.query_row(
        &format!("SELECT {COLUMNS} FROM bundle_store WHERE bundle_id = ?1"),
        [bundle],
        read_row,
    )
    .optional()?
    .map(parse_row)
    .transpose()
}

/// Every key-set row.
pub fn rows(c: &Connection) -> anyhow::Result<Vec<StoreRow>> {
    let mut st = c.prepare(&format!("SELECT {COLUMNS} FROM bundle_store ORDER BY bundle_id"))?;
    let raw: Vec<RawRow> = st.query_map([], read_row)?.collect::<rusqlite::Result<_>>()?;
    raw.into_iter().map(parse_row).collect()
}

/// Writes a key-set row (a commit of a build).
pub fn put_row(c: &Connection, r: &StoreRow) -> anyhow::Result<()> {
    c.execute(
        "INSERT INTO bundle_store(bundle_id, dir, files_json, dirs_json, counts_json, damaged)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT(bundle_id) DO UPDATE SET dir = excluded.dir, files_json = excluded.files_json,
           dirs_json = excluded.dirs_json, counts_json = excluded.counts_json, damaged = excluded.damaged",
        params![
            r.bundle,
            int(r.dir)?,
            serde_json::to_string(&r.files)?,
            r.dirs.as_ref().map(serde_json::to_string).transpose()?,
            serde_json::to_string(&r.counts)?,
            r.damaged,
        ],
    )?;
    Ok(())
}

/// A retired bundle's row goes.
pub fn delete_row(c: &Connection, bundle: &str) -> anyhow::Result<()> {
    c.execute("DELETE FROM bundle_store WHERE bundle_id = ?1", [bundle])?;
    Ok(())
}

/// Marks a bundle's key set damaged (its next build is a full one), or clears the mark.
pub fn set_damaged(c: &Connection, bundle: &str, why: Option<&str>) -> anyhow::Result<()> {
    c.execute(
        "UPDATE bundle_store SET damaged = ?2 WHERE bundle_id = ?1",
        params![bundle, why],
    )?;
    Ok(())
}

/// The key-set file the scrub reads next: of a set not damaged (by its row, or by `skip`, the
/// sets marked in memory, whose row may not say so yet), not read whole since `before`
/// (seconds), the one read longest ago.
pub fn scrub_next(
    c: &Connection,
    before: i64,
    skip: &[String],
) -> anyhow::Result<Option<(String, u64, FileRow)>> {
    let mut best: Option<(String, u64, FileRow)> = None;
    for r in rows(c)? {
        if r.damaged.is_some() || skip.contains(&r.bundle) {
            continue;
        }
        for f in r.files {
            let at = f.checked_at.unwrap_or(0);
            if at < before && best.as_ref().is_none_or(|b| b.2.checked_at.unwrap_or(0) > at) {
                best = Some((r.bundle.clone(), r.dir, f));
            }
        }
    }
    Ok(best)
}

/// Records that the scrub read `file` of `bundle`'s key set whole at `at`.
pub fn scrubbed(c: &Connection, bundle: &str, file: &str, at: i64) -> anyhow::Result<()> {
    let Some(mut r) = row(c, bundle)? else {
        return Ok(());
    };
    for f in &mut r.files {
        if f.file == file {
            f.checked_at = Some(at);
        }
    }
    c.execute(
        "UPDATE bundle_store SET files_json = ?2 WHERE bundle_id = ?1",
        params![bundle, serde_json::to_string(&r.files)?],
    )?;
    Ok(())
}

// --- view --------------------------------------------------------------------------------------

/// One bundle's key set as readers see it: immutable, swapped whole by a publication.
#[derive(Debug)]
pub struct KeySetView {
    pub bundle: String,
    pub dir: Option<u64>,
    /// The key files: the base first, then the deltas oldest first.
    pub keys: Vec<Arc<KvFile>>,
    pub runs: Option<Arc<KvFile>>,
    pub dirs: Option<Dirs>,
    pub counts: Counts,
    hot_dir: Option<ShardDir>,
    cold_dir: Option<ShardDir>,
    seed: u64,
    passes: Arc<AtomicU64>,
}

impl KeySetView {
    /// A view of the files of `row`, opened.
    pub fn new(
        bundle: &str,
        dir: Option<u64>,
        keys: Vec<Arc<KvFile>>,
        runs: Option<Arc<KvFile>>,
        dirs: Option<Dirs>,
        counts: Counts,
        passes: Arc<AtomicU64>,
    ) -> Result<KeySetView> {
        let make = |e: &[ShardEntry]| {
            ShardDir::new(e.to_vec())
                .map_err(|e| StoreError::Corrupt(format!("key-set shard directory: {e}")))
        };
        let hot_dir = dirs.as_ref().map(|d| make(&d.hot)).transpose()?;
        let cold_dir = dirs
            .as_ref()
            .and_then(|d| d.cold.as_deref())
            .map(make)
            .transpose()?;
        Ok(KeySetView {
            bundle: bundle.to_string(),
            dir,
            keys,
            runs,
            dirs,
            counts,
            hot_dir,
            cold_dir,
            seed: bundle_hash_seed(bundle),
            passes,
        })
    }

    /// A key set without files.
    pub fn empty(bundle: &str, passes: Arc<AtomicU64>) -> KeySetView {
        KeySetView {
            bundle: bundle.to_string(),
            dir: None,
            keys: Vec::new(),
            runs: None,
            dirs: None,
            counts: Counts::default(),
            hot_dir: None,
            cold_dir: None,
            seed: bundle_hash_seed(bundle),
            passes,
        }
    }

    /// The bundle's hash seed.
    pub fn seed(&self) -> u64 {
        self.seed
    }

    /// The key's hash.
    pub fn hash(&self, key: &[u8]) -> KeyHash {
        KeyHash::of(self.seed, key)
    }

    /// The shard of a key with `hash` in `part` (0 without a directory: not an edge bundle).
    pub fn shard_of(&self, part: Part, hash: KeyHash) -> u32 {
        let dir = match part {
            Part::Hot => self.hot_dir.as_ref(),
            Part::Cold => self.cold_dir.as_ref(),
        };
        dir.map_or(0, |d| d.shard_of(hash))
    }

    /// Every file of the view.
    pub fn files(&self) -> impl Iterator<Item = &Arc<KvFile>> {
        self.keys.iter().chain(self.runs.iter())
    }

    /// The bytes of the view's files.
    pub fn bytes(&self) -> u64 {
        self.files().map(|f| f.meta().bytes).sum()
    }

    /// A key's record; `None` for a key the head doesn't have.
    pub fn get(&self, key: &str) -> Result<Option<KeyRec>> {
        for f in self.keys.iter().rev() {
            match f.get(key.as_bytes())? {
                Some(Some(v)) => return decode_rec(&v).map(Some),
                Some(None) => return Ok(None),
                None => {}
            }
        }
        Ok(None)
    }

    /// The keys from `from` on, newest record first per key, without tombstones. A walk from
    /// the start counts as a pass over the head ([`KeyRegistry::passes`]). Its files are first
    /// read by its first [`KeyWalk::pull`].
    pub fn walk(&self, from: &str) -> Result<KeyWalk> {
        if from.is_empty() {
            self.passes.fetch_add(1, Atomic::Relaxed);
        }
        Ok(KeyWalk {
            curs: self.keys.iter().map(KvFile::cursor).collect(),
            from: Some(from.as_bytes().to_vec()),
            failed: None,
        })
    }

    /// The runs of one address shard, sorted.
    pub fn runs_of(&self, shard: IpShardId) -> Result<Vec<Run>> {
        let Some(f) = &self.runs else {
            return Ok(Vec::new());
        };
        let name = shard.to_string();
        let prefix = run_key(&name, 0);
        let prefix = &prefix[..name.len() + 1];
        let mut c = f.cursor();
        let mut out = Vec::new();
        let mut at = c.seek(prefix)?;
        while at {
            let Some(k) = c.key() else { break };
            if !k.starts_with(prefix) {
                break;
            }
            let (_, run) = decode_run(k, c.value().unwrap_or(&[]))?;
            out.push(run);
            at = c.advance()?;
        }
        Ok(out)
    }

    /// Every address run, by shard name and then first address.
    pub fn all_runs(&self) -> Result<RunWalk> {
        let mut c = self.runs.as_ref().map(|f| f.cursor());
        if let Some(c) = c.as_mut() {
            c.advance()?;
        }
        Ok(RunWalk { c })
    }
}

/// A walk over a view's keys: [`KeySetView::walk`].
pub struct KeyWalk {
    /// Oldest file first: on a tie the last one wins.
    curs: Vec<KvCursor>,
    /// Where the walk starts, until its first pull positions the cursors.
    from: Option<Vec<u8>>,
    /// The file whose read failed a pull.
    failed: Option<PathBuf>,
}

impl KeyWalk {
    /// The file whose read made a [`Self::pull`] fail (a commit's merge tells the head's
    /// damage from its own new file's).
    pub fn failed_in(&self) -> Option<&Path> {
        self.failed.as_deref()
    }

    /// The next key and its record.
    pub fn pull(&mut self) -> Result<Option<(String, KeyRec)>> {
        let r = self.next();
        if let Err((i, _)) = &r {
            self.failed = self.curs.get(*i).map(|c| c.path().to_path_buf());
        }
        r.map_err(|(_, e)| e)
    }

    /// [`Self::pull`], an error with the index of the cursor whose file it is in.
    fn next(&mut self) -> std::result::Result<Option<(String, KeyRec)>, (usize, StoreError)> {
        if let Some(from) = self.from.take() {
            for (i, c) in self.curs.iter_mut().enumerate() {
                let r = if from.is_empty() {
                    c.advance()
                } else {
                    c.seek(&from)
                };
                r.map_err(|e| (i, e))?;
            }
        }
        loop {
            let mut min: Option<(usize, &[u8])> = None;
            for (i, c) in self.curs.iter().enumerate() {
                if let Some(k) = c.key()
                    && min.is_none_or(|(_, m)| k <= m)
                {
                    min = Some((i, k));
                }
            }
            let Some((win, key)) = min else {
                return Ok(None);
            };
            let key = key.to_vec();
            let value = self.curs[win].value().map(<[u8]>::to_vec);
            for (i, c) in self.curs.iter_mut().enumerate() {
                if c.key() == Some(&key[..]) {
                    c.advance().map_err(|e| (i, e))?;
                }
            }
            if let Some(v) = value {
                let Ok(key) = String::from_utf8(key) else {
                    return Err((win, StoreError::Corrupt("key-set key is not UTF-8".into())));
                };
                let rec = decode_rec(&v).map_err(|e| (win, e))?;
                return Ok(Some((key, rec)));
            }
        }
    }
}

/// A walk over a view's address runs: [`KeySetView::all_runs`].
pub struct RunWalk {
    c: Option<KvCursor>,
}

impl RunWalk {
    /// The next run and its shard.
    pub fn pull(&mut self) -> Result<Option<(IpShardId, Run)>> {
        let Some(c) = self.c.as_mut() else {
            return Ok(None);
        };
        let Some(k) = c.key() else {
            return Ok(None);
        };
        let run = decode_run(k, c.value().unwrap_or(&[]))?;
        c.advance()?;
        Ok(Some(run))
    }
}

// --- registry ----------------------------------------------------------------------------------

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

type OnDamage = Arc<dyn Fn(&str, &str) + Send + Sync>;

struct RegInner {
    fs: FsRef,
    root: PathBuf,
    views: RwLock<HashMap<String, Arc<KeySetView>>>,
    damaged: Mutex<BTreeMap<String, String>>,
    on_damage: Mutex<Option<OnDamage>>,
    passes: Arc<AtomicU64>,
}

/// The views of every bundle's key set, swapped by the publications that change them.
#[derive(Clone)]
pub struct KeyRegistry {
    inner: Arc<RegInner>,
}

impl std::fmt::Debug for KeyRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyRegistry")
            .field("root", &self.inner.root)
            .finish_non_exhaustive()
    }
}

impl KeyRegistry {
    /// The registry of the key sets under `root/bundles` (temporary files under
    /// `root/staging`).
    pub fn new(fs: FsRef, root: &Path) -> KeyRegistry {
        KeyRegistry {
            inner: Arc::new(RegInner {
                fs,
                root: root.to_path_buf(),
                views: RwLock::new(HashMap::new()),
                damaged: Mutex::new(BTreeMap::new()),
                on_damage: Mutex::new(None),
                passes: Arc::new(AtomicU64::new(0)),
            }),
        }
    }

    pub fn fs(&self) -> &FsRef {
        &self.inner.fs
    }

    pub fn staging(&self) -> PathBuf {
        self.inner.root.join("staging")
    }

    pub fn bundles_root(&self) -> PathBuf {
        self.inner.root.join("bundles")
    }

    pub fn bundle_dir(&self, dir: u64) -> PathBuf {
        self.bundles_root().join(dir.to_string())
    }

    /// Passes over a head's keys since the start (tests: a routine build makes few).
    pub fn passes(&self) -> u64 {
        self.inner.passes.load(Atomic::Relaxed)
    }

    /// Called with the bundle and why, each time a key set is first marked damaged.
    pub fn on_damage(&self, f: impl Fn(&str, &str) + Send + Sync + 'static) {
        *lock(&self.inner.on_damage) = Some(Arc::new(f));
    }

    /// Opens file `f` of key-set directory `dir`, checked against its row.
    pub fn open(&self, dir: u64, f: &FileRow) -> Result<Arc<KvFile>> {
        let Some(kind) = f.kind() else {
            return corrupt(format!("{}: kind {} unknown", f.file, f.kind));
        };
        let hash = f.hash();
        KvFile::open(
            &self.inner.fs,
            &self.bundle_dir(dir).join(&f.file),
            Some(KvExpect {
                kind,
                bytes: f.bytes,
                records: f.records,
                blake3: &hash,
            }),
        )
    }

    /// The view of a row's files, each opened (or taken from `known` when it is there).
    pub fn view_of(&self, row: &StoreRow, known: &[Arc<KvFile>]) -> Result<KeySetView> {
        let mut keys = Vec::new();
        let mut runs = None;
        for f in &row.files {
            let path = self.bundle_dir(row.dir).join(&f.file);
            let file = match known.iter().find(|k| k.path() == path) {
                Some(k) => k.clone(),
                None => self.open(row.dir, f)?,
            };
            match file.meta().kind {
                KvKind::Runs => runs = Some(file),
                KvKind::Base | KvKind::Delta => keys.push(file),
            }
        }
        KeySetView::new(
            &row.bundle,
            Some(row.dir),
            keys,
            runs,
            row.dirs.clone(),
            row.counts.clone(),
            self.inner.passes.clone(),
        )
    }

    /// A view of `files` (key files, oldest first) alone: what a merge walks.
    pub fn view_of_files(&self, bundle: &str, files: Vec<Arc<KvFile>>) -> Result<KeySetView> {
        KeySetView::new(
            bundle,
            None,
            files,
            None,
            None,
            Counts::default(),
            self.inner.passes.clone(),
        )
    }

    /// A view of opened files, not installed: a commit's, until its transaction committed.
    pub fn assemble(
        &self,
        bundle: &str,
        dir: Option<u64>,
        keys: Vec<Arc<KvFile>>,
        runs: Option<Arc<KvFile>>,
        dirs: Option<Dirs>,
        counts: Counts,
    ) -> Result<KeySetView> {
        KeySetView::new(bundle, dir, keys, runs, dirs, counts, self.inner.passes.clone())
    }

    /// The current view of `bundle`'s key set (one without files when it has none).
    pub fn view(&self, bundle: &str) -> Arc<KeySetView> {
        let views = self
            .inner
            .views
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match views.get(bundle) {
            Some(v) => v.clone(),
            None => Arc::new(KeySetView::empty(bundle, self.inner.passes.clone())),
        }
    }

    /// Every installed view.
    pub fn views(&self) -> Vec<Arc<KeySetView>> {
        self.inner
            .views
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .cloned()
            .collect()
    }

    /// Makes `view` the bundle's; the files of the view before it that it no longer holds go
    /// with their last reader.
    pub fn install(&self, view: KeySetView) -> Arc<KeySetView> {
        let view = Arc::new(view);
        let old = self
            .inner
            .views
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(view.bundle.clone(), view.clone());
        if let Some(old) = old {
            for f in old.files() {
                if !view.files().any(|n| Arc::ptr_eq(n, f)) {
                    f.doom();
                }
            }
        }
        view
    }

    /// A retired bundle's view goes; its files with their last reader, its directory with the
    /// last of them.
    pub fn remove(&self, bundle: &str) -> Option<Arc<KeySetView>> {
        let old = self
            .inner
            .views
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(bundle);
        if let Some(old) = &old {
            for f in old.files() {
                f.doom_with_dir();
            }
        }
        lock(&self.inner.damaged).remove(bundle);
        old
    }

    /// Every view goes (a config restore deleted every row): the files with their last reader,
    /// the directories once empty; the damage marks with them.
    pub fn forget_all(&self) {
        let views: Vec<Arc<KeySetView>> = self
            .inner
            .views
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .drain()
            .map(|(_, v)| v)
            .collect();
        for v in views {
            for f in v.files() {
                f.doom_with_dir();
            }
            if let Some(dir) = v.dir {
                drop(v);
                #[expect(clippy::let_underscore_must_use, reason = "best-effort filesystem cleanup")]
                let _ = self.inner.fs.remove_dir(&self.bundle_dir(dir));
            }
        }
        lock(&self.inner.damaged).clear();
    }

    /// Marks a bundle's key set damaged: its next build is a full one. True when the mark is
    /// new (the first damage found since the set was last whole).
    pub fn mark_damaged(&self, bundle: &str, why: &str) -> bool {
        // The first reason stays, as in the row.
        let first = match lock(&self.inner.damaged).entry(bundle.to_string()) {
            std::collections::btree_map::Entry::Vacant(e) => {
                e.insert(why.to_string());
                true
            }
            std::collections::btree_map::Entry::Occupied(_) => false,
        };
        if first {
            let hook = lock(&self.inner.on_damage).clone();
            if let Some(f) = hook {
                f(bundle, why);
            }
        }
        first
    }

    /// A read of `file` failed with damage: the bundle is marked when the file is still one of
    /// its current view (a replaced file's loss is nobody's). True when it was. The damaged
    /// files stay the view until the full build, so a read meets the damage again: only the
    /// first is logged.
    pub fn found_damage_in(&self, bundle: &str, file: &Path, e: &StoreError) -> bool {
        if !e.is_damage() {
            return false;
        }
        let current = self.view(bundle).files().any(|f| f.path() == file);
        if current {
            let why = format!(
                "{}: {e}",
                file.file_name().map(|n| n.to_string_lossy()).unwrap_or_default()
            );
            if self.mark_damaged(bundle, &why) {
                tracing::error!(bundle, why = %why, "a bundle's key set is damaged; it builds in full");
            }
        }
        current
    }

    /// A damage found by a read of the bundle's current view, whichever file it was in (logged
    /// once, as [`Self::found_damage_in`]).
    pub fn found_damage(&self, bundle: &str, e: &StoreError) {
        if e.is_damage() {
            let why = e.to_string();
            if self.mark_damaged(bundle, &why) {
                tracing::error!(bundle, why = %why, "a bundle's key set is damaged; it builds in full");
            }
        }
    }

    pub fn is_damaged(&self, bundle: &str) -> bool {
        lock(&self.inner.damaged).contains_key(bundle)
    }

    /// Why the bundle's key set is damaged.
    pub fn damage(&self, bundle: &str) -> Option<String> {
        lock(&self.inner.damaged).get(bundle).cloned()
    }

    /// A full build replaced the damaged key set.
    pub fn clear_damaged(&self, bundle: &str) {
        lock(&self.inner.damaged).remove(bundle);
    }

    /// The damaged key sets and why.
    pub fn damaged(&self) -> Vec<(String, String)> {
        lock(&self.inner.damaged)
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }
}

/// A key set that could not be loaded whole at start-up.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Damage {
    pub bundle: String,
    pub why: String,
}

/// Start-up (decision 0003): the view of every bundle's key set from its row, and no file under
/// `bundles/` that no row names. A key set with a file whose content is lost (missing, of
/// another length, not loading, unreadable, or of another format) is installed without files,
/// marked damaged in its row and in the registry, and returned: its next build is a full one.
/// It never fails the start, nor keeps another bundle's key set from loading. Only a failure
/// that says nothing about a file (no handle, no memory, no permission) fails the start.
pub fn load(reg: &KeyRegistry, c: &Connection) -> anyhow::Result<Vec<Damage>> {
    let fs = reg.fs();
    let root = reg.bundles_root();
    fs.create_dir_all(&root)?;
    fs.create_dir_all(&reg.staging())?;
    if let Some(data) = root.parent() {
        fs.sync_dir(data)?;
    }
    let mut damaged = Vec::new();
    let mut named: Vec<(u64, Vec<String>)> = Vec::new();
    for row in rows(c)? {
        let mut why = row.damaged.clone();
        let mut view = None;
        if why.is_none() {
            match reg.view_of(&row, &[]) {
                Ok(v) => view = Some(v),
                Err(StoreError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
                    why = Some("a file is missing".to_string());
                }
                Err(e) if e.is_damage() || matches!(e, StoreError::Unsupported(_)) => {
                    why = Some(e.to_string());
                }
                Err(e) => return Err(e).with_context(|| format!("key set of bundle {}", row.bundle)),
            }
        }
        named.push((row.dir, row.files.iter().map(|f| f.file.clone()).collect()));
        match (view, why) {
            (Some(v), _) => {
                reg.install(v);
            }
            (None, why) => {
                let why = why.unwrap_or_default();
                if row.damaged.is_none() {
                    set_damaged(c, &row.bundle, Some(&why))?;
                }
                reg.mark_damaged(&row.bundle, &why);
                damaged.push(Damage {
                    bundle: row.bundle.clone(),
                    why,
                });
            }
        }
    }
    let left = |path: &Path, e: std::io::Error| {
        tracing::warn!(path = %path.display(), error = %e, "cannot remove what no key set names");
    };
    let unsynced = |path: &Path, e: std::io::Error| {
        tracing::warn!(path = %path.display(), error = %e, "cannot make the key sets' sweep durable; the next start sweeps again");
    };
    for name in fs.list(&root)? {
        let dir_path = root.join(&name);
        let keep = name
            .parse::<u64>()
            .ok()
            .and_then(|d| named.iter().find(|(dir, _)| *dir == d));
        for file in fs.list(&dir_path).unwrap_or_default() {
            if keep.is_none_or(|(_, files)| !files.contains(&file)) {
                let path = dir_path.join(&file);
                if let Err(e) = fs.unlink(&path) {
                    left(&path, e);
                }
            }
        }
        // A sync that fails leaves the sweep's removals to the next start, which sweeps again:
        // it does not fail this one (a start never fails over a key set).
        if keep.is_some() {
            if let Err(e) = fs.sync_dir(&dir_path) {
                unsynced(&dir_path, e);
            }
        } else if fs.remove_dir(&dir_path).is_err()
            && let Err(e) = fs.unlink(&dir_path)
        {
            left(&dir_path, e);
        }
    }
    if let Err(e) = fs.sync_dir(&root) {
        unsynced(&root, e);
    }
    Ok(damaged)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::super::control::tests::db;
    use super::super::kv::KvWriter;
    use super::super::segment::tests::mem;
    use super::*;

    fn rec(part: Part, value: u64, tier: Option<&str>, rank: Option<&str>) -> KeyRec {
        KeyRec {
            part,
            value,
            tier: tier.map(str::to_string),
            rank_at: rank.map(str::to_string),
        }
    }

    #[test]
    fn a_key_record_reads_back_whatever_its_tier_and_rank() {
        for r in [
            rec(Part::Hot, 0, None, None),
            rec(Part::Cold, 1 << 40 | 256, Some("cold"), None),
            rec(Part::Hot, 5, Some("auto"), Some("2026-11-20T10:00:00.123456Z")),
            rec(Part::Cold, 7, Some("lukewarm"), Some("not a time")),
            rec(Part::Hot, 7, Some("hot"), Some("2026-11-20T10:00:00Z")),
            rec(Part::Hot, u64::MAX, None, Some("1969-12-31T23:59:59.999999Z")),
        ] {
            let mut b = Vec::new();
            encode_rec(&r, &mut b);
            assert_eq!(decode_rec(&b).unwrap(), r);
        }
        // A rank time that reads back is a number, not text.
        let mut b = Vec::new();
        encode_rec(
            &rec(Part::Hot, 1, None, Some("2026-11-20T10:00:00.123456Z")),
            &mut b,
        );
        assert!(b.len() < 12, "{b:?}");
        // Bits the format does not know are damage.
        let mut b = Vec::new();
        put_var(&mut b, 1 << 6);
        put_var(&mut b, 0);
        assert!(decode_rec(&b).unwrap_err().is_corrupt());
    }

    #[test]
    fn an_address_run_reads_back() {
        let shard: IpShardId = "v4/10".parse().unwrap();
        let k = run_key(&shard.to_string(), 0x0a00_0000);
        let mut v = Vec::new();
        run_value(0x0a00_00ff, 9 | 256, &mut v);
        let (s, r) = decode_run(&k, &v).unwrap();
        assert_eq!(s, shard);
        assert_eq!((r.first, r.last, r.value.0), (0x0a00_0000, 0x0a00_00ff, 9 | 256));
        assert!(decode_run(b"v4/10", &v).is_err());
    }

    fn write_keys(fs: &FsRef, path: &str, kind: KvKind, recs: &[(&str, Option<KeyRec>)]) -> KvMeta {
        let mut w = KvWriter::create(fs, Path::new(path), Path::new("/d/staging"), kind).unwrap();
        for (k, r) in recs {
            let v = r.as_ref().map(|r| {
                let mut b = Vec::new();
                encode_rec(r, &mut b);
                b
            });
            w.add(k.as_bytes(), v.as_deref()).unwrap();
        }
        w.finish().unwrap()
    }

    #[test]
    fn the_newest_record_of_a_key_wins_and_a_tombstone_hides_it() {
        let (fs, _m) = mem();
        let h = |v| Some(rec(Part::Hot, v, None, None));
        write_keys(
            &fs,
            "/d/staging/b.kv",
            KvKind::Base,
            &[("a", h(1)), ("b", h(2)), ("c", h(3))],
        );
        write_keys(
            &fs,
            "/d/staging/d1.kv",
            KvKind::Delta,
            &[("b", None), ("d", h(4))],
        );
        write_keys(
            &fs,
            "/d/staging/d2.kv",
            KvKind::Delta,
            &[("a", h(10)), ("b", h(20))],
        );
        let open = |p: &str| KvFile::open(&fs, Path::new(p), None).unwrap();
        let passes = Arc::new(AtomicU64::new(0));
        let view = KeySetView::new(
            "x",
            None,
            vec![open("/d/staging/b.kv"), open("/d/staging/d1.kv")],
            None,
            None,
            Counts::default(),
            passes.clone(),
        )
        .unwrap();
        assert_eq!(view.get("b").unwrap(), None);
        assert_eq!(view.get("d").unwrap().unwrap().value, 4);
        let mut w = view.walk("").unwrap();
        let mut got = Vec::new();
        while let Some((k, r)) = w.pull().unwrap() {
            got.push((k, r.value));
        }
        assert_eq!(got, vec![("a".into(), 1), ("c".into(), 3), ("d".into(), 4)]);
        assert_eq!(passes.load(Atomic::Relaxed), 1);
        let view = KeySetView::new(
            "x",
            None,
            vec![
                open("/d/staging/b.kv"),
                open("/d/staging/d1.kv"),
                open("/d/staging/d2.kv"),
            ],
            None,
            None,
            Counts::default(),
            passes.clone(),
        )
        .unwrap();
        let mut w = view.walk("b").unwrap();
        let mut got = Vec::new();
        while let Some((k, r)) = w.pull().unwrap() {
            got.push((k, r.value));
        }
        assert_eq!(got, vec![("b".into(), 20), ("c".into(), 3), ("d".into(), 4)]);
        assert_eq!(passes.load(Atomic::Relaxed), 1, "a walk from a key is no pass");
    }

    fn placed_row(reg: &KeyRegistry, bundle: &str, dir: u64) -> StoreRow {
        let fs = reg.fs().clone();
        let d = format!("/d/bundles/{dir}");
        fs.create_dir_all(Path::new(&d)).unwrap();
        let m = write_keys(
            &fs,
            &format!("{d}/1-b.kv"),
            KvKind::Base,
            &[("a", Some(rec(Part::Hot, 1, None, None)))],
        );
        StoreRow {
            bundle: bundle.into(),
            dir,
            files: vec![FileRow::of("1-b.kv".into(), &m)],
            dirs: None,
            counts: Counts {
                hot: 1,
                ..Counts::default()
            },
            damaged: None,
        }
    }

    #[test]
    fn start_up_loads_every_key_set_and_marks_the_damaged_ones() {
        let (fs, m) = mem();
        let reg = KeyRegistry::new(fs.clone(), Path::new("/d"));
        let c = db();
        let ok = placed_row(&reg, "ok", 1);
        put_row(&c, &ok).unwrap();
        let missing = placed_row(&reg, "missing", 2);
        put_row(&c, &missing).unwrap();
        fs.unlink(Path::new("/d/bundles/2/1-b.kv")).unwrap();
        let short = placed_row(&reg, "short", 3);
        put_row(&c, &short).unwrap();
        let p = Path::new("/d/bundles/3/1-b.kv");
        let bytes = m.read(p).unwrap();
        m.overwrite(p, &bytes[..bytes.len() - 1]);
        let swapped = placed_row(&reg, "swapped", 4);
        let mut row = swapped.clone();
        row.files[0].blake3 = hex::encode([7u8; 32]);
        put_row(&c, &row).unwrap();
        // Left by an interrupted publication, and by a retired bundle.
        m.overwrite(Path::new("/d/bundles/1/9-d.kv"), b"x");
        m.overwrite(Path::new("/d/bundles/77/1-b.kv"), b"x");

        let seen = Arc::new(Mutex::new(Vec::new()));
        let s2 = seen.clone();
        reg.on_damage(move |b, _| lock(&s2).push(b.to_string()));
        let damaged = load(&reg, &c).unwrap();
        let names: Vec<&str> = damaged.iter().map(|d| d.bundle.as_str()).collect();
        assert_eq!(names, vec!["missing", "short", "swapped"]);
        assert_eq!(*lock(&seen), vec!["missing", "short", "swapped"]);
        assert_eq!(reg.view("ok").get("a").unwrap().unwrap().value, 1);
        assert!(reg.view("short").keys.is_empty());
        assert!(reg.is_damaged("short") && !reg.is_damaged("ok"));
        assert!(row_damaged(&c, "short"));
        assert!(m.read(Path::new("/d/bundles/1/9-d.kv")).is_none());
        assert!(m.read(Path::new("/d/bundles/77/1-b.kv")).is_none());
        assert!(m.read(Path::new("/d/bundles/1/1-b.kv")).is_some());
    }

    fn row_damaged(c: &Connection, bundle: &str) -> bool {
        row(c, bundle).unwrap().unwrap().damaged.is_some()
    }

    #[test]
    fn a_replaced_view_dooms_only_the_files_it_drops() {
        let (fs, m) = mem();
        let reg = KeyRegistry::new(fs.clone(), Path::new("/d"));
        let row = placed_row(&reg, "b", 1);
        let first = reg.install(reg.view_of(&row, &[]).unwrap());
        // The same file again (a commit that only changed the runs): it stays.
        reg.install(reg.view_of(&row, &first.keys).unwrap());
        drop(first);
        assert!(m.read(Path::new("/d/bundles/1/1-b.kv")).is_some());
        reg.remove("b");
        assert!(m.read(Path::new("/d/bundles/1/1-b.kv")).is_none());
        use super::super::fs::Fs;
        assert!(
            !m.list(Path::new("/d/bundles"))
                .unwrap()
                .contains(&"1".to_string()),
            "nor its directory"
        );
    }

    /// Merge B review: damage a read or the scrub finds marks the bundle only in a file of its
    /// current view (a file a commit replaced is nobody's loss), a failure of the moment marks
    /// nothing, and a second finding keeps the first mark (only the first is logged).
    #[test]
    fn only_damage_in_the_current_view_marks_the_bundle() {
        let (fs, _m) = mem();
        let reg = KeyRegistry::new(fs.clone(), Path::new("/d"));
        let old = reg.install(reg.view_of(&placed_row(&reg, "b", 1), &[]).unwrap());
        reg.install(reg.view_of(&placed_row(&reg, "b", 2), &[]).unwrap());
        let damage = StoreError::Corrupt("a test's damage".into());
        let moment = StoreError::Io(std::io::Error::other("busy"));
        assert!(!reg.found_damage_in("b", old.keys[0].path(), &damage));
        assert!(!reg.is_damaged("b"), "a replaced file's damage");
        let now = reg.view("b").keys[0].path().to_path_buf();
        assert!(!reg.found_damage_in("b", &now, &moment));
        reg.found_damage("b", &moment);
        assert!(!reg.is_damaged("b"), "a failure of the moment");
        assert!(reg.found_damage_in("b", &now, &damage));
        assert_eq!(
            reg.damage("b").as_deref(),
            Some("1-b.kv: damaged store file: a test's damage")
        );
        assert!(!reg.mark_damaged("b", "again"), "already marked");
        assert_eq!(
            reg.damage("b").as_deref(),
            Some("1-b.kv: damaged store file: a test's damage")
        );
    }
}
