//! Unchecked cold lookups (core.md §6; bundles.md §6): a query whose cold check the edge
//! couldn't make (`cold_unchecked`: a page failed to read, or the cold part wasn't loaded) is
//! checked by core against the cold shards of the head the record's `versions` names for each
//! such bundle, both heads while a cold shard is mid-move (`[previous, new]`). Core reads the
//! shards from its blob store with picket-bundle's reader, exactly as the edge would have.
//!
//! The values checked: the query name, and, where the profile's response checks ran, the CNAME
//! and HTTPS/SVCB target names and the answer and hint addresses (from the referenced answer, else
//! `response`, else the preview; an address as the edge's cold stage reads it, its text as a
//! name), each only against the bundles whose cold stage the edge reached for it. Core finds those
//! by replaying the record's ladder for each value, at its published config and `versions`, as the
//! edge's filter ran it: an allow bundle that allows the value ends it with no cold stage; in each
//! block bundle in order, an exception (hot: only plain block keys go cold) passes the value to the
//! next bundle without its cold stage, a rewrite ends the ladder, and otherwise the bundle's cold
//! stage was reached (a block the edge didn't make, or a host-IP mapping, then ends it, but for a
//! block by cold keys alone while they move: the new head may have taken the key back). The
//! response checks ran on an allowed answer (after a block bundle's exception too) unless the
//! profile skips them after an allow at steps 1–2 (`skip_after_allow`, the record's `reason` or the
//! replay saying so) or the query was temporarily allowed (`all`), and on a step-5 block up to its deciding value. The
//! record's deciding bundle and everything after a decision weren't reached. Not replayed: a
//! temporary allow of a response-check name (core keeps no `subdomains` for them); such a name is
//! checked.
//!
//! A preview keeps less than the edge saw: it moves a step-5 block's deciding value to the front
//! of its list, and holds at most [`PREVIEW_MAX`] addresses and as many targets. The values before
//! that list keep their order (CNAME chain, addresses, targets), so a hit among them is a proven
//! miss. A hit on another value of the deciding list may have come after the decision, and a value
//! the preview left out may have been a hit: the check is then `unavailable`, and claims no miss,
//! unless the deciding value hits the same key as the first of the others that hits: that key is
//! missed in any order.
//!
//! The checks stop at the first key core can't read: it may have blocked first, so a later hit
//! proves no bundle or key, and the check is `unavailable`.
//!
//! A hit is a missed block: core counts it (`cold_missed_blocks{edge, bundle}`), sets the key's
//! `last_hit_at`, which promotes an auto key at the bundle's next build
//! (bundles.md §2 Tiering), and records `cold_check = missed` on the record. A name the edge refused
//! because it couldn't check it wasn't let through: a hit is `refused_listed`, counts no missed block,
//! and still sets `last_hit_at`.

use std::io::ErrorKind;
use std::path::Path;
use std::sync::{Arc, Mutex};

use picket_api::logs::{BundleVersion, ColdShardVersion, Decision, Versions};
use picket_bundle::hash::KeyHash;
use picket_bundle::head::{COLD_BF8, COLD_IDX, COLD_PAGES, Head, Manifest};
use picket_bundle::page::{PAGE_SIZE, PageError, PageReader};
use picket_bundle::reader::{ColdBaseBlobs, ColdProbe, ColdShard, LoadError};
use picket_bundle::shard_dir::ShardDir;
use picket_rules::{Flags, MatchResult, Outcome};
use picket_wire::log::PREVIEW_MAX;
use rusqlite::Connection;
use tokio::time::{Duration, Instant};

use super::attribution::{self, Env};
use super::record::{AnswerValues, Rec, ValueSource};
use super::replay::{self, BundleAt, CandKey, Candidates, ClientCtx, Lru, Value};

/// Cold shards kept loaded (each holds its filter, separator directory and overlay).
const SHARD_CACHE: usize = 16;
/// The bytes they may take together. A larger one is kept alone.
const SHARD_CACHE_BYTES: usize = 64 * 1024 * 1024;

/// Reads page-file pages from core's blob store.
struct BlobPages {
    data_dir: std::path::PathBuf,
}

impl PageReader for BlobPages {
    fn read_page(&self, file: &str, file_page: u64, buf: &mut [u8; PAGE_SIZE]) -> std::io::Result<()> {
        use std::os::unix::fs::FileExt;
        let path = crate::blobs::path(&self.data_dir, file)
            .map_err(|e| std::io::Error::new(ErrorKind::InvalidData, e))?;
        let f = std::fs::File::open(path)?;
        let off = file_page
            .checked_mul(PAGE_SIZE as u64)
            .ok_or_else(|| std::io::Error::other("page offset overflows"))?;
        f.read_exact_at(buf, off)
    }
}

/// A loaded cold shard's key: (bundle, head, shard).
type ShardKey = (String, String, u32);
const FAILURE_TTL: Duration = Duration::from_secs(30);

#[derive(Clone)]
enum CachedShard {
    Loaded(Arc<ColdShard>),
    Failed(Instant),
}

/// Loaded cold shards and recent failures share the same bounded cache.
#[derive(Default)]
pub struct ColdCache {
    shards: Mutex<Option<Lru<ShardKey, CachedShard>>>,
}

impl ColdCache {
    fn load(
        &self,
        key: ShardKey,
        read: impl FnOnce() -> Result<ColdShard, ShardFailure>,
    ) -> anyhow::Result<Option<Arc<ColdShard>>> {
        let cached = self
            .shards
            .lock()
            .ok()
            .and_then(|mut slot| slot.as_mut()?.get(&key));
        match cached {
            Some(CachedShard::Loaded(shard)) => return Ok(Some(shard)),
            Some(CachedShard::Failed(at)) if at.elapsed() < FAILURE_TTL => return Ok(None),
            _ => {}
        }
        let shard = match read() {
            Ok(shard) => Some(Arc::new(shard)),
            Err(ShardFailure::Unavailable) => None,
            Err(ShardFailure::Retry(error)) => return Err(error),
        };
        if let Ok(mut slot) = self.shards.lock() {
            let cache = slot.get_or_insert_with(|| Lru::new(SHARD_CACHE, SHARD_CACHE_BYTES));
            // A concurrent reader may have finished loading this immutable shard successfully.
            if let Some(CachedShard::Loaded(loaded)) = cache.get(&key) {
                return Ok(Some(loaded));
            }
            let value = match &shard {
                Some(shard) => CachedShard::Loaded(Arc::clone(shard)),
                None => CachedShard::Failed(Instant::now()),
            };
            cache.insert_any(key, value, shard.as_ref().map_or(0, |s| s.memory_usage()));
        }
        Ok(shard)
    }
}

enum ShardFailure {
    /// Missing from the catalog or structurally invalid at this content address.
    Unavailable,
    /// Reading the catalog or data failed. A later attempt may succeed.
    Retry(anyhow::Error),
}

impl ShardFailure {
    fn storage(error: anyhow::Error) -> Self {
        match error.downcast_ref::<std::io::Error>().map(std::io::Error::kind) {
            Some(ErrorKind::NotFound | ErrorKind::UnexpectedEof | ErrorKind::InvalidData) => {
                Self::Unavailable
            }
            _ => Self::Retry(error),
        }
    }

    fn page(error: PageError) -> Self {
        match error {
            PageError::Io(_) | PageError::OsIo(_) | PageError::AccessDenied => Self::Retry(error.into()),
            _ => Self::Unavailable,
        }
    }
}

/// Loads cold shard `n` of `head` with its delta chain. Storage failures can be retried on the next lookup.
fn load_shard(
    c: &Connection,
    data_dir: &Path,
    bundle: &str,
    head_id: &str,
    head: &Head,
    n: u32,
) -> Result<ColdShard, ShardFailure> {
    use ShardFailure::Unavailable;
    let read = |id: &str| {
        crate::blobs::read(c, data_dir, id)
            .map_err(ShardFailure::storage)?
            .ok_or(Unavailable)
    };
    let sref = head.cold_shard(n).ok_or(Unavailable)?;
    let manifest = read(&sref.base)?;
    let m = Manifest::from_bytes(&manifest).map_err(|_| Unavailable)?;
    let bf8 = read(&m.file(COLD_BF8).ok_or(Unavailable)?.blake3)?;
    let index = read(&m.file(COLD_IDX).ok_or(Unavailable)?.blake3)?;
    let pages = m.file(COLD_PAGES).ok_or(Unavailable)?;
    let reader = BlobPages {
        data_dir: data_dir.to_path_buf(),
    };
    let mut header = [0u8; PAGE_SIZE];
    reader
        .read_page(&pages.blake3, 0, &mut header)
        .map_err(|e| ShardFailure::storage(e.into()))?;
    let shard = ColdShard::load(
        bundle,
        Arc::from(head_id),
        head.hash_seed,
        sref.base_seq,
        ColdBaseBlobs {
            base_id: &sref.base,
            manifest: &manifest,
            bf8: &bf8,
            index,
        },
        &header,
    )
    .map_err(|_| Unavailable)?;
    let mut deltas = Vec::new();
    for d in &sref.deltas {
        deltas.push(read(&d.blake3)?);
    }
    if deltas.is_empty() {
        return Ok(shard);
    }
    let refs: Vec<_> = deltas
        .iter()
        .zip(&sref.deltas)
        .map(|(b, d)| picket_bundle::delta::DeltaInput::listed(b, d))
        .collect();
    shard.apply_deltas(&refs, &reader).map_err(|e| match e {
        LoadError::Page(error) => ShardFailure::page(error),
        _ => Unavailable,
    })
}

/// The result of one record's check.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ColdOutcome {
    /// `ok`, `missed` or `unavailable` (a head, blob or published config core no longer has, which
    /// may hide an earlier block, or a preview that doesn't tell whether the edge checked a value
    /// before it decided).
    pub result: String,
    /// Missed blocks: (bundle, reversed key). At most one: the first block the edge would have
    /// made, in its order (the query name, then the response checks' names), after which it
    /// would have checked nothing more.
    pub missed: Vec<(String, String)>,
}

/// Unchecked bundles one record is checked against (README §2 Bounded; a profile lists far
/// fewer block bundles).
const MAX_UNCHECKED: usize = 64;

/// One step of what the edge checked, in its order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step<T> {
    /// Checked here.
    Certain(T),
    /// Checked here, or not at all: the preview doesn't tell.
    Unsure(T),
    /// Values the capped preview left out may have been checked here.
    Omitted,
}

/// A checked value's labels, and the block bundles whose cold stage it reached.
type Reached = (Vec<Vec<u8>>, Vec<String>);

/// The values of a record's answer the edge checked, as indices into
/// [`AnswerValues::staged_with_qtype`], up to `stop` (the deciding value; all of them without one).
/// Only a preview (see the module docs) leaves steps other than [`Step::Certain`].
fn answer_steps(av: &AnswerValues, truncated: bool, stop: Option<usize>) -> Vec<Step<usize>> {
    let addrs = av.cname.len();
    let targets = addrs + av.addrs.len();
    let end = targets + av.targets.len();
    let preview = av.source == Some(ValueSource::Preview);
    let mut out = Vec::new();
    // The CNAME chain is whole and in order in a preview too.
    for (list, preview) in [
        (0..addrs, false),
        (addrs..targets, preview),
        (targets..end, preview),
    ] {
        let stop = stop.filter(|i| list.contains(i));
        let omitted = preview && truncated && list.len() >= PREVIEW_MAX;
        match stop {
            Some(stop) if preview => out.extend(list.filter(|i| *i != stop).map(Step::Unsure)),
            _ => out.extend((list.start..stop.unwrap_or(list.end)).map(Step::Certain)),
        }
        if omitted {
            out.push(Step::Omitted);
        }
        if let Some(stop) = stop {
            out.push(Step::Certain(stop));
            break;
        }
    }
    out
}

/// How a name's ladder ended (rules.md §5 steps 2–3, as the edge's filter runs them).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ladder {
    /// An allow bundle allowed it.
    Allowed,
    /// A block bundle decided (a block, rewrite or host-IP mapping), or the record's deciding
    /// bundle was reached.
    Ended,
    /// No step decided (a block bundle's exception decides nothing).
    Passed,
}

/// Replays the record's profile ladder (at its published config and `versions`) for one name, to
/// learn which block bundles' cold stage the edge reached for it (bundles.md §6: a cold lookup
/// runs only when the bundle's hot part found no rewrite, block or exception; a cold key is a
/// plain block, so a replayed exception or rewrite is a hot one).
struct Walk<'a> {
    env: &'a Env<'a>,
    cold: Access<'a>,
    versions: &'a Versions,
    client: ClientCtx,
    qtype: u16,
    vkey: String,
    profile: String,
    ladder: Vec<(u8, BundleAt)>,
}

impl Walk<'_> {
    /// Walks `v`'s ladder, checked with record type `vt`, pushing each block bundle whose cold
    /// stage it reached onto `reached`. `stop_at`: the bundle that decided the record for this
    /// name (its own stage isn't an unchecked cold lookup: the edge decided there, hot or from a
    /// cold part it read).
    fn walk(
        &self,
        vt: u16,
        v: &Value,
        stop_at: Option<&str>,
        reached: &mut Vec<String>,
    ) -> anyhow::Result<Ladder> {
        for (step, at) in &self.ladder {
            if *step == 3 && stop_at == Some(at.bundle.as_str()) {
                return Ok(Ladder::Ended);
            }
            let key = CandKey {
                versions: self.vkey.clone(),
                value: v.clone(),
                qtype: self.qtype,
                profile: self.profile.clone(),
                bundle: at.bundle.clone(),
                retained: at.retained,
            };
            let cands = replay::candidates(self.env.c, self.env.caches, at, key)?;
            let res = self.client.eval(&cands, v, vt);
            match (*step, &res.outcome) {
                (2, Outcome::Allow) => return Ok(Ladder::Allowed),
                (2, _) => {}
                (_, Outcome::Exception) => {}
                (_, Outcome::Rewrite(_)) => return Ok(Ladder::Ended),
                // Replay has both heads' rules, so mid-move a cold key's block may be one the new
                // head took back: the shards tell, and the ladder goes on without one.
                (_, Outcome::Block)
                    if at.cold_moving() && self.only_cold(at, v, vt, (cands.clone(), res.clone()))? =>
                {
                    reached.push(at.bundle.clone());
                }
                // The edge let the name through, so a replayed block is a cold key it couldn't
                // read; a host-IP mapping runs the cold stage too. Either ends the ladder.
                (_, Outcome::Block | Outcome::HostMapping(_)) => {
                    reached.push(at.bundle.clone());
                    return Ok(Ladder::Ended);
                }
                _ => reached.push(at.bundle.clone()),
            }
        }
        Ok(Ladder::Passed)
    }

    /// True when `replayed`, a block of `at`, comes from cold keys alone, as attribution tells it:
    /// nothing decides without them.
    fn only_cold(
        &self,
        at: &BundleAt,
        v: &Value,
        vt: u16,
        mut replayed: (Arc<Candidates>, MatchResult),
    ) -> anyhow::Result<bool> {
        let untold = attribution::edge_view_for_bundle(
            self.env,
            &self.cold,
            self.versions,
            at,
            v,
            &self.client,
            vt,
            &mut replayed,
        )?;
        Ok(untold.is_none() && replayed.1.outcome == Outcome::None)
    }
}

/// One cold probe's result.
pub(crate) enum Probe {
    /// The key (reversed form) is in the cold part.
    Hit(String),
    Miss,
    /// None of the heads named has a cold part (every key is hot).
    NoColdPart,
    /// A head, blob or shard core no longer has, or that fails its checks: the first match can't be
    /// told.
    Unavailable,
}

/// Where core reads cold parts from: its blob store and the loaded shards (attribution's edge
/// view, #187, reads them as this check does).
pub struct Access<'a> {
    pub data_dir: &'a Path,
    pub cache: &'a ColdCache,
}

/// A value's labels as the edge's cold stage probes them (most specific first): a name's own,
/// an address's Go text as a name (IPv4: its four octets; IPv6: one label).
pub(crate) fn value_labels(v: &Value) -> Vec<Vec<u8>> {
    match v {
        Value::Name(l) => l.clone(),
        Value::Ip(ip) => {
            let ip = picket_rules::ip::canonical_ip(*ip);
            let text = picket_rules::ip::go_ip_string(ip);
            if ip.is_ipv4() {
                text.split('.').map(|l| l.as_bytes().to_vec()).collect()
            } else {
                vec![text.into_bytes()]
            }
        }
    }
}

/// Probes `bundle`'s cold part at the head(s) `v` names (the record's `versions`, or one head)
/// for the suffixes of `labels` starting in `starts`, most specific first: [`Probe::Hit`] for the
/// first that is a cold key whose flags apply there (`start..start + 1` probes one key). Mid-move
/// either head's value counts, also when the other can't be read.
pub(crate) fn probe_suffixes(
    env: &Env<'_>,
    access: &Access<'_>,
    bundle: &str,
    v: &BundleVersion,
    labels: &[Vec<u8>],
    starts: std::ops::Range<usize>,
) -> anyhow::Result<Probe> {
    let reader = BlobPages {
        data_dir: access.data_dir.to_path_buf(),
    };
    probe(
        env,
        access.data_dir,
        access.cache,
        &reader,
        bundle,
        v,
        labels,
        starts,
        true,
    )
}

/// Probes `bundle`'s cold shards at the head(s) the record's `versions` names for `labels`, in the
/// order of the edge's `Bundle::lookup_cold`: the most specific matching key whose flags apply
/// (`B_EXACT` at the name, `B_SUBS` above it), among the suffixes starting in `starts`. Mid-move the
/// new head's value of a key hides the previous one's, so a shard that can't be read leaves the key
/// untold, unless `any_head`: then a value of either head counts.
#[expect(
    clippy::too_many_arguments,
    reason = "one probe's context: the replay environment, the shard sources and the name"
)]
fn probe(
    env: &Env<'_>,
    data_dir: &Path,
    cache: &ColdCache,
    reader: &BlobPages,
    bundle: &str,
    v: &BundleVersion,
    labels: &[Vec<u8>],
    starts: std::ops::Range<usize>,
    any_head: bool,
) -> anyhow::Result<Probe> {
    // The heads to read: per cold shard number, the head(s) its part came from. Mid-move the edge
    // takes the new one's value first.
    let named: Vec<(Option<u32>, Vec<&String>)> = match v {
        BundleVersion::Plain(h) => vec![(None, vec![h])],
        BundleVersion::Parts(p) if p.cold_shards.is_empty() => vec![(None, vec![&p.head])],
        BundleVersion::Parts(p) => p
            .cold_shards
            .iter()
            .take(replay::MAX_PARTS)
            .filter_map(|(n, h)| {
                let heads = match h {
                    ColdShardVersion::One(h) => vec![h],
                    ColdShardVersion::Moving([previous, new]) if any_head => vec![previous, new],
                    ColdShardVersion::Moving([previous, new]) => vec![new, previous],
                };
                Some((Some(n.parse().ok()?), heads))
            })
            .collect(),
    };
    let mut versions = Vec::with_capacity(named.len());
    for (only, shorts) in named {
        for short in shorts {
            versions.push((only, env.caches.version(env.c, bundle, short)?));
        }
    }
    // A head core no longer has may hold any key.
    if versions.iter().any(|(_, vi)| vi.is_err()) {
        return Ok(Probe::Unavailable);
    }
    let heads: Vec<(Option<u32>, &replay::VersionInfo, ShardDir)> = versions
        .iter()
        .filter_map(|(only, vi)| {
            let vi = vi.as_ref().as_ref().ok()?;
            Some((*only, vi, vi.head.cold_dir().ok()??))
        })
        .collect();
    // Most specific first; a suffix including a label with a `.` byte matches no key.
    let first_ok = labels
        .iter()
        .rposition(|l| l.contains(&b'.'))
        .map_or(0, |j| j + 1);
    for start in starts.start.max(first_ok)..starts.end.min(labels.len()) {
        let key: Vec<String> = labels[start..]
            .iter()
            .rev()
            .map(|l| String::from_utf8_lossy(&l.to_ascii_lowercase()).into_owned())
            .collect();
        let key = key.join(".");
        let mut unread = false;
        // The heads of one shard number are next to each other.
        for part in heads.chunk_by(|a, b| a.0 == b.0) {
            let shard_in = |vi: &replay::VersionInfo, dir: &ShardDir| {
                let h = KeyHash::of(vi.head.hash_seed, key.as_bytes());
                (h, dir.shard_of(h))
            };
            // The part holds the key if one of its heads has it in the shard recorded: mid-split,
            // the previous head has the key's hash range under another number.
            if !part
                .iter()
                .any(|(only, vi, dir)| only.is_none_or(|o| shard_in(vi, dir).1 == o))
            {
                continue;
            }
            for (_, vi, dir) in part {
                let (h, n) = shard_in(vi, dir);
                let ck = (bundle.to_string(), vi.head_id.clone(), n);
                let shard = cache.load(ck, || {
                    load_shard(env.c, data_dir, bundle, &vi.head_id, &vi.head, n)
                })?;
                let probe = shard.map(|s| s.probe(key.as_bytes(), h, reader));
                match probe {
                    None => unread = true,
                    Some(ColdProbe::Miss) => {}
                    Some(ColdProbe::Failed(error)) => match ShardFailure::page(error) {
                        ShardFailure::Retry(error) => return Err(error),
                        ShardFailure::Unavailable => unread = true,
                    },
                    Some(ColdProbe::Hit(value)) => {
                        let flags = value.flags();
                        let applies = if start == 0 {
                            flags.intersects(Flags::B_EXACT)
                        } else {
                            flags.intersects(Flags::B_SUBS)
                        };
                        if applies {
                            return Ok(Probe::Hit(key));
                        }
                        if !any_head {
                            break;
                        }
                    }
                }
                if unread && !any_head {
                    return Ok(Probe::Unavailable);
                }
            }
        }
        // This key may have matched, so a hit on a less specific one wouldn't be the first.
        if unread {
            return Ok(Probe::Unavailable);
        }
    }
    Ok(if heads.is_empty() {
        Probe::NoColdPart
    } else {
        Probe::Miss
    })
}

/// Checks one record's unchecked cold lookups (see the module docs).
pub fn check(
    env: &Env<'_>,
    data_dir: &Path,
    cache: &ColdCache,
    r: &Rec,
) -> anyhow::Result<Option<ColdOutcome>> {
    if r.cold_unchecked.is_empty() {
        return Ok(None);
    }
    let unavailable = || {
        Ok(Some(ColdOutcome {
            result: "unavailable".into(),
            missed: Vec::new(),
        }))
    };
    let Some(versions) = replay::parse_versions(&r.versions_json) else {
        return unavailable();
    };
    // The ladder is replayed from the record's published config; without it (or with a bundle
    // version gone) core can't tell which names reached a cold stage, so it claims no miss.
    let Some(cfg) = env.caches.config(env.c, &r.edge, &versions.config)? else {
        return unavailable();
    };
    let profile_id = r.profile.clone().unwrap_or_default();
    let Some(profile) = cfg.profiles.get(&profile_id) else {
        return unavailable();
    };
    let ladder = attribution::ladder(env, &cfg, &profile_id, &versions)?;
    if ladder.iter().any(|(_, b)| b.unavailable().is_some()) {
        return unavailable();
    }
    let unchecked: Vec<&String> = r.cold_unchecked.iter().take(MAX_UNCHECKED).collect();
    // A bundle the record names as unchecked but its profile's block list (in that config)
    // doesn't hold has no place in the ladder: it is checked for each name that passed it.
    let outside: Vec<String> = unchecked
        .iter()
        .filter(|b| !profile.block.iter().any(|x| x == **b))
        .map(|b| (*b).clone())
        .collect();
    // Who the client was decides `$client` rules: without it no ladder is told.
    let client = ClientCtx::of(r);
    if !client.identity_known {
        return unavailable();
    }
    let walk = Walk {
        env,
        cold: Access { data_dir, cache },
        versions: &versions,
        client,
        qtype: r.qtype_num(),
        vkey: if r.versions_blake3.is_empty() {
            blake3::hash(r.versions_json.as_bytes()).to_hex().to_string()
        } else {
            r.versions_blake3.clone()
        },
        profile: profile_id.clone(),
        ladder,
    };
    let reason = r.reason.as_ref();
    let step = r.step();
    let decision = r.decision();
    let deciding_bundle = reason.and_then(|x| x.bundle.as_deref());
    // The values in the edge's order.
    let mut checked: Vec<Step<Reached>> = Vec::new();
    let with_outside = |mut reached: Vec<String>, l: Ladder| {
        if l == Ladder::Passed {
            reached.extend(outside.iter().cloned());
        }
        reached
    };
    // The query name: no ladder for a forwarded or temporarily allowed query (steps 0–1); a
    // block or rewrite at step 3 stopped at its bundle.
    let mut q_ladder = Ladder::Passed;
    if let Some(q) = r.qname_value()
        && let Value::Name(labels) = &q
        && step >= 2
    {
        let stop = match decision {
            Some(Decision::Block | Decision::Rewrite) if step == 3 => deciding_bundle,
            _ => None,
        };
        let mut reached = Vec::new();
        q_ladder = walk.walk(walk.qtype, &q, stop, &mut reached)?;
        checked.push(Step::Certain((labels.clone(), with_outside(reached, q_ladder))));
    }
    // The response checks: run on an allowed answer, unless the profile skips them after an allow
    // at steps 1–2 (`skip_after_allow`), or on every answer but a temporary allow's (`all`); a
    // step-5 block ran them up to its deciding value.
    let allowed = step == 2 || q_ladder == Ladder::Allowed;
    let checks = match decision {
        Some(Decision::Block) => step == 5,
        Some(Decision::Allow) if step >= 2 => profile.response_checks.apply(allowed),
        _ => false,
    };
    if checks {
        let av = r.answer_values();
        // A step-5 block stopped at its deciding value: values after it weren't checked.
        // It can be there at an earlier stage too (a CNAME chain name that is also an HTTPS/SVCB
        // target), which passed: the logged stage tells which one decided.
        let order = av.staged_with_qtype(walk.qtype);
        let stop_index = reason.filter(|_| step == 5).and_then(|x| {
            let logged = x.value.as_deref()?;
            order
                .iter()
                .position(|(s, v, _)| *s == x.stage && v.is_logged_as(logged))
        });
        let reached = |i: usize| -> anyhow::Result<Reached> {
            let (_, v, vt) = &order[i];
            let stop = (stop_index == Some(i)).then_some(deciding_bundle).flatten();
            let mut reached = Vec::new();
            let l = walk.walk(*vt, v, stop, &mut reached)?;
            Ok((value_labels(v), with_outside(reached, l)))
        };
        for step in answer_steps(&av, r.truncated, stop_index) {
            checked.push(match step {
                Step::Certain(i) => Step::Certain(reached(i)?),
                Step::Unsure(i) => Step::Unsure(reached(i)?),
                Step::Omitted => Step::Omitted,
            });
        }
    }
    let mut out = ColdOutcome {
        result: "ok".into(),
        missed: Vec::new(),
    };
    let reader = BlobPages {
        data_dir: data_dir.to_path_buf(),
    };
    // The first hit of a value that may have been checked. Only the deciding value can have come
    // before it: a preview keeps the order of the others and leaves out the last ones.
    let mut possible: Option<(String, String)> = None;
    'checked: for step in &checked {
        let (labels, reached) = match step {
            Step::Unsure(_) | Step::Omitted if possible.is_some() => continue,
            Step::Certain(x) | Step::Unsure(x) => x,
            // A value left out may have been a hit, and then nothing later was checked.
            Step::Omitted => {
                out.result = "unavailable".into();
                break;
            }
        };
        // Each bundle's cold part, then that of a version it keeps for its blocks.
        let parts = reached
            .iter()
            .filter(|b| unchecked.contains(b))
            .filter_map(|b| Some((b, versions.bundles.get(b)?)))
            .flat_map(|(b, v)| {
                let kept = match v {
                    BundleVersion::Parts(p) if p.previous_blocks => p.previous.as_deref(),
                    _ => None,
                };
                std::iter::once((b, v)).chain(kept.map(|k| (b, k)))
            });
        for (bundle, v) in parts {
            let probe = probe(
                env,
                data_dir,
                cache,
                &reader,
                bundle,
                v,
                labels,
                0..labels.len(),
                false,
            )?;
            match (probe, step) {
                (Probe::Hit(key), Step::Unsure(_)) => {
                    out.result = "unavailable".into();
                    possible = Some((bundle.clone(), key));
                    continue 'checked;
                }
                (Probe::Hit(key), _) => {
                    let hit = (bundle.clone(), key);
                    if possible.is_none_or(|p| p == hit) {
                        out.missed.push(hit);
                    }
                    break 'checked;
                }
                // It may have been a hit, and then nothing later was checked.
                (Probe::Unavailable, _) => {
                    out.result = "unavailable".into();
                    break 'checked;
                }
                (Probe::Miss | Probe::NoColdPart, _) => {}
            }
        }
    }
    let listed = !out.missed.is_empty();
    if decision == Some(Decision::Servfail) {
        // Refused, so nothing was let through. It may have been for an alias or an address, which
        // the record doesn't have.
        out.result = if listed { "refused_listed" } else { "unavailable" }.into();
    } else if listed {
        out.result = "missed".into();
    }
    Ok(Some(out))
}

#[cfg(test)]
mod cache_tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn failed_shard_loads_retry_after_a_bounded_delay() {
        let cache = ColdCache::default();
        let key = ("bundle".to_owned(), "head".to_owned(), 1);
        assert!(
            cache
                .load(key.clone(), || Err(ShardFailure::Unavailable))
                .unwrap()
                .is_none()
        );
        tokio::time::advance(FAILURE_TTL - Duration::from_millis(1)).await;
        assert!(
            cache
                .load(key.clone(), || panic!("failure should be cached"))
                .unwrap()
                .is_none()
        );
        tokio::time::advance(Duration::from_millis(1)).await;
        let mut retried = false;
        assert!(
            cache
                .load(key, || {
                    retried = true;
                    Err(ShardFailure::Unavailable)
                })
                .unwrap()
                .is_none()
        );
        assert!(retried);
    }
}
