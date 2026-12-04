//! Lookup verdict sets (providers.md §4 "Verdict cache", edge.md §10, core.md §7).
//!
//! A verdict set is core's read-only copy of one lookup provider's verdicts for one cache
//! generation. The head names the base pages, their separator directory, and the delta chain.
//! Both base records and delta operations use full log-text names.
//!
//! **Record value** (format 1, little-endian): version `u8` (1), verdict `u8` (1 block, 2 clean,
//! 3 unknown), `obtained_at` `i64` (µs since the Unix epoch), presence flags `u8` (bit 0 score,
//! bit 1 reason), then the score (`f32`) and the reason (`u16` length + UTF-8, at most
//! [`MAX_REASON`] bytes) when present. Decoding refuses anything else.
//!
//! On the edge: the overlay in RAM, then one page read (open, `pread`, close, in a blocking
//! thread). A page failing its checksum is a miss ([`VerdictSet::lookup`] returns the error so the
//! edge refetches the file and logs `page_file_refetched`).

use std::collections::HashMap;

use std::sync::Arc;

use picket_api::time::Timestamp;
use serde::{Deserialize, Serialize};

use crate::FORMAT;
use crate::bytes::{ByteReader, is_object_id};
use crate::checksum::SetChecksum;
use crate::delta::{self, DeltaError, DeltaInput};
mod codec;
use crate::hash::{KeyHash, verdict_hash_seed};
use crate::head::{DeltaRef, FileRef, HeadError, MAX_CHAIN, MAX_HEAD_BYTES, verify_blob};
use crate::overlay::{Entry, HashOverlay, MAX_OVERLAY_ENTRIES, OverlayError, OverlayValue};
use crate::page::{self, PAGE_SIZE, PageError, PageFileKind, PageReader, PageWriteError};
use crate::writer::Blob;

/// Maximum UTF-8 bytes in a log-text name at ingest.
pub const MAX_NAME: usize = 1100;

/// Whether a log-text name can be stored as a verdict key.
pub fn valid_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= MAX_NAME
}

/// The longest stored reason.
pub const MAX_REASON: usize = 512;

/// A verdict.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VerdictKind {
    Block,
    Clean,
    Unknown,
}

/// One cached verdict.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct VerdictRecord {
    pub verdict: VerdictKind,
    /// When the provider answered, stored at microsecond precision.
    #[serde(with = "picket_api::time::autosi")]
    pub obtained_at: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub score: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Why a record can't be encoded or decoded.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RecordError {
    #[error("verdict record is malformed")]
    Malformed,
    #[error("score isn't finite")]
    Score,
    #[error("reason is longer than {MAX_REASON} bytes")]
    Reason,
}

impl VerdictRecord {
    /// The record's value bytes (canonical, so checksums agree).
    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        let mut out = Vec::with_capacity(16);
        out.push(1u8);
        out.push(match self.verdict {
            VerdictKind::Block => 1,
            VerdictKind::Clean => 2,
            VerdictKind::Unknown => 3,
        });
        out.extend_from_slice(&self.obtained_at.as_microsecond().to_le_bytes());
        let mut flags = 0u8;
        if self.score.is_some() {
            flags |= 1;
        }
        if self.reason.is_some() {
            flags |= 2;
        }
        out.push(flags);
        if let Some(s) = self.score {
            if !s.is_finite() {
                return Err(RecordError::Score);
            }
            out.extend_from_slice(&s.to_le_bytes());
        }
        if let Some(r) = &self.reason {
            if r.len() > MAX_REASON {
                return Err(RecordError::Reason);
            }
            out.extend_from_slice(
                &u16::try_from(r.len())
                    .map_err(|_| RecordError::Reason)?
                    .to_le_bytes(),
            );
            out.extend_from_slice(r.as_bytes());
        }
        Ok(out)
    }

    /// Decodes a record's value bytes.
    pub fn decode(b: &[u8]) -> Result<VerdictRecord, RecordError> {
        let m = |_| RecordError::Malformed;
        let mut r = ByteReader::new(b);
        if r.u8().map_err(m)? != 1 {
            return Err(RecordError::Malformed);
        }
        let verdict = match r.u8().map_err(m)? {
            1 => VerdictKind::Block,
            2 => VerdictKind::Clean,
            3 => VerdictKind::Unknown,
            _ => return Err(RecordError::Malformed),
        };
        let us = i64::from_le_bytes(r.array().map_err(m)?);
        let obtained_at = Timestamp::from_microsecond(us).map_err(|_| RecordError::Malformed)?;
        let flags = r.u8().map_err(m)?;
        if flags & !3 != 0 {
            return Err(RecordError::Malformed);
        }
        let score = if flags & 1 != 0 {
            let s = f32::from_le_bytes(r.array().map_err(m)?);
            if !s.is_finite() {
                return Err(RecordError::Score);
            }
            Some(s)
        } else {
            None
        };
        let reason = if flags & 2 != 0 {
            let n = usize::from(r.u16().map_err(m)?);
            if n > MAX_REASON {
                return Err(RecordError::Reason);
            }
            Some(
                std::str::from_utf8(r.bytes(n).map_err(m)?)
                    .map_err(|_| RecordError::Malformed)?
                    .to_string(),
            )
        } else {
            None
        };
        if r.remaining() != 0 {
            return Err(RecordError::Malformed);
        }
        Ok(VerdictRecord {
            verdict,
            obtained_at,
            score,
            reason,
        })
    }
}

/// Verdict-set overlay slots: `None` empty, else the entry; a record's reason is its heap.
impl OverlayValue for VerdictRecord {
    type Slot = Option<Entry<VerdictRecord>>;
    fn empty() -> Self::Slot {
        None
    }
    fn is_empty(s: &Self::Slot) -> bool {
        s.is_none()
    }
    fn pack(e: Entry<VerdictRecord>) -> Self::Slot {
        Some(e)
    }
    fn unpack(s: &Self::Slot) -> Entry<&VerdictRecord> {
        match s {
            Some(Entry::Upsert(r)) => Entry::Upsert(r),
            _ => Entry::Tombstone,
        }
    }
    fn heap(s: &Self::Slot) -> usize {
        match s {
            Some(Entry::Upsert(r)) => r.reason.as_ref().map_or(0, String::capacity),
            _ => 0,
        }
    }
}

impl VerdictRecord {
    /// The record as its value bytes hold it: `obtained_at` in whole microseconds (edge.md §10's
    /// RAM-tier drop compares it with records from the base, which keep microseconds; review
    /// round 1, B12).
    pub fn canonical(&self) -> Result<VerdictRecord, RecordError> {
        VerdictRecord::decode(&self.encode()?)
    }
}

/// Files in a verdict base. The directory is resident and the pages stay on disk.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerdictManifest {
    pub base_pages: FileRef,
    pub base_idx: FileRef,
}

/// A verdict set's head.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerdictHead {
    /// The lookup provider's id.
    pub provider: String,
    pub format: u32,
    /// The provider's `cache_generation` (16 hex characters).
    pub generation: String,
    pub hash_seed: u64,
    /// The base page file's id.
    pub base: String,
    pub manifest: VerdictManifest,
    pub deltas: Vec<DeltaRef>,
    /// The current seq (additive).
    #[serde(default)]
    pub seq: u64,
    /// The set checksum after the chain, which binds the head to its base and deltas: the
    /// reader always checks it (an empty set's is zero).
    #[serde(default)]
    pub checksum: SetChecksum,
    #[serde(default)]
    pub issued_at: String,
}

impl VerdictHead {
    pub fn to_blob(&self) -> Blob {
        Blob::new(serde_json::to_vec(self).unwrap_or_default())
    }

    /// Parses and validates a verdict-set head.
    pub fn from_bytes(data: &[u8]) -> Result<VerdictHead, HeadError> {
        if data.len() > MAX_HEAD_BYTES {
            return Err(HeadError::TooLarge);
        }
        let h: VerdictHead = serde_json::from_slice(data)?;
        if h.format != FORMAT {
            return Err(HeadError::Format(h.format));
        }
        if h.provider.is_empty() || h.provider.len() > 255 || !is_object_id(&h.base) {
            return Err(HeadError::Invalid("provider or base".into()));
        }
        let pages = &h.manifest.base_pages;
        let index = &h.manifest.base_idx;
        let file_pages = pages.size.checked_div(PAGE_SIZE as u64).unwrap_or(0);
        let max_idx = file_pages
            .saturating_sub(1)
            .saturating_mul((MAX_NAME as u64).saturating_add(4));
        if pages.blake3 != h.base
            || !is_object_id(&index.blake3)
            || pages.size < PAGE_SIZE as u64
            || !pages.size.is_multiple_of(PAGE_SIZE as u64)
            || file_pages > 1_000_001
            || index.size > max_idx
        {
            return Err(HeadError::Invalid("invalid verdict manifest".into()));
        }
        if h.deltas.len() > MAX_CHAIN {
            return Err(HeadError::Invalid("delta chain too long".into()));
        }
        let mut prev = 0u64;
        for d in &h.deltas {
            if !d.is_valid() || d.seq <= prev {
                return Err(HeadError::Invalid(format!("bad delta {}", d.seq)));
            }
            prev = d.seq;
        }
        Ok(h)
    }
}

/// Identity and measured bounds of a codec 2 verdict delta.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerdictDeltaHeader {
    pub provider: String,
    pub generation: String,
    pub base: String,
    pub seq: u64,
    pub prev_checksum: SetChecksum,
    pub new_checksum: SetChecksum,
    pub created_at: String,
    pub raw: u64,
    pub ops: u32,
}

/// One verdict change: a name's record before and after.
#[derive(Clone, Debug, PartialEq)]
pub struct VerdictChange {
    pub name: String,
    pub old: Option<VerdictRecord>,
    pub new: Option<VerdictRecord>,
}

/// The hash of a name in a verdict set (`name` in log text form).
pub fn name_hash(hash_seed: u64, name: &str) -> KeyHash {
    KeyHash::of(hash_seed, name.as_bytes())
}

/// Why a verdict set can't be written.
#[derive(Debug, thiserror::Error)]
pub enum VerdictWriteError {
    #[error(transparent)]
    Record(#[from] RecordError),
    #[error(transparent)]
    Page(#[from] PageWriteError),
    #[error(transparent)]
    Delta(#[from] DeltaError),
}

/// A written verdict-set base and its checksum.
#[derive(Clone, Debug)]
pub struct VerdictBase {
    pub blob: Blob,
    pub index: Blob,
    pub checksum: SetChecksum,
}

impl VerdictBase {
    pub fn manifest(&self) -> VerdictManifest {
        VerdictManifest {
            base_pages: crate::writer::file_ref(&self.blob),
            base_idx: crate::writer::file_ref(&self.index),
        }
    }
}

/// Writes full log-text names in lexicographic order.
pub fn write_base(
    provider: &str,
    generation: &str,
    records: &[(String, VerdictRecord)],
) -> Result<VerdictBase, VerdictWriteError> {
    if records.len() > 1_000_000 {
        return Err(PageWriteError::Row.into());
    }
    let mut sorted: Vec<_> = records.iter().collect();
    sorted.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    let mut writer = page::front::Writer::verdict();
    let mut cs = SetChecksum::ZERO;
    for (name, record) in sorted {
        let value = record.encode()?;
        writer.insert_row(name.as_bytes(), &value)?;
        cs = cs.plus(SetChecksum::record_entry(name, &value));
    }
    let generation_id = crate::bytes::from_hex::<8>(generation).map_or(0, u64::from_be_bytes);
    let (pages, index, _) = writer.finish(cs.0, verdict_hash_seed(provider, generation), generation_id)?;
    Ok(VerdictBase {
        blob: Blob::new(pages),
        index: Blob::new(index),
        checksum: cs,
    })
}

/// Writes a verdict-set delta: upserts then deletes, each sorted by full name.
pub fn write_delta(
    provider: &str,
    generation: &str,
    base: &str,
    seq: u64,
    prev: SetChecksum,
    changes: &[VerdictChange],
    created_at: &str,
) -> Result<(Blob, VerdictDeltaHeader), VerdictWriteError> {
    let mut cs = prev;
    let mut ups: Vec<(&str, &VerdictRecord)> = Vec::new();
    let mut dels: Vec<&str> = Vec::new();
    for c in changes {
        if !valid_name(&c.name) {
            return Err(PageWriteError::Row.into());
        }
        if c.old == c.new {
            continue;
        }
        if let Some(o) = &c.old {
            cs = cs.minus(SetChecksum::record_entry(&c.name, &o.encode()?));
        }
        match &c.new {
            Some(n) => {
                cs = cs.plus(SetChecksum::record_entry(&c.name, &n.encode()?));
                ups.push((&c.name, n));
            }
            None => dels.push(&c.name),
        }
    }
    ups.sort_by_key(|(h, _)| *h);
    dels.sort();
    let count = ups.len().saturating_add(dels.len());
    if count > delta::MAX_OPS {
        return Err(DeltaError::TooManyOps.into());
    }
    let mut header = VerdictDeltaHeader {
        provider: provider.to_owned(),
        generation: generation.to_owned(),
        base: base.to_owned(),
        seq,
        prev_checksum: prev,
        new_checksum: cs,
        created_at: created_at.to_owned(),
        raw: 0,
        ops: u32::try_from(count).map_err(|_| DeltaError::TooManyOps)?,
    };
    let (blob, raw) = codec::write(&header, &ups, &dels)?;
    header.raw = raw;
    Ok((blob, header))
}

/// Latest upsert timestamp per name across an incremental activation.
pub type ChangedNames = HashMap<String, Timestamp>;

fn record_change(changed: &mut ChangedNames, name: String, at: Timestamp) -> Result<(), VerdictLoadError> {
    let latest = changed.entry(name).or_insert(at);
    *latest = (*latest).max(at);
    if changed.len() > MAX_OVERLAY_ENTRIES {
        return Err(VerdictLoadError::Mismatch(
            "too many changed verdict names".into(),
        ));
    }
    Ok(())
}

/// A parsed verdict-set delta.
#[derive(Clone, Debug, PartialEq)]
pub struct VerdictDelta {
    pub header: VerdictDeltaHeader,
    pub ops: VerdictOps,
}

/// Exact names share one arena; records are stored beside bounded spans into it.
#[derive(Clone, Debug, PartialEq)]
pub struct VerdictOps {
    arena: Vec<u8>,
    entries: Vec<(delta::KeySpan, Option<VerdictRecord>)>,
}

impl VerdictOps {
    pub fn iter(&self) -> impl Iterator<Item = (&str, Option<&VerdictRecord>)> {
        self.entries.iter().filter_map(|(span, value)| {
            Some((std::str::from_utf8(span.read(&self.arena)?).ok()?, value.as_ref()))
        })
    }
}

pub fn read_delta(data: &[u8]) -> Result<VerdictDelta, DeltaError> {
    read_delta_input(data.into())
}

pub fn read_delta_input(input: DeltaInput<'_>) -> Result<VerdictDelta, DeltaError> {
    codec::read(input)
}

/// Why a verdict set can't be loaded or a delta applied.
#[derive(Debug, thiserror::Error)]
pub enum VerdictLoadError {
    #[error(transparent)]
    Head(#[from] HeadError),
    #[error(transparent)]
    Page(#[from] PageError),
    #[error(transparent)]
    Delta(#[from] DeltaError),
    #[error("need base: {0}")]
    NeedBase(String),
    #[error("{0}")]
    Mismatch(String),
}

impl From<OverlayError> for VerdictLoadError {
    fn from(e: OverlayError) -> Self {
        match e {
            OverlayError::Base(p) => VerdictLoadError::Page(p),
            other => VerdictLoadError::NeedBase(other.to_string()),
        }
    }
}

/// A verdict set on the edge: the overlay in RAM, the base on the SSD.
#[derive(Clone, Debug)]
pub struct VerdictSet {
    pub provider: Arc<str>,
    pub generation: Arc<str>,
    /// The head this set came from.
    pub head: Arc<str>,
    directory: Arc<page::front::Directory>,
    index_id: Arc<str>,
    base_id: Arc<str>,
    base_page_bytes: u64,
    identity: u128,
    overlay: Arc<HashOverlay<VerdictRecord>>,
    checksum: SetChecksum,
    seq: u64,
}

impl VerdictSet {
    /// Loads a verdict set's base from its head and the page file's header page.
    pub fn load<'a>(
        head_id: Arc<str>,
        head: &VerdictHead,
        header_page: &[u8],
        index: impl Into<std::borrow::Cow<'a, [u8]>>,
    ) -> Result<VerdictSet, VerdictLoadError> {
        let index = index.into();
        verify_blob(&index, &head.manifest.base_idx.blake3)?;
        Self::load_base(head_id, head, header_page, |h| {
            Ok(Arc::new(page::front::Directory::parse(
                index,
                h.page_count,
                h.kind,
            )?))
        })
    }

    /// Loads a new base over an already verified directory with the same content address.
    pub fn load_sharing_index(
        &self,
        head_id: Arc<str>,
        head: &VerdictHead,
        header_page: &[u8],
    ) -> Result<Self, VerdictLoadError> {
        if self.index_id() != head.manifest.base_idx.blake3 {
            return Err(VerdictLoadError::Mismatch("different verdict directory".into()));
        }
        Self::load_base(head_id, head, header_page, |_| Ok(Arc::clone(&self.directory)))
    }

    fn load_base(
        head_id: Arc<str>,
        head: &VerdictHead,
        header_page: &[u8],
        directory: impl FnOnce(&page::PageFileHeader) -> Result<Arc<page::front::Directory>, VerdictLoadError>,
    ) -> Result<Self, VerdictLoadError> {
        let h = page::PageFileHeader::parse(header_page)?;
        if h.kind != PageFileKind::VerdictSet
            || h.hash_seed != head.hash_seed
            || h.field != crate::bytes::from_hex::<8>(&head.generation).map_or(0, u64::from_be_bytes)
            || h.file_len() != head.manifest.base_pages.size
            || h.record_count > 1_000_000
        {
            return Err(VerdictLoadError::Mismatch("base doesn't match its head".into()));
        }
        if head.hash_seed != verdict_hash_seed(&head.provider, &head.generation) {
            return Err(VerdictLoadError::Mismatch(
                "hash_seed doesn't match provider and generation".into(),
            ));
        }
        let directory = directory(&h)?;
        if directory.memory_usage() as u64 != head.manifest.base_idx.size
            || Some(directory.page_count()) != usize::try_from(h.page_count).ok()
        {
            return Err(VerdictLoadError::Mismatch(
                "directory doesn't match the base".into(),
            ));
        }
        Ok(VerdictSet {
            provider: head.provider.as_str().into(),
            generation: head.generation.as_str().into(),
            head: head_id,
            directory,
            index_id: head.manifest.base_idx.blake3.as_str().into(),
            base_id: head.base.as_str().into(),
            base_page_bytes: h.file_len(),
            identity: h.identity,
            overlay: Arc::new(HashOverlay::new(head.hash_seed)),
            checksum: SetChecksum(h.identity),
            seq: 0,
        })
    }

    /// An upsert or tombstone for the exact name, if present in the overlay.
    pub fn overlay_get(&self, name: &str) -> Option<Option<&VerdictRecord>> {
        match self.overlay.get(name.as_bytes())? {
            Entry::Upsert(r) => Some(Some(r)),
            Entry::Tombstone => Some(None),
        }
    }

    /// Looks a name up: the overlay, then one page read. A page failing its checksum is an
    /// error the edge treats as a miss (and refetches the file).
    pub fn lookup(&self, name: &str, reader: &dyn PageReader) -> Result<Option<VerdictRecord>, PageError> {
        if let Some(e) = self.overlay_get(name) {
            return Ok(e.cloned());
        }
        self.directory
            .decode_record(
                reader,
                &self.base_id,
                self.identity,
                name.as_bytes(),
                VerdictRecord::decode,
            )?
            .transpose()
            .map_err(|_| PageError::Malformed(0))
    }

    /// A new set with one delta applied (checksum checked; a mismatch means fetch the base).
    /// Unlisted: tests only (a head's deltas go through its listing).
    #[cfg(any(test, feature = "testkit"))]
    pub fn apply_delta(&self, delta: &[u8], reader: &dyn PageReader) -> Result<VerdictSet, VerdictLoadError> {
        self.apply_deltas(&[delta], reader)
    }

    /// A new set with a run of its chain applied in order, each delta's header and checksum
    /// checked in turn, and the overlay rebuilt once (boot replay: review round 1, B7).
    pub fn apply_deltas<'a>(
        &self,
        deltas: &[impl Copy + Into<crate::delta::DeltaInput<'a>>],
        reader: &dyn PageReader,
    ) -> Result<VerdictSet, VerdictLoadError> {
        self.apply_deltas_tracking(deltas, reader, None)
            .map(|(set, _)| set)
    }

    /// Replays a batch and optionally returns the timestamps needed for RAM invalidation.
    /// A rejected chain returns neither the new overlay nor its changed names.
    pub fn apply_deltas_tracking<'a>(
        &self,
        deltas: &[impl Copy + Into<crate::delta::DeltaInput<'a>>],
        reader: &dyn PageReader,
        mut changed: Option<ChangedNames>,
    ) -> Result<(VerdictSet, Option<ChangedNames>), VerdictLoadError> {
        let mut cs = self.checksum;
        let mut seq = self.seq;
        let mut changes: std::collections::HashMap<String, Entry<VerdictRecord>> =
            std::collections::HashMap::new();
        for &delta in deltas {
            let d = read_delta_input(delta.into())?;
            let h = &d.header;
            if h.provider != *self.provider || h.generation != *self.generation {
                return Err(VerdictLoadError::Mismatch(
                    "delta is for another verdict set".into(),
                ));
            }
            if h.base != *self.base_id || h.seq <= seq || h.prev_checksum != cs {
                return Err(VerdictLoadError::NeedBase(format!(
                    "delta {} doesn't continue the chain",
                    h.seq
                )));
            }
            for (key, rec) in d.ops.entries {
                let name = key
                    .read(&d.ops.arena)
                    .and_then(|s| std::str::from_utf8(s).ok())
                    .ok_or(DeltaError::Header("verdict key"))?;
                let entry_checksum = |r: &VerdictRecord| {
                    r.encode()
                        .ok()
                        .map(|bytes| SetChecksum::record_entry(name, &bytes))
                };
                let current = match changes.get(name) {
                    Some(Entry::Upsert(r)) => entry_checksum(r),
                    Some(Entry::Tombstone) => None,
                    None => match self.overlay_get(name) {
                        Some(entry) => entry.and_then(entry_checksum),
                        None => self.directory.decode_record(
                            reader,
                            &self.base_id,
                            self.identity,
                            name.as_bytes(),
                            |bytes| SetChecksum::record_entry(name, bytes),
                        )?,
                    },
                };
                if let Some(old) = current {
                    cs = cs.minus(old);
                }
                match rec {
                    Some(r) => {
                        let v = r
                            .encode()
                            .map_err(|e| VerdictLoadError::Mismatch(e.to_string()))?;
                        cs = cs.plus(SetChecksum::record_entry(name, &v));
                        if let Some(names) = &mut changed {
                            record_change(names, name.to_owned(), r.obtained_at)?;
                        }
                        changes.insert(name.to_owned(), Entry::Upsert(r));
                    }
                    None => {
                        changes.insert(name.to_owned(), Entry::Tombstone);
                    }
                }
                if changes.len() > MAX_OVERLAY_ENTRIES {
                    return Err(OverlayError::TooLarge(MAX_OVERLAY_ENTRIES).into());
                }
            }
            if cs != h.new_checksum {
                return Err(VerdictLoadError::NeedBase(format!(
                    "checksum mismatch after delta {}",
                    h.seq
                )));
            }
            seq = h.seq;
        }
        Ok((
            VerdictSet {
                overlay: Arc::new(
                    self.overlay.with_changes(
                        changes
                            .into_iter()
                            .map(|(name, entry)| (name.into_bytes(), entry)),
                    )?,
                ),
                checksum: cs,
                seq,
                ..self.clone()
            },
            changed,
        ))
    }

    /// The same set under a new head (a head adding deltas only).
    pub fn in_head(&self, head: Arc<str>) -> VerdictSet {
        VerdictSet { head, ..self.clone() }
    }

    pub fn checksum(&self) -> SetChecksum {
        self.checksum
    }

    pub fn seq(&self) -> u64 {
        self.seq
    }

    /// The base page file's id.
    pub fn base_id(&self) -> &str {
        &self.base_id
    }

    /// Page-file length validated against the base header.
    pub fn base_page_bytes(&self) -> u64 {
        self.base_page_bytes
    }

    pub fn index_id(&self) -> &str {
        &self.index_id
    }

    /// Directory bytes this set adds while the provider's previous set is still resident.
    pub fn additional_index_bytes(&self, running: Option<&Self>) -> usize {
        if running.is_some_and(|r| Arc::ptr_eq(&self.directory, &r.directory)) {
            0
        } else {
            self.index_bytes()
        }
    }

    pub fn index_bytes(&self) -> usize {
        self.directory.memory_usage()
    }

    /// Lets the edge account for this allocation until its last reader releases it.
    pub fn weak_directory(&self) -> std::sync::Weak<page::front::Directory> {
        Arc::downgrade(&self.directory)
    }

    /// Names the delta touches with an `obtained_at` (for dropping older RAM-tier entries on
    /// activation, edge.md §10).
    pub fn overlay_entries(&self) -> impl Iterator<Item = (&str, Option<&VerdictRecord>)> {
        self.overlay.iter().filter_map(|(key, e)| {
            Some((
                std::str::from_utf8(key).ok()?,
                match e {
                    Entry::Upsert(r) => Some(r),
                    Entry::Tombstone => None,
                },
            ))
        })
    }

    /// Bytes of the overlay (counted against `overlay_budget_mib`).
    pub fn overlay_bytes(&self) -> usize {
        self.overlay.memory_usage()
    }
}

/// Loads a verdict set from its head bytes, its delta blobs and the page file (via `reader`).
pub fn load_verdict_set(
    head_bytes: &[u8],
    blobs_by_id: &dyn Fn(&str) -> Option<Vec<u8>>,
    reader: &dyn PageReader,
) -> Result<VerdictSet, VerdictLoadError> {
    let head = VerdictHead::from_bytes(head_bytes)?;
    let head_id: Arc<str> = crate::bytes::object_id(head_bytes).into();
    let mut hdr = [0u8; PAGE_SIZE];
    reader
        .read_page(&head.base, 0, &mut hdr)
        .map_err(|e| PageError::from_read(&e))?;
    let index = blobs_by_id(&head.manifest.base_idx.blake3)
        .ok_or_else(|| VerdictLoadError::Mismatch("missing verdict directory".into()))?;
    let set = VerdictSet::load(head_id, &head, &hdr, index)?;
    let mut blobs = Vec::with_capacity(head.deltas.len());
    for d in &head.deltas {
        let b = blobs_by_id(&d.blake3)
            .ok_or_else(|| VerdictLoadError::Mismatch(format!("missing delta {}", d.blake3)))?;
        verify_blob(&b, &d.blake3)?;
        blobs.push(b);
    }
    let refs: Vec<_> = blobs
        .iter()
        .zip(&head.deltas)
        .map(|(b, d)| crate::delta::DeltaInput::listed(b, d))
        .collect();
    let set = if refs.is_empty() {
        set
    } else {
        set.apply_deltas(&refs, reader)?
    };
    // The head's checksum binds it to the base and chain it names, whatever its value (an empty
    // set's is zero; review round 1, B12).
    if set.checksum != head.checksum {
        return Err(VerdictLoadError::NeedBase("checksum after the chain".into()));
    }
    Ok(set)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::page::MemPages;

    #[test]
    fn verdict_chain_invalidation_keeps_one_newest_timestamp_per_name() {
        let mut changed = HashMap::new();
        let first = picket_api::time::Timestamp::new(1, 0).unwrap();
        let last = picket_api::time::Timestamp::new(2, 0).unwrap();
        for _ in 0..100 {
            record_change(&mut changed, "one.example".into(), last).unwrap();
            record_change(&mut changed, "one.example".into(), first).unwrap();
            record_change(&mut changed, "two.example".into(), first).unwrap();
        }
        assert_eq!(
            changed,
            [("one.example".into(), last), ("two.example".into(), first)].into()
        );
    }

    fn rec(v: VerdictKind, s: Option<f32>, r: Option<&str>) -> VerdictRecord {
        VerdictRecord {
            verdict: v,
            obtained_at: Timestamp::from_microsecond(1_763_700_000_123_456).unwrap(),
            score: s,
            reason: r.map(String::from),
        }
    }

    /// Record JSON retains the timestamp contract. Codec 2 embeds the canonical microsecond record.
    #[test]
    fn golden_obtained_at() {
        use picket_api::time::golden::{ROWS, ts_from_nanos};
        for r in ROWS {
            let t = ts_from_nanos(r.nanos);
            let rec = VerdictRecord {
                verdict: VerdictKind::Block,
                obtained_at: t,
                score: None,
                reason: None,
            };
            let bytes = rec.encode().unwrap();
            let mut want = vec![1u8, 1];
            want.extend_from_slice(&r.unix_us.to_le_bytes());
            want.push(0);
            assert_eq!(bytes, want, "{}", r.name);
            let canonical = VerdictRecord::decode(&bytes).unwrap();
            assert_eq!(
                canonical.obtained_at,
                ts_from_nanos(i128::from(r.unix_us) * 1_000),
                "{}",
                r.name
            );
            assert_eq!(rec.canonical().unwrap(), canonical, "{}", r.name);
            let json = serde_json::to_string(&rec).unwrap();
            assert_eq!(
                json,
                format!(r#"{{"verdict":"block","obtained_at":"{}"}}"#, r.autosi),
                "{}",
                r.name
            );
            assert_eq!(
                serde_json::from_str::<VerdictRecord>(&json).unwrap(),
                rec,
                "{}",
                r.name
            );
        }
        // Complete delta records at whole seconds and at a fraction with a trailing zero.
        let at = |n: i128| VerdictRecord {
            verdict: VerdictKind::Clean,
            obtained_at: ts_from_nanos(n),
            score: Some(0.5),
            reason: Some("r".into()),
        };
        let changes = [
            VerdictChange {
                name: "a".into(),
                old: None,
                new: Some(at(1_794_565_321_000_000_000)),
            },
            VerdictChange {
                name: "b".into(),
                old: None,
                new: Some(at(1_794_565_321_120_000_789)),
            },
        ];
        let (blob, _) = write_delta(
            "p",
            "g",
            &"ab".repeat(32),
            1,
            SetChecksum::ZERO,
            &changes,
            "2026-11-13T10:22:01.000000Z",
        )
        .unwrap();
        let delta = read_delta(&blob.bytes).unwrap();
        let decoded: Vec<_> = delta
            .ops
            .iter()
            .map(|(k, r)| (k, r.unwrap().obtained_at.as_microsecond()))
            .collect();
        assert_eq!(
            decoded,
            [("a", 1_794_565_321_000_000), ("b", 1_794_565_321_120_000)]
        );
    }

    #[test]
    fn records_roundtrip_and_refuse() {
        for r in [
            rec(VerdictKind::Block, Some(7.5), Some("malware")),
            rec(VerdictKind::Clean, None, None),
            rec(VerdictKind::Unknown, None, Some("")),
        ] {
            let b = r.encode().unwrap();
            assert_eq!(VerdictRecord::decode(&b).unwrap(), r);
        }
        assert!(rec(VerdictKind::Block, Some(f32::NAN), None).encode().is_err());
        let long = "x".repeat(MAX_REASON + 1);
        assert!(rec(VerdictKind::Block, None, Some(&long)).encode().is_err());
        assert!(VerdictRecord::decode(&[1, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0]).is_err());
        assert!(VerdictRecord::decode(&[]).is_err());
    }

    /// B12: a delta's `obtained_at` with sub-microsecond digits is held as the base and the
    /// checksums hold it, in whole microseconds.
    #[test]
    fn delta_records_are_canonical_microseconds() {
        let provider = "q9";
        let generation = "b71e4d09a2c63f58";
        let seed = verdict_hash_seed(provider, generation);
        let base = write_base(provider, generation, &[]).unwrap();
        let ns = Timestamp::new(1_763_700_000, 123_456_789).unwrap();
        let r = VerdictRecord {
            verdict: VerdictKind::Block,
            obtained_at: ns,
            score: None,
            reason: None,
        };
        let h = "x.example".to_string();
        let (delta, _) = write_delta(
            provider,
            generation,
            &base.blob.id,
            1,
            SetChecksum::ZERO,
            &[VerdictChange {
                name: h.clone(),
                old: None,
                new: Some(r.clone()),
            }],
            "t",
        )
        .unwrap();
        let pages = MemPages {
            files: [(base.blob.id.clone(), base.blob.bytes.clone())]
                .into_iter()
                .collect(),
        };
        let mut hdr = [0u8; PAGE_SIZE];
        pages.read_page(&base.blob.id, 0, &mut hdr).unwrap();
        let vh = VerdictHead {
            provider: provider.into(),
            format: FORMAT,
            generation: generation.into(),
            hash_seed: seed,
            base: base.blob.id.clone(),
            manifest: base.manifest(),
            deltas: vec![],
            seq: 0,
            checksum: SetChecksum::ZERO,
            issued_at: String::new(),
        };
        let set = VerdictSet::load("h".into(), &vh, &hdr, &base.index.bytes).unwrap();
        let set = set.apply_delta(&delta.bytes, &pages).unwrap();
        let got = set.lookup(&h, &pages).unwrap().unwrap();
        let us = Timestamp::new(1_763_700_000, 123_456_000).unwrap();
        assert_eq!(got.obtained_at, us);
        assert_eq!(set.overlay_entries().next().unwrap().1.unwrap().obtained_at, us);
        // The writer sends the canonical form too.
        let (b, _) = write_delta(
            provider,
            generation,
            &base.blob.id,
            1,
            SetChecksum::ZERO,
            &[VerdictChange {
                name: h.clone(),
                old: None,
                new: Some(r),
            }],
            "t",
        )
        .unwrap();
        let d = read_delta(b.bytes.as_slice()).unwrap();
        assert_eq!(d.ops.iter().next().unwrap().1.unwrap().obtained_at, us);
    }

    #[test]
    fn set_with_deltas() {
        let provider = "q9";
        let generation = "b71e4d09a2c63f58";
        let seed = verdict_hash_seed(provider, generation);
        let names = ["bad.example.org", "good.example.org", "meh.example.org"];
        #[cfg(feature = "testkit")]
        let _collision = crate::hash::testkit::force(
            seed,
            &[
                names[0].as_bytes(),
                names[1].as_bytes(),
                names[2].as_bytes(),
                b"other.example",
            ],
            KeyHash(13),
        );
        let base_recs = vec![
            (
                names[0].to_string(),
                rec(VerdictKind::Block, Some(9.0), Some("blocked")),
            ),
            (names[1].to_string(), rec(VerdictKind::Clean, None, None)),
        ];
        let base = write_base(provider, generation, &base_recs).unwrap();
        let (d1, d1h) = write_delta(
            provider,
            generation,
            &base.blob.id,
            1,
            base.checksum,
            &[
                VerdictChange {
                    name: names[1].to_string(),
                    old: Some(base_recs[1].1.clone()),
                    new: None,
                },
                VerdictChange {
                    name: names[2].to_string(),
                    old: None,
                    new: Some(rec(VerdictKind::Unknown, None, None)),
                },
            ],
            "2026-11-21T00:00:00Z",
        )
        .unwrap();
        let mut head = VerdictHead {
            provider: provider.into(),
            format: FORMAT,
            generation: generation.into(),
            hash_seed: seed,
            base: base.blob.id.clone(),
            manifest: base.manifest(),
            deltas: vec![d1.delta_ref(d1h.seq, d1h.ops, d1h.raw)],
            seq: 1,
            checksum: d1h.new_checksum,
            issued_at: String::new(),
        };
        let pages = MemPages {
            files: [(base.blob.id.clone(), base.blob.bytes.clone())]
                .into_iter()
                .collect(),
        };
        let deltas = |id: &str| {
            if id == base.index.id {
                Some(base.index.bytes.clone())
            } else {
                (id == d1.id).then(|| d1.bytes.clone())
            }
        };
        let set = load_verdict_set(&head.to_blob().bytes, &deltas, &pages).unwrap();
        // A separate load of an identical directory allocates again. A delta shares the old allocation.
        let mut hdr = [0u8; PAGE_SIZE];
        pages.read_page(&base.blob.id, 0, &mut hdr).unwrap();
        let running = VerdictSet::load("h".into(), &head, &hdr, &base.index.bytes).unwrap();
        assert!(running.index_bytes() > 0);
        assert_eq!(set.additional_index_bytes(Some(&running)), set.index_bytes());
        let rebuilt = running.load_sharing_index("next".into(), &head, &hdr).unwrap();
        assert_eq!(rebuilt.additional_index_bytes(Some(&running)), 0);
        let mut wrong = head.clone();
        wrong.manifest.base_idx.blake3 = "00".repeat(32);
        assert!(running.load_sharing_index("bad".into(), &wrong, &hdr).is_err());
        let updated = running.apply_delta(&d1.bytes, &pages).unwrap();
        assert_eq!(updated.additional_index_bytes(Some(&running)), 0);
        assert_eq!(
            set.lookup(names[0], &pages).unwrap().unwrap().verdict,
            VerdictKind::Block
        );
        assert_eq!(set.lookup(names[1], &pages).unwrap(), None, "deleted");
        assert_eq!(
            set.lookup(names[2], &pages).unwrap().unwrap().verdict,
            VerdictKind::Unknown
        );
        assert_eq!(set.lookup("other.example", &pages).unwrap(), None);
        // Exchanging records between two names changes the base identity even when their placement hashes coincide.
        let swapped = write_base(
            provider,
            generation,
            &[
                (names[0].into(), base_recs[1].1.clone()),
                (names[1].into(), base_recs[0].1.clone()),
            ],
        )
        .unwrap();
        let wrong = VerdictHead {
            base: swapped.blob.id.clone(),
            manifest: swapped.manifest(),
            seq: 0,
            deltas: vec![],
            checksum: base.checksum,
            ..head.clone()
        };
        assert!(matches!(
            load_verdict_set(
                &wrong.to_blob().bytes,
                &|id| (id == swapped.index.id).then(|| swapped.index.bytes.clone()),
                &MemPages {
                    files: [(swapped.blob.id.clone(), swapped.blob.bytes)].into()
                }
            ),
            Err(VerdictLoadError::NeedBase(_))
        ));
        // A wrong checksum in the head is caught, and so is a zero one: the binding is always
        // checked (review round 1, B12).
        for bad in [SetChecksum(1), SetChecksum::ZERO] {
            head.checksum = bad;
            assert!(matches!(
                load_verdict_set(&head.to_blob().bytes, &deltas, &pages),
                Err(VerdictLoadError::NeedBase(_))
            ));
        }
        // An empty set's checksum is zero, and binds as such.
        let empty = write_base(provider, generation, &[]).unwrap();
        assert_eq!(empty.checksum, SetChecksum::ZERO);
        let eh = VerdictHead {
            base: empty.blob.id.clone(),
            manifest: empty.manifest(),
            deltas: vec![],
            seq: 0,
            checksum: SetChecksum::ZERO,
            ..head.clone()
        };
        let ep = MemPages {
            files: [(empty.blob.id.clone(), empty.blob.bytes.clone())]
                .into_iter()
                .collect(),
        };
        assert!(
            load_verdict_set(
                &eh.to_blob().bytes,
                &|id| (id == empty.index.id).then(|| empty.index.bytes.clone()),
                &ep
            )
            .is_ok()
        );
        // A delta applied twice doesn't continue the chain.
        assert!(matches!(
            set.apply_delta(&d1.bytes, &pages),
            Err(VerdictLoadError::NeedBase(_))
        ));
    }
}
