//! Verdict sets on the edge (edge.md §10, providers.md §4 "Verdict cache"): for each lookup provider
//! the edge's profiles attach `before_answer`, core's read-only verdict set for the provider's current
//! `cache_generation`, named in the config object and activated like a bundle head (§13).
//!
//! - Files live only where cold parts do (`<cold root>/verdicts/<provider>/`): without a usable
//!   SSD the set isn't loaded, lookups skip it, and `versions.not_loaded.verdict_sets` names it.
//! - A head that extends the active one's chain (same base) applies only the new deltas, and
//!   activates as a delta: the lookup client drops the RAM-tier entries those deltas supersede
//!   ([`picket_lookup::LookupClient::activate_set_delta_by_name`]). A new base activates with
//!   [`picket_lookup::LookupClient::drop_superseded`], every RAM entry checked against the new
//!   set off the hot path (in a blocking thread).
//! - A page that fails its checksum is a miss; the file is deleted and fetched again
//!   (`page_file_refetched {provider}`).
//! - A set is never changed once attached: a new head is a new [`VerdictSet`] (its deltas applied
//!   over a copy). Each publication captures the set attached to each client
//!   ([`crate::dns::services::Services`], #153 §3.6), so a query reads the set its snapshot holds;
//!   a replaced set's directory stays counted as retired until the last snapshot holding it ends,
//!   and a replaced or dropped set's page file stays registered, and on disk, as long
//!   ([`PublishedSets`]).
//! - **Clock** (README §2 Clocks): the client judges a record's expiry by the wall clock, which
//!   can't be trusted before it is synchronised; until then the verdict set can't tell
//!   (an error, as for a page that can't be read), so no record is used past its real expiry. The
//!   provider is asked, for the query types in its scope.

use std::collections::HashMap;
use std::sync::{Arc, Weak};

use async_trait::async_trait;

use picket_api::edge_api::keys;
use picket_api::reason::Reason;
use picket_bundle::delta::DeltaInput;
use picket_bundle::page::{PAGE_SIZE, PageError, PageReader};
use picket_bundle::verdict::{VerdictHead, VerdictKind, VerdictLoadError, VerdictRecord, VerdictSet};
use picket_lookup::{SetRecord, StoredVerdict};

use super::pages::{FilePages, Owner};
use super::store::{self, StepError, Tree};
use crate::clock::Clock;
use crate::edge::Edge;
use crate::ssd_jobs::Turn;

/// One active verdict set.
pub struct ActiveSet {
    pub head: Arc<str>,
    pub set: Arc<VerdictSet>,
    pub adapter: Arc<SetAdapter>,
}

/// Directories can outlive publication through a lookup client or a blocking page read.
/// Weak references track the allocation itself across shared heads without extending its life.
#[derive(Default)]
pub(super) struct PublishedDirectories(Vec<Weak<picket_bundle::page::front::Directory>>);

impl PublishedDirectories {
    pub fn track(&mut self, directory: Weak<picket_bundle::page::front::Directory>) {
        if !self.0.iter().any(|seen| seen.ptr_eq(&directory)) {
            self.0.push(directory);
        }
    }

    pub fn retired_bytes(&mut self, running_bytes: usize) -> usize {
        let mut bytes = 0usize;
        self.0.retain(|entry| {
            let Some(dir) = entry.upgrade() else { return false };
            bytes = bytes.saturating_add(dir.memory_usage());
            true
        });
        bytes.saturating_sub(running_bytes)
    }
}

/// The sets published, by weak reference, with the provider and base page file of each: a set a
/// snapshot or a read still holds (the running ones among them) keeps its page file registered,
/// and on disk, so a query reads the set its snapshot took to the end (#153 §3.6). By set, not
/// by directory: sets on different bases can share one directory (the same index bytes).
#[derive(Default)]
pub(super) struct PublishedSets(Vec<PublishedSet>);

struct PublishedSet {
    set: Weak<VerdictSet>,
    provider: Arc<str>,
    base: Arc<str>,
}

impl PublishedSets {
    pub fn track(&mut self, set: &Arc<VerdictSet>) {
        let w = Arc::downgrade(set);
        if !self.0.iter().any(|seen| seen.set.ptr_eq(&w)) {
            self.0.push(PublishedSet {
                set: w,
                provider: Arc::clone(&set.provider),
                base: set.base_id().into(),
            });
        }
    }

    /// The base page files of the sets still held, each with its provider.
    pub fn held_files(&mut self) -> Vec<(Arc<str>, Arc<str>)> {
        self.0.retain(|e| e.set.strong_count() > 0);
        self.0
            .iter()
            .map(|e| (Arc::clone(&e.provider), Arc::clone(&e.base)))
            .collect()
    }
}

pub(super) struct DirectoryRoom {
    /// Free after charging resident bundles, running directories and earlier preparations.
    pub after_readers: usize,
    /// Directory bytes still pinned by readers of replaced or removed sets.
    pub retired: usize,
    /// The running directory the new one replaces (not shared with it): resident until the swap
    /// (#70).
    pub replaced: usize,
}

fn to_u64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

impl DirectoryRoom {
    pub fn check_retired(retired: usize, room: usize) -> Result<(), StepError> {
        if retired > room {
            return Err(StepError::retry(
                "budget",
                format!(
                    "readers still hold {} MiB of replaced verdict directories, with {} MiB free; \
                     retrying once they are released",
                    retired.div_ceil(1 << 20),
                    room / (1 << 20)
                ),
            ));
        }
        Ok(())
    }

    /// How a directory of `size` bytes fits ([`super::plan::directory_fit`]).
    pub fn fit(&self, size: u64) -> super::plan::DirFit {
        super::plan::directory_fit(
            to_u64(self.after_readers),
            to_u64(self.retired),
            to_u64(self.replaced),
            size,
        )
    }

    /// The guard while loading: the preparation already took the degraded path when the peak
    /// needed it, so only a directory that fits goes on.
    fn check(&self, size: u64) -> Result<(), StepError> {
        let free = self.after_readers.saturating_sub(self.retired);
        let reason = format!(
            "verdict directory needs {} MiB with {} MiB free during activation",
            size.div_ceil(1 << 20),
            free / (1 << 20)
        );
        match self.fit(size) {
            super::plan::DirFit::Fits => Ok(()),
            super::plan::DirFit::WaitRetired => Err(StepError::retry(
                "budget",
                format!("{reason} while readers hold replaced directories"),
            )),
            super::plan::DirFit::Degraded => Err(StepError::retry(
                "budget",
                format!("{reason} beside the running directory it replaces"),
            )),
            super::plan::DirFit::Over => Err(StepError::permanent("budget", reason)),
        }
    }
}

/// The lookup client's verdict-set tier over one set.
pub struct SetAdapter {
    pub set: Arc<VerdictSet>,
    pages: Arc<FilePages>,
    clock: Arc<Clock>,
    refetch: Arc<super::pages::RefetchQueue>,
    gate: Arc<super::pages::ReadGate>,
    /// How long a lookup waits for its read: [`SET_READ_BUDGET`].
    budget: std::time::Duration,
}

/// Most verdict-set page reads in flight (#120), apart from the cold lookups' own slots: a
/// lookup storm never takes the bundles' reads, nor the other way round.
pub const SET_READ_SLOTS: usize = 8;
/// The longest a lookup waits for a verdict-set read; past it the lookup goes on to
/// the provider.
pub const SET_READ_BUDGET: std::time::Duration = std::time::Duration::from_millis(250);

/// During activation, verify a cached file that returned EIO. An intact file can be reused.
fn verify_after_replay_error(error: &PageError) -> bool {
    error.needs_refetch()
        || matches!(error, PageError::OsIo(code) if *code == rustix::io::Errno::IO.raw_os_error())
}

fn stored(r: &VerdictRecord) -> StoredVerdict {
    match r.verdict {
        VerdictKind::Block => StoredVerdict::Block {
            score: r.score,
            reason: r.reason.clone().unwrap_or_default().into(),
        },
        VerdictKind::Clean => StoredVerdict::Clean,
        VerdictKind::Unknown => StoredVerdict::Unknown,
    }
}

#[async_trait]
impl picket_lookup::VerdictSet for SetAdapter {
    async fn get(&self, name: &str) -> anyhow::Result<Option<SetRecord>> {
        if !self.clock.synced() {
            anyhow::bail!("the clock isn't synchronised, so no record's expiry can be judged");
        }
        // Delta overlays live in RAM: answer upserts and tombstones directly without taking a
        // blocking read slot or waiting on a slow drive.
        if let Some(entry) = self.set.overlay_get(name) {
            return Ok(entry.map(|rec| self.set_record(rec)));
        }
        let set = Arc::clone(&self.set);
        let pages = Arc::clone(&self.pages);
        let name = name.to_owned();
        // Bounded (#120): a slow or stalled drive fails the read, never piles up threads.
        let r = match self
            .gate
            .run(self.budget, move || set.lookup(&name, &*pages))
            .await
        {
            super::pages::Gated::Done(r) => r,
            _ => anyhow::bail!("the page wasn't read in time"),
        };
        match r {
            Ok(Some(rec)) => Ok(Some(self.set_record(&rec))),
            Ok(None) => Ok(None),
            Err(e) => {
                if e.needs_refetch() {
                    self.refetch.request(self.set.base_id());
                }
                Err(e.into())
            }
        }
    }
}

/// Fetches and parses a verdict-set head, verifying its id and provider.
pub async fn fetch_head(
    edge: &Edge,
    root: &std::path::Path,
    provider: &str,
    id: &str,
) -> Result<VerdictHead, StepError> {
    let bytes = store::fetch_bytes(
        edge,
        std::slice::from_ref(&root.to_path_buf()),
        Some(root),
        Tree::Verdicts,
        provider,
        id,
        &keys::verdict_set_head(provider, id),
        store::MAX_HEAD,
    )
    .await?;
    // As for a bundle's head: verified bytes that don't parse never will (#119).
    let h = VerdictHead::from_bytes(&bytes).map_err(|e| {
        StepError::permanent(
            "parse",
            format!(
                "verdict-set head {} verifies but can't be read: {e}",
                picket_api::ids::short_id(id)
            ),
        )
    })?;
    if h.provider != provider {
        return Err(StepError::permanent(
            "verify",
            format!(
                "verdict-set head {} is for another provider",
                picket_api::ids::short_id(id)
            ),
        ));
    }
    Ok(h)
}

/// What activating a head did.
pub enum SetChange {
    /// The new deltas' records, by name with `obtained_at` (a delta activation).
    Delta(HashMap<String, picket_api::time::Timestamp>),
    /// A new base: every RAM entry is checked against the set.
    Base,
}

/// Loads `head` for `provider` on top of `current` (when its base and chain allow), fetching what
/// it lacks into `root`. Each delta's listed compressed and decompressed sizes are capped by
/// `caps` before it is fetched, its decoded ops by `caps.delta` before they are allocated, and a
/// chain is fetched and applied a run at a time, a run closing once its deltas list `run_bytes`
/// decompressed bytes (edge.md §17).
#[expect(
    clippy::too_many_arguments,
    reason = "one verdict-set load: its head, the set it replaces and the store's limits"
)]
pub(super) async fn load(
    edge: &Edge,
    pages: &Arc<FilePages>,
    root: &std::path::Path,
    provider: &str,
    id: &str,
    head: &VerdictHead,
    current: Option<&Arc<VerdictSet>>,
    caps: store::Caps,
    run_bytes: usize,
    directory_room: &DirectoryRoom,
) -> Result<(VerdictSet, SetChange), StepError> {
    let reader: Arc<dyn PageReader> = pages.clone();
    let fetch_delta = |d: &picket_bundle::head::DeltaRef| {
        let d = d.clone();
        async move {
            if d.size > caps.delta || d.raw > caps.delta {
                return Err(StepError::retry(
                    "verify",
                    format!(
                        "delta {} is {} bytes ({} decompressed), more than this edge's overlays \
                         could hold",
                        d.seq, d.size, d.raw
                    ),
                ));
            }
            store::fetch_bytes(
                edge,
                std::slice::from_ref(&root.to_path_buf()),
                Some(root),
                Tree::Verdicts,
                provider,
                &d.blake3,
                &store::blob_key(&d.blake3),
                d.size.max(1),
            )
            .await
        }
    };
    // Applies the deltas after `after` to `start`, a run at a time; collects what they change
    // when `changed` is given.
    let apply_chain =
        |start: VerdictSet,
         after: Option<u64>,
         mut changed: Option<HashMap<String, picket_api::time::Timestamp>>| {
            let reader = Arc::clone(&reader);
            let todo: Vec<picket_bundle::head::DeltaRef> = head
                .deltas
                .iter()
                .filter(|d| after.is_none_or(|a| d.seq > a))
                .cloned()
                .collect();
            async move {
                let mut cur = start;
                let mut run = Vec::new();
                let run_bytes = u64::try_from(run_bytes.max(1)).unwrap_or(u64::MAX);
                // The decompressed bytes the run's head lists for it.
                let mut listed = 0u64;
                for (i, d) in todo.iter().enumerate() {
                    let b = fetch_delta(d).await?;
                    listed = listed.saturating_add(d.raw);
                    run.push((b, d.clone()));
                    if listed >= run_bytes || i + 1 == todo.len() {
                        let batch = std::mem::take(&mut run);
                        listed = 0;
                        let rd = Arc::clone(&reader);
                        let directory = cur.additional_index_bytes(current.map(|c| &**c));
                        let apply = move |turn: &Turn| {
                            turn.holds(batch.iter().map(|(b, _)| b.len()).sum());
                            turn.holds(directory);
                            let refs: Vec<_> = batch
                                .iter()
                                .map(|(b, d)| DeltaInput::listed(b, d).within(caps.delta))
                                .collect();
                            cur.apply_deltas_tracking(&refs, &*rd, changed)
                        };
                        let r = edge.storage.on_disk(&[root], (), apply).await;
                        match r.map_err(|e| StepError::retry("load", crate::diag::cap(e)))? {
                            Ok((next, next_changed)) => {
                                cur = next;
                                changed = next_changed;
                            }
                            Err(e) => return Ok(Err(e)),
                        }
                    }
                }
                Ok::<_, StepError>(Ok((cur, changed)))
            }
        };
    let idx = &head.manifest.base_idx;
    // An identical directory can serve a rebuilt base as well as an incremental delta.
    let shared = current.filter(|s| s.index_id() == idx.blake3).cloned();
    if idx.size > caps.file {
        return Err(StepError::permanent(
            "budget",
            format!(
                "verdict directory needs {} bytes, over the file limit {}",
                idx.size, caps.file
            ),
        ));
    }
    if let Some(running) = &shared {
        if usize::try_from(idx.size).ok() != Some(running.index_bytes())
            || (running.base_id() == head.base && running.base_page_bytes() != head.manifest.base_pages.size)
        {
            return Err(StepError::permanent(
                "verify",
                "verdict base manifest sizes differ from the verified files",
            ));
        }
        // Every activated head must be reloadable after a restart. Stream the shared
        // index from disk and repair it before either incremental replay or a new base.
        let path = store::blob_path(root, Tree::Verdicts, provider, &idx.blake3);
        store::ensure_page_file(
            edge,
            &path,
            &idx.blake3,
            &store::blob_key(&idx.blake3),
            Some(idx.size),
            false,
        )
        .await?;
    } else {
        directory_room.check(idx.size)?;
    }
    if let Some(cur) = shared
        .as_ref()
        .filter(|c| c.base_id() == head.base && *c.generation == *head.generation)
        && cur.seq() < head.seq
        && (cur.seq() == 0 || head.deltas.iter().any(|d| d.seq == cur.seq()))
    {
        let res = apply_chain(VerdictSet::clone(cur), Some(cur.seq()), Some(HashMap::new()))
            .await?
            .and_then(|(s, changed)| {
                let s = s.in_head(Arc::<str>::from(id));
                if s.checksum() == head.checksum {
                    Ok((s, changed.unwrap_or_default()))
                } else {
                    Err(VerdictLoadError::NeedBase("checksum after the chain".into()))
                }
            });
        match res {
            Ok((s, changed)) => return Ok((s, SetChange::Delta(changed))),
            Err(VerdictLoadError::Page(e)) if !verify_after_replay_error(&e) => {
                return Err(StepError::retry("load", e.to_string()));
            }
            Err(e) => tracing::info!(
                "verdict set {provider}: applying the new deltas failed ({e}); loading its base"
            ),
        }
    }
    // A new base: the page file to disk (verified by streaming BLAKE3), then the chain.
    let path = store::blob_path(root, Tree::Verdicts, provider, &head.base);
    store::ensure_page_file(
        edge,
        &path,
        &head.base,
        &store::blob_key(&head.base),
        Some(head.manifest.base_pages.size),
        false,
    )
    .await?;
    pages.register(
        &head.base,
        path,
        Owner::Provider(provider.into()),
        Some(head.manifest.base_pages.size),
    );
    enum BaseIndex {
        Shared(Arc<VerdictSet>),
        Fetched(Vec<u8>),
    }
    let index = match shared {
        Some(running) => BaseIndex::Shared(running),
        None => BaseIndex::Fetched(
            store::fetch_bytes(
                edge,
                std::slice::from_ref(&root.to_path_buf()),
                Some(root),
                Tree::Verdicts,
                provider,
                &idx.blake3,
                &store::blob_key(&idx.blake3),
                idx.size.max(1),
            )
            .await?,
        ),
    };
    let (hid, h2, rd) = (Arc::<str>::from(id), head.clone(), Arc::clone(&reader));
    let load = move |turn: &Turn| {
        if let BaseIndex::Fetched(bytes) = &index {
            turn.holds(bytes.len());
        }
        let mut hdr = [0u8; PAGE_SIZE];
        rd.read_page(&h2.base, 0, &mut hdr)
            .map_err(|e| VerdictLoadError::Mismatch(format!("base header: {e}")))?;
        match index {
            BaseIndex::Shared(running) => running.load_sharing_index(hid, &h2, &hdr),
            BaseIndex::Fetched(bytes) => VerdictSet::load(hid, &h2, &hdr, bytes),
        }
    };
    let base = edge.storage.on_disk(&[root], (), load).await;
    let res = match base.map_err(|e| StepError::retry("load", crate::diag::cap(e)))? {
        Ok(s) => apply_chain(s, None, None).await?.map(|(s, _)| s),
        Err(e) => Err(e),
    }
    .and_then(|s| {
        if s.checksum() == head.checksum {
            Ok(s)
        } else {
            Err(VerdictLoadError::NeedBase("checksum after the chain".into()))
        }
    });
    match res {
        Ok(s) => Ok((s, SetChange::Base)),
        Err(e) => Err(StepError::retry(
            "load",
            Reason::from("the verdicts of lookup provider ")
                .lookup_provider(provider)
                .text(format!(": {e}")),
        )),
    }
}

impl SetAdapter {
    pub fn new(
        set: Arc<VerdictSet>,
        pages: Arc<FilePages>,
        clock: Arc<Clock>,
        refetch: Arc<super::pages::RefetchQueue>,
        gate: Arc<super::pages::ReadGate>,
    ) -> Arc<Self> {
        Self::with_budget(set, pages, clock, refetch, gate, SET_READ_BUDGET)
    }

    /// [`Self::new`] with another wait for each lookup's read (tests: a machine that can't
    /// schedule a blocking read within [`SET_READ_BUDGET`] answers a lookup that is otherwise
    /// fine as a miss).
    fn with_budget(
        set: Arc<VerdictSet>,
        pages: Arc<FilePages>,
        clock: Arc<Clock>,
        refetch: Arc<super::pages::RefetchQueue>,
        gate: Arc<super::pages::ReadGate>,
        budget: std::time::Duration,
    ) -> Arc<Self> {
        Arc::new(Self {
            set,
            pages,
            clock,
            refetch,
            gate,
            budget,
        })
    }

    fn set_record(&self, rec: &VerdictRecord) -> SetRecord {
        SetRecord {
            verdict: stored(rec),
            obtained_at: rec.obtained_at,
            generation: Arc::clone(&self.set.generation),
        }
    }
}

/// Attaches `active` to `client`: a delta drops the RAM entries it supersedes, a new base checks
/// every RAM entry against the set (page reads). False when the SSD doesn't answer: the set isn't
/// swapped in then, not later either.
pub async fn attach(
    storage: &Arc<crate::storage::Storage>,
    client: Arc<picket_lookup::LookupClient>,
    active: &ActiveSet,
    change: SetChange,
    pages: Arc<FilePages>,
) -> bool {
    let adapter: Arc<dyn picket_lookup::VerdictSet> = active.adapter.clone();
    match change {
        SetChange::Delta(changed) => {
            let _ = client.activate_set_delta_by_name(adapter, changed);
        }
        SetChange::Base => {
            let (set, of, reader) = (Arc::clone(&active.set), Arc::clone(&client), Arc::clone(&pages));
            let check = move |_: &Turn| {
                of.drop_superseded(|name| set.lookup(name, &*reader).ok().flatten().map(|r| r.obtained_at))
            };
            let file = pages.get(active.set.base_id()).map(|f| f.path);
            let paths: Vec<_> = file.iter().map(std::path::PathBuf::as_path).collect();
            if let Err(e) = storage.on_disk(&paths, (), check).await {
                tracing::warn!("attaching a verdict set: {}", crate::diag::cap(e));
                return false;
            }
            client.set_verdict_set(Some(adapter));
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_timed_out_read_keeps_its_retired_directory_charged_until_release() {
        use super::super::pages::{Gated, ReadGate};
        use picket_bundle::page::{PageFileKind, front::Directory};

        let load = || {
            // Two page offsets, the empty page-0 entry, and one 16-byte separator: 24 bytes.
            let mut index = vec![0; 8];
            index.extend_from_slice(b"abcdefghijklmnop");
            Arc::new(Directory::parse(index, 2, PageFileKind::VerdictSet).unwrap())
        };
        let first = load();
        let mut published = PublishedDirectories::default();
        published.track(Arc::downgrade(&first));
        let (release, wait) = std::sync::mpsc::channel::<()>();
        let (freed, released) = tokio::sync::oneshot::channel();
        let gate = ReadGate::new(1);
        let read = gate
            .run(std::time::Duration::ZERO, move || {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "test synchronization channel where peer may already have exited"
                )]
                let _ = wait.recv();
                drop(first);
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "test synchronization channel where peer may already have exited"
                )]
                let _ = freed.send(());
            })
            .await;
        assert!(matches!(read, Gated::Slow));

        let running = load();
        let bytes = running.memory_usage();
        assert_eq!(bytes, 24);
        published.track(Arc::downgrade(&running));
        published.track(Arc::downgrade(&running)); // A delta shares its base's directory.
        let room = |published: &mut PublishedDirectories| DirectoryRoom {
            after_readers: 64 - bytes,
            retired: published.retired_bytes(bytes),
            replaced: 0,
        };
        let held = room(&mut published);
        assert_eq!(held.retired, bytes);
        assert!(
            !DirectoryRoom::check_retired(held.retired, 23)
                .unwrap_err()
                .permanent
        );
        assert!(DirectoryRoom::check_retired(held.retired, 24).is_ok());
        assert!(held.check(16).is_ok());
        assert!(!held.check(24).unwrap_err().permanent);
        assert!(held.check(41).unwrap_err().permanent);
        release.send(()).unwrap();
        released.await.unwrap();
        let free = room(&mut published);
        assert_eq!(free.retired, 0);
        assert!(DirectoryRoom::check_retired(free.retired, 0).is_ok());
        assert!(free.check(24).is_ok());
    }

    #[tokio::test]
    async fn overlay_lookups_answer_from_memory_without_waiting_for_a_read_slot() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::Duration;

        use super::super::pages::{Gated, ReadGate, RefetchQueue};
        use picket_api::time::Timestamp;
        use picket_bundle::FORMAT;
        use picket_bundle::hash::verdict_hash_seed;
        use picket_bundle::verdict::{VerdictChange, write_base, write_delta};
        use picket_lookup::VerdictSet as _;

        let dir = tempfile::tempdir().unwrap();
        let generation = "0123456789abcdef";
        let now = Timestamp::now();
        let rec = |reason: &str| VerdictRecord {
            verdict: VerdictKind::Block,
            obtained_at: now,
            score: None,
            reason: Some(reason.into()),
        };
        let base_rec = rec("base");
        let removed_rec = rec("removed");
        let delta_rec = rec("delta");
        let base = write_base(
            "vp",
            generation,
            &[
                ("base.example".to_owned(), base_rec),
                ("removed.example".to_owned(), removed_rec.clone()),
            ],
        )
        .unwrap();
        let (delta_blob, hdr) = write_delta(
            "vp",
            generation,
            &base.blob.id,
            1,
            base.checksum,
            &[
                VerdictChange {
                    name: "delta.example".to_owned(),
                    old: None,
                    new: Some(delta_rec),
                },
                VerdictChange {
                    name: "removed.example".to_owned(),
                    old: Some(removed_rec),
                    new: None,
                },
            ],
            "2026-01-01T00:00:00Z",
        )
        .unwrap();
        let base_path = dir.path().join(&base.blob.id);
        std::fs::write(&base_path, &base.blob.bytes).unwrap();
        let pages = FilePages::new(Arc::default());
        pages.register(
            &base.blob.id,
            base_path,
            Owner::Provider("vp".into()),
            Some(base.blob.bytes.len() as u64),
        );
        let head = VerdictHead {
            provider: "vp".into(),
            format: FORMAT,
            generation: generation.into(),
            hash_seed: verdict_hash_seed("vp", generation),
            base: base.blob.id.clone(),
            manifest: base.manifest(),
            deltas: vec![],
            seq: 0,
            checksum: base.checksum,
            issued_at: String::new(),
        };
        let mut hdr_page = [0u8; PAGE_SIZE];
        pages.read_page(&base.blob.id, 0, &mut hdr_page).unwrap();
        let set = VerdictSet::load("head".into(), &head, &hdr_page, &base.index.bytes).unwrap();
        let dref = delta_blob.delta_ref(hdr.seq, hdr.ops, hdr.raw);
        let set = Arc::new(
            set.apply_deltas(&[DeltaInput::listed(&delta_blob.bytes, &dref)], &*pages)
                .unwrap(),
        );

        let page_reads = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&page_reads);
        pages.set_read_hook(Some(Arc::new(move |_path, read| {
            counter.fetch_add(1, Ordering::Relaxed);
            read()
        })));

        let (refetch, _rx) = RefetchQueue::new();
        let gate = ReadGate::with_floor(1, Duration::ZERO);
        let (release, wait) = std::sync::mpsc::channel::<()>();
        let stalled = gate
            .run(Duration::ZERO, move || {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "test synchronization channel where peer may already have exited"
                )]
                let _ = wait.recv();
            })
            .await;
        assert!(matches!(stalled, Gated::Slow));

        // A read that runs past the production budget fails, and a loaded runner
        // can take that long to schedule the blocking read of the lookup below that is meant to
        // succeed (seen on arm64). A stalled slot still turns a lookup away at once: the floor
        // is zero, so the gate is stalled as soon as the read above is abandoned.
        let synced = SetAdapter::with_budget(
            Arc::clone(&set),
            Arc::clone(&pages),
            Clock::fixed(true),
            Arc::clone(&refetch),
            Arc::clone(&gate),
            Duration::from_secs(30),
        );
        let hit = synced.get("delta.example").await.unwrap().expect("overlay hit");
        assert!(matches!(
            hit.verdict,
            StoredVerdict::Block { ref reason, .. } if &**reason == "delta"
        ));
        assert!(
            synced.get("removed.example").await.unwrap().is_none(),
            "overlay tombstone answers from memory"
        );
        assert!(
            synced.get("base.example").await.is_err(),
            "a base lookup says it couldn't read while the sole read slot is stalled"
        );
        assert_eq!(
            page_reads.load(Ordering::Relaxed),
            0,
            "neither overlay hits nor tombstones read disk pages"
        );

        let unsynced = SetAdapter::new(
            Arc::clone(&set),
            Arc::clone(&pages),
            Clock::fixed(false),
            refetch,
            gate,
        );
        assert!(
            unsynced.get("delta.example").await.is_err(),
            "without a clock the set can't tell, not even from memory"
        );

        release.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while synced.gate.in_flight() > 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("released read slot");
        let base_hit = synced
            .get("base.example")
            .await
            .unwrap()
            .expect("base lookup works once the slot is free");
        assert!(matches!(
            base_hit.verdict,
            StoredVerdict::Block { ref reason, .. } if &**reason == "base"
        ));
        assert_eq!(page_reads.load(Ordering::Relaxed), 1);
    }
}
