//! The partition writer: one thread owns every write to the hourly log partitions
//! (`logs/YYYY-MM-DDTHH.db`, storage.md §2–§3), so batches from several edges never contend for
//! a partition's lock, and retention deletes a partition only through the same thread, after
//! closing it.
//!
//! - **Durability:** partitions run `synchronous=FULL`, so a store returns only once the batch is
//!   durable; the ack follows (core.md §6).
//! - **Dedupe:** `events` is keyed on (edge, boot, seq) (`INSERT OR IGNORE`); `answers` on `id`,
//!   stored in the partition of each record that references it ([`StoreJob`]). A record only the
//!   transition replay takes goes to [`super::partition::TRANSITION_ONLY`] instead, keyed the same
//!   way (in `transition_only_seen`, which outlives the rows the replay drops), with its answer's
//!   wire in its own row and nothing in `answers` (decision record 0043).
//! - **Failures:** a batch that fails to store is retried record by record; a record that still
//!   fails is dropped and counted. A failure that isn't the record's (disk full, I/O, a locked or
//!   unreadable file) is returned as [`StoreError::System`], and the edge retries the batch.
//! - Bounded: a few partitions are kept open (an LRU), and the job queue is bounded.

use std::collections::{HashMap, VecDeque};
use std::panic::AssertUnwindSafe;
use std::sync::Arc;

use jiff::Timestamp;
use rusqlite::{ErrorCode, OptionalExtension, ToSql};
use tokio::sync::{mpsc, oneshot};

use super::partition::{LogStore, Partition};

/// Partitions kept open at once.
const OPEN_PARTITIONS: usize = 4;
/// Jobs queued for the writer; senders wait when it is full.
const QUEUE: usize = 64;
/// Version-set ids cached per partition.
const VERSION_SET_CACHE: usize = 10_000;

/// One `q` record ready for its partition's `events` row.
#[derive(Clone, Debug, PartialEq)]
pub struct EventRow {
    pub edge_id: String,
    pub boot: String,
    pub seq: i64,
    pub ts: String,
    pub versions_json: String,
    pub versions_blake3: String,
    pub listener: String,
    pub proto: String,
    pub client_ip: String,
    pub device: Option<String>,
    pub profile: Option<String>,
    pub qname: String,
    pub qtype: String,
    pub rcode: String,
    pub decision: String,
    pub step: Option<i64>,
    pub bundle: Option<String>,
    pub rule_key: Option<String>,
    pub match_kind: Option<String>,
    pub stage: Option<String>,
    pub block_id: Option<String>,
    pub reason_json: Option<String>,
    pub answers_json: String,
    pub targets_json: String,
    pub truncated: bool,
    pub response: Option<Vec<u8>>,
    pub tc: bool,
    pub answer_id: Option<String>,
    pub received_at: Option<String>,
    pub age_s: Option<i64>,
    pub client_do: bool,
    pub cname_json: String,
    pub lookups_json: String,
    pub cold_unchecked_json: Option<String>,
    pub upstream_json: Option<String>,
    pub fw_json: Option<String>,
    pub timings_json: String,
    pub trace_json: Option<String>,
    pub edns_json: Option<String>,
    /// How the edge chose `profile` (UI need A-4); `None` when it doesn't say.
    pub selected: Option<String>,
    /// The activation attempt whose published snapshot served this query (#153 §4).
    pub attempt_id: Option<String>,
    /// The boot-monotonic snapshot publication id (#153 §4).
    pub publication_id: Option<i64>,
    /// True when a response-stage temporary allow decided an item of this query (#153 §4).
    pub temp_allowed: bool,
    /// Only the transition replay takes it (decision record 0043): it goes to
    /// [`super::partition::TRANSITION_ONLY`], not `events`.
    pub transition_only: bool,
}

/// One partition's share of a batch.
pub struct StoreJob {
    pub hour: Timestamp,
    pub rows: Vec<EventRow>,
    /// The batch's answers by id (decoded wire), shared by every partition of the batch.
    pub answers: Arc<HashMap<String, Vec<u8>>>,
    /// For transition-only rows (decision record 0043): how many more each attempt's window
    /// keeps. A new row past it is [`StoreOutcome::not_kept`]: its key is kept, its content not.
    /// A duplicate takes no room. Empty: none left for any attempt.
    pub room: HashMap<String, i64>,
}

/// What storing one partition's share did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StoreOutcome {
    /// Rows written now, by index into the job's rows.
    pub stored: Vec<usize>,
    /// Rows already there (a repeated batch), count.
    pub duplicates: usize,
    /// Rows already there (a repeated batch), by index into the job's rows.
    pub duplicate_indices: Vec<usize>,
    /// Input rows with an Edge trace actually retained by this partition.
    pub retained_traces: Vec<usize>,
    /// Rows that failed for a reason of their own.
    pub failed: usize,
    /// Stored rows whose answer neither the batch nor the partition holds.
    pub answer_missing: usize,
    /// Transition-only rows not kept for the replay: past their window's room, or the partition
    /// has no table for them (made by an older release). By index into the job's rows.
    pub not_kept: Vec<usize>,
    /// Per attempt of the job's transition-only rows: how many of its records this partition
    /// holds, kept and not kept (`transition_only_totals`, kept with each new key), whatever this
    /// job added. The window's
    /// counts are these per hour, so a batch sent again after core.db failed to count it still
    /// counts once (decision record 0043). A partition without the table: this job's rows.
    pub totals: std::collections::BTreeMap<String, (i64, i64)>,
    /// Durable `transition_only_totals` recovered from a pre-epoch job's legacy neighbour
    /// partition (`hour_end(job.hour)`), keyed by `(legacy_hour_key, attempt_id)`. Empty for
    /// post-epoch jobs.
    pub legacy_totals: std::collections::BTreeMap<(String, String), (i64, i64)>,
    /// Pre-epoch hours whose effective counts were reduced by canonical-neighbour key overlap and
    /// must replace any stale inflated hour count in `core.db`, keyed by `(hour_key, attempt_id)`.
    /// Empty for post-epoch jobs and whenever no cross-partition overlap exists.
    pub authoritative_totals: std::collections::BTreeMap<(String, String), (i64, i64)>,
    /// True when an adjacent pre-epoch partition was unreadable during post-commit overlap
    /// reconciliation so `core.db` reconciliation must stay dirty and unchecked raw totals were
    /// withheld rather than failing delivery after commit.
    pub overlap_incomplete: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// Not the records' fault (disk full, I/O, …): the batch is retried by the edge.
    #[error("log storage unavailable: {0}")]
    System(String),
}

/// Work on one existing partition, run on the writer thread ([`LogWriter::with_partition`]):
/// `None` when the partition doesn't exist (retention deleted it, or nothing was stored there).
type PartitionFn = Box<dyn FnOnce(Option<&mut Partition>) + Send>;

enum Job {
    Store(StoreJob, oneshot::Sender<Result<StoreOutcome, StoreError>>),
    Delete(Timestamp, Option<u64>, oneshot::Sender<anyhow::Result<()>>),
    Exec(Timestamp, PartitionFn),
    Delivery(Timestamp, PartitionFn),
    Barrier(Option<Timestamp>, oneshot::Sender<u64>),
}

/// The handle to the writer thread.
#[derive(Clone)]
pub struct LogWriter {
    tx: mpsc::Sender<Job>,
    store: LogStore,
}

/// True when an SQLite error is the system's, not the record's.
pub fn is_system_error(e: &rusqlite::Error) -> bool {
    match e {
        rusqlite::Error::SqliteFailure(f, _) => matches!(
            f.code,
            ErrorCode::DiskFull
                | ErrorCode::SystemIoFailure
                | ErrorCode::CannotOpen
                | ErrorCode::DatabaseBusy
                | ErrorCode::DatabaseLocked
                | ErrorCode::ReadOnly
                | ErrorCode::OutOfMemory
                | ErrorCode::NotADatabase
                | ErrorCode::DatabaseCorrupt
                | ErrorCode::FileLockingProtocolFailed
                | ErrorCode::PermissionDenied
        ),
        rusqlite::Error::SqliteSingleThreadedMode | rusqlite::Error::InvalidPath(_) => true,
        _ => false,
    }
}

struct Open {
    hour: Timestamp,
    part: Partition,
    version_sets: HashMap<String, i64>,
}

fn handle_store_job(
    store: &LogStore,
    open: &mut VecDeque<Open>,
    hour_transition_gen: &mut HashMap<Timestamp, u64>,
    j: StoreJob,
) -> Result<StoreOutcome, StoreError> {
    let h = j.hour;
    let has_t_only = j.rows.iter().any(|r| r.transition_only);
    let r = std::panic::catch_unwind(AssertUnwindSafe(|| store_job(store, open, j)))
        .unwrap_or_else(|_| Err(StoreError::System("the log writer panicked".into())));
    if has_t_only {
        let g = hour_transition_gen.entry(h).or_insert(0);
        *g = g.wrapping_add(1);
    }
    r
}

fn handle_delete_job(
    store: &LogStore,
    open: &mut VecDeque<Open>,
    hour_transition_gen: &mut HashMap<Timestamp, u64>,
    hour: Timestamp,
    expected_gen: Option<u64>,
) -> anyhow::Result<()> {
    let cur_gen = hour_transition_gen.get(&hour).copied().unwrap_or(0);
    if expected_gen.is_some_and(|g| g != cur_gen) {
        return Err(anyhow::anyhow!(
            "partition received a transition-only write after pre-delete reconciliation"
        ));
    }
    match persist_overlap_before_delete(store, open, hour) {
        Ok(()) => {
            open.retain(|o| o.hour != hour);
            let del = store.delete(&hour);
            if del.is_ok() {
                hour_transition_gen.remove(&hour);
            }
            del
        }
        Err(e) => {
            tracing::warn!(
                hour = %hour,
                error = %format!("{e:#}"),
                "cannot persist pre-epoch overlap deductions; deferring partition delete"
            );
            Err(e)
        }
    }
}

fn run_writer_loop(store: LogStore, mut rx: mpsc::Receiver<Job>) {
    let mut open: VecDeque<Open> = VecDeque::new();
    let mut deferred = None;
    let mut hour_transition_gen: HashMap<Timestamp, u64> = HashMap::new();
    loop {
        // Only one optional chunk can be in flight. Service normal work
        // first, including jobs that arrived after the optional chunk.
        let job = if deferred.is_some() {
            rx.try_recv().ok().or_else(|| deferred.take())
        } else {
            rx.blocking_recv()
        };
        let Some(job) = job else { break };
        if matches!(job, Job::Delivery(..)) && deferred.is_none() && !rx.is_empty() {
            deferred = Some(job);
            continue;
        }
        match job {
            Job::Store(j, reply) => {
                let r = handle_store_job(&store, &mut open, &mut hour_transition_gen, j);
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort channel send; receiver may have dropped"
                )]
                let _ = reply.send(r);
            }
            Job::Delete(hour, expected_gen, reply) => {
                let res = handle_delete_job(&store, &mut open, &mut hour_transition_gen, hour, expected_gen);
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort channel send; receiver may have dropped"
                )]
                let _ = reply.send(res);
            }
            Job::Exec(hour, f) | Job::Delivery(hour, f) => {
                run_partition_job(&store, &mut open, hour, f);
            }
            Job::Barrier(hour, reply) => {
                if let Some(Job::Delivery(dh, df)) = deferred.take() {
                    run_partition_job(&store, &mut open, dh, df);
                }
                let cur_gen = hour
                    .and_then(|h| hour_transition_gen.get(&h).copied())
                    .unwrap_or(0);
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort barrier reply; caller may have dropped"
                )]
                let _ = reply.send(cur_gen);
            }
        }
    }
}

impl LogWriter {
    /// Starts the writer thread for the partitions under `store`.
    pub fn start(store: LogStore) -> anyhow::Result<Self> {
        let (tx, rx) = mpsc::channel::<Job>(QUEUE);
        let s2 = store.clone();
        std::thread::Builder::new()
            .name("log-writer".into())
            .spawn(move || run_writer_loop(s2, rx))?;
        Ok(Self { tx, store })
    }

    pub fn store(&self) -> &LogStore {
        &self.store
    }

    /// Waits until every job already queued on the writer thread has completed (FIFO barrier).
    pub(crate) async fn flush(&self) -> Result<(), StoreError> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(Job::Barrier(None, tx))
            .await
            .map_err(|_| StoreError::System("the log writer is stopped".into()))?;
        rx.await
            .map(|_| ())
            .map_err(|_| StoreError::System("the log writer stopped before barrier".into()))
    }

    /// FIFO barrier returning `hour`'s transition-only write generation so retention can verify no
    /// late transition-only store modified `hour` between pre-delete reconciliation and unlink.
    pub(crate) async fn flush_hour_gen(&self, hour: Timestamp) -> Result<u64, StoreError> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(Job::Barrier(Some(hour), tx))
            .await
            .map_err(|_| StoreError::System("the log writer is stopped".into()))?;
        rx.await
            .map_err(|_| StoreError::System("the log writer stopped before barrier".into()))
    }

    /// Stores one partition's share of a batch; returns once it is durable.
    pub async fn write(&self, job: StoreJob) -> Result<StoreOutcome, StoreError> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(Job::Store(job, tx))
            .await
            .map_err(|_| StoreError::System("the log writer stopped".into()))?;
        rx.await
            .map_err(|_| StoreError::System("the log writer stopped".into()))?
    }

    /// Runs `f` on the writer thread with the partition of `hour`, if it exists (`Ok(None)`
    /// otherwise; never creates one): the analysis writes its results and markers through the
    /// same thread that stores batches, so they never contend for a partition's lock (core.md §6:
    /// analysis never delays ingest beyond its turn on the writer). `f` should be short: one
    /// transaction of one batch's results.
    pub async fn with_partition<T, F>(&self, hour: Timestamp, f: F) -> anyhow::Result<Option<T>>
    where
        T: Send + 'static,
        F: FnOnce(&mut Partition) -> anyhow::Result<T> + Send + 'static,
    {
        self.partition_job(hour, f, Job::Exec).await
    }

    /// Runs a marker update once queued primary and analysis work has had its turn.
    pub(super) async fn with_idle_partition<T, F>(&self, hour: Timestamp, f: F) -> anyhow::Result<Option<T>>
    where
        T: Send + 'static,
        F: FnOnce(&mut Partition) -> anyhow::Result<T> + Send + 'static,
    {
        self.partition_job(hour, f, Job::Delivery).await
    }

    async fn partition_job<T, F>(
        &self,
        hour: Timestamp,
        f: F,
        make_job: fn(Timestamp, PartitionFn) -> Job,
    ) -> anyhow::Result<Option<T>>
    where
        T: Send + 'static,
        F: FnOnce(&mut Partition) -> anyhow::Result<T> + Send + 'static,
    {
        let (tx, rx) = oneshot::channel::<anyhow::Result<Option<T>>>();
        let job: PartitionFn = Box::new(move |p| {
            let r = match p {
                Some(p) => f(p).map(Some),
                None => Ok(None),
            };
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort channel send; receiver may have dropped"
            )]
            let _ = tx.send(r);
        });
        self.tx
            .send(make_job(hour, job))
            .await
            .map_err(|_| anyhow::anyhow!("the log writer stopped"))?;
        rx.await
            .map_err(|_| anyhow::anyhow!("the log writer failed the job"))?
    }

    /// Deletes a whole partition (retention), closing it first.
    pub async fn delete(&self, hour: Timestamp) -> anyhow::Result<()> {
        self.delete_checked(hour, None).await
    }

    /// Deletes a partition only if its transition-only write generation still matches
    /// `expected_gen`, preventing unlinking a late store that arrived after pre-delete reconcile.
    pub(crate) async fn delete_if_unchanged(&self, hour: Timestamp, expected_gen: u64) -> anyhow::Result<()> {
        self.delete_checked(hour, Some(expected_gen)).await
    }

    async fn delete_checked(&self, hour: Timestamp, expected_gen: Option<u64>) -> anyhow::Result<()> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(Job::Delete(hour, expected_gen, tx))
            .await
            .map_err(|_| anyhow::anyhow!("the log writer stopped"))?;
        rx.await.map_err(|_| anyhow::anyhow!("the log writer stopped"))?
    }
}

fn open_partition<'a>(
    store: &LogStore,
    open: &'a mut VecDeque<Open>,
    hour: Timestamp,
) -> Result<&'a mut Open, StoreError> {
    if let Some(o) = take_open(open, hour) {
        return Ok(open.push_front_mut(o));
    }
    let part = store
        .open(&hour, true)
        .map_err(|e| StoreError::System(format!("{e:#}")))?
        .ok_or_else(|| StoreError::System("partition missing".into()))?;
    Ok(push_open(open, hour, part))
}

/// Takes `hour`'s partition out of the open ones, if it is open.
fn take_open(open: &mut VecDeque<Open>, hour: Timestamp) -> Option<Open> {
    let i = open.iter().position(|o| o.hour == hour)?;
    open.remove(i)
}

/// Makes `part` the most recently used open partition, closing the least recently used one
/// beyond [`OPEN_PARTITIONS`].
fn push_open(open: &mut VecDeque<Open>, hour: Timestamp, part: Partition) -> &mut Open {
    open.truncate(OPEN_PARTITIONS.saturating_sub(1));
    open.push_front_mut(Open {
        hour,
        part,
        version_sets: HashMap::new(),
    })
}

fn run_partition_job(store: &LogStore, open: &mut VecDeque<Open>, hour: Timestamp, f: PartitionFn) {
    // A panic in `f` drops its reply sender: the caller sees an error.
    #[expect(
        clippy::let_underscore_must_use,
        reason = "panic intentionally contained to protect worker loop"
    )]
    let _ = std::panic::catch_unwind(AssertUnwindSafe(|| match open_existing(store, open, hour) {
        Some(o) => f(Some(&mut o.part)),
        None => f(None),
    }));
}

/// The open partition of `hour`, opening it if its file exists and is initialized; `None` when
/// there is none (keeps a crashed 0-table file out of the writer cache until `open_partition`
/// initializes `LOG_SCHEMA`).
fn open_existing<'a>(
    store: &LogStore,
    open: &'a mut VecDeque<Open>,
    hour: Timestamp,
) -> Option<&'a mut Open> {
    if let Some(o) = take_open(open, hour) {
        return Some(open.push_front_mut(o));
    }
    let part = match store.open(&hour, false) {
        Ok(Some(p)) if p.has_table("events") => p,
        Ok(Some(_)) | Ok(None) => return None,
        Err(e) => {
            tracing::warn!(hour = %hour, error = %format!("{e:#}"), "cannot open a log partition");
            return None;
        }
    };
    Some(push_open(open, hour, part))
}

fn sys(e: rusqlite::Error) -> StoreError {
    StoreError::System(e.to_string())
}

enum RowOutcome {
    Inserted {
        missing: bool,
        traced: bool,
    },
    Duplicate {
        traced: bool,
    },
    /// A transition-only row not kept: past its window's room (its key is kept, so it counts
    /// once), or the partition lacks the table (an older release made it).
    NotKept,
}

impl StoreOutcome {
    fn record(&mut self, index: usize, row: RowOutcome) {
        let traced = match row {
            RowOutcome::Inserted { missing, traced } => {
                self.stored.push(index);
                self.answer_missing += usize::from(missing);
                traced
            }
            RowOutcome::Duplicate { traced } => {
                self.duplicates += 1;
                self.duplicate_indices.push(index);
                traced
            }
            RowOutcome::NotKept => {
                self.not_kept.push(index);
                false
            }
        };
        if traced {
            self.retained_traces.push(index);
        }
    }
}

/// The partition's id of `row`'s version set, inserting it when new.
fn version_set_id(o: &mut Open, row: &EventRow) -> rusqlite::Result<i64> {
    if let Some(id) = o.version_sets.get(&row.versions_blake3) {
        return Ok(*id);
    }
    let p = &o.part;
    p.insert(
        "version_sets",
        &[
            ("blake3", &row.versions_blake3),
            ("versions_json", &row.versions_json),
        ],
        true,
    )?;
    let id: i64 = p.conn.query_row(
        "SELECT id FROM version_sets WHERE blake3 = ?1",
        [&row.versions_blake3],
        |r| r.get(0),
    )?;
    if o.version_sets.len() >= VERSION_SET_CACHE {
        o.version_sets.clear();
    }
    o.version_sets.insert(row.versions_blake3.clone(), id);
    Ok(id)
}

/// Stores a record only the transition replay takes (decision record 0043) in
/// [`super::partition::TRANSITION_ONLY`]: the `events` columns the replay reads, its answer's
/// wire in the row (so the row's deletion takes it), no waterfall and nothing in `answers`. The
/// key goes in first, so a duplicate takes none of `room`; past it the row is not kept. A
/// partition without the table (made by an older release) keeps none.
fn insert_transition_row(
    o: &mut Open,
    row: &EventRow,
    answers: &HashMap<String, Vec<u8>>,
    room: &mut HashMap<String, i64>,
) -> rusqlite::Result<RowOutcome> {
    use super::partition::TRANSITION_ONLY;
    if !o.part.has_table(TRANSITION_ONLY)
        || !o.part.has_table("transition_only_seen")
        || !o.part.has_table("transition_only_totals")
    {
        return Ok(RowOutcome::NotKept);
    }
    let Some(attempt_id) = row.attempt_id.as_deref() else {
        return Ok(RowOutcome::NotKept);
    };
    let has_room = room.get(attempt_id).is_some_and(|n| *n > 0);
    // Keyed in `transition_only_seen`, which keeps the key when the row goes once its window is
    // checked, so a batch sent again after that is still a duplicate, and says whether the
    // window kept it.
    if o.part
        .conn
        .prepare_cached(
            "INSERT OR IGNORE INTO transition_only_seen (edge_id, boot, seq, attempt_id, kept)
             VALUES (?1, ?2, ?3, ?4, ?5)",
        )?
        .execute(rusqlite::params![
            row.edge_id,
            row.boot,
            row.seq,
            attempt_id,
            has_room
        ])?
        == 0
    {
        return Ok(RowOutcome::Duplicate { traced: false });
    }
    o.part
        .conn
        .prepare_cached(
            "INSERT INTO transition_only_totals (edge_id, attempt_id, kept, not_kept)
             VALUES (?1, ?2, ?3, 1 - ?3)
             ON CONFLICT (edge_id, attempt_id) DO UPDATE SET
                 kept = kept + excluded.kept,
                 not_kept = not_kept + excluded.not_kept",
        )?
        .execute(rusqlite::params![row.edge_id, attempt_id, i64::from(has_room)])?;
    match room.get_mut(attempt_id) {
        Some(n) if *n > 0 => *n -= 1,
        _ => return Ok(RowOutcome::NotKept),
    }
    let vs_id = version_set_id(o, row)?;
    let p = &o.part;
    let answer_wire = row.answer_id.as_ref().and_then(|aid| answers.get(aid));
    let answer_missing = match (&row.answer_id, answer_wire) {
        (Some(aid), None) => !p
            .conn
            .prepare_cached("SELECT 1 FROM answers WHERE id = ?1")?
            .exists([aid])?,
        _ => false,
    };
    let truncated = row.truncated as i64;
    let tc = row.tc as i64;
    let do_ = row.client_do as i64;
    let missing = answer_missing as i64;
    let temp_allowed = row.temp_allowed as i64;
    let values: Vec<(&str, &dyn ToSql)> = vec![
        ("edge_id", &row.edge_id),
        ("boot", &row.boot),
        ("seq", &row.seq),
        ("ts", &row.ts),
        ("version_set", &vs_id),
        ("listener", &row.listener),
        ("proto", &row.proto),
        ("client_ip", &row.client_ip),
        ("device", &row.device),
        ("profile", &row.profile),
        ("qname", &row.qname),
        ("qtype", &row.qtype),
        ("rcode", &row.rcode),
        ("decision", &row.decision),
        ("step", &row.step),
        ("bundle", &row.bundle),
        ("rule_key", &row.rule_key),
        ("match_kind", &row.match_kind),
        ("stage", &row.stage),
        ("block_id", &row.block_id),
        ("reason_json", &row.reason_json),
        ("answers_json", &row.answers_json),
        ("targets_json", &row.targets_json),
        ("truncated", &truncated),
        ("response", &row.response),
        ("tc", &tc),
        ("answer_id", &row.answer_id),
        ("answer_wire", &answer_wire),
        ("received_at", &row.received_at),
        ("age_s", &row.age_s),
        ("answer_missing", &missing),
        ("client_do", &do_),
        ("cname_json", &row.cname_json),
        ("lookups_json", &row.lookups_json),
        ("cold_unchecked_json", &row.cold_unchecked_json),
        ("upstream_json", &row.upstream_json),
        ("fw_json", &row.fw_json),
        ("timings_json", &row.timings_json),
        ("edns_json", &row.edns_json),
        ("selected", &row.selected),
        ("attempt_id", &row.attempt_id),
        ("publication_id", &row.publication_id),
        ("temp_allowed", &temp_allowed),
    ];
    p.insert(TRANSITION_ONLY, &values, false)?;
    Ok(RowOutcome::Inserted {
        missing: answer_missing,
        traced: false,
    })
}

fn insert_row(
    o: &mut Open,
    row: &EventRow,
    answers: &HashMap<String, Vec<u8>>,
    room: &mut HashMap<String, i64>,
) -> rusqlite::Result<RowOutcome> {
    if row.transition_only {
        return insert_transition_row(o, row, answers, room);
    }
    let p = &o.part;
    let traced = row.trace_json.is_some() && p.has_column("events", "trace_json");
    let duplicate = if traced {
        "SELECT trace_json IS NOT NULL FROM events WHERE edge_id=?1 AND boot=?2 AND seq=?3"
    } else {
        "SELECT 0 FROM events WHERE edge_id=?1 AND boot=?2 AND seq=?3"
    };
    if let Some(traced) = p
        .conn
        .prepare_cached(duplicate)?
        .query_row(rusqlite::params![row.edge_id, row.boot, row.seq], |r| r.get(0))
        .optional()?
    {
        return Ok(RowOutcome::Duplicate { traced });
    }
    let vs_id = version_set_id(o, row)?;
    let p = &o.part;
    // The answer goes into this record's partition, whatever its own time (core.md §6).
    let mut answer_missing = false;
    if let Some(aid) = &row.answer_id {
        match answers.get(aid) {
            Some(wire) => {
                p.insert("answers", &[("id", aid), ("wire", wire)], true)?;
            }
            None => {
                answer_missing = !p
                    .conn
                    .prepare_cached("SELECT 1 FROM answers WHERE id = ?1")?
                    .exists([aid])?;
            }
        }
    }
    let truncated = row.truncated as i64;
    let tc = row.tc as i64;
    let do_ = row.client_do as i64;
    let missing = answer_missing as i64;
    let temp_allowed = row.temp_allowed as i64;
    let values: Vec<(&str, &dyn ToSql)> = vec![
        ("edge_id", &row.edge_id),
        ("boot", &row.boot),
        ("seq", &row.seq),
        ("ts", &row.ts),
        ("version_set", &vs_id),
        ("listener", &row.listener),
        ("proto", &row.proto),
        ("client_ip", &row.client_ip),
        ("device", &row.device),
        ("profile", &row.profile),
        ("qname", &row.qname),
        ("qtype", &row.qtype),
        ("rcode", &row.rcode),
        ("decision", &row.decision),
        ("step", &row.step),
        ("bundle", &row.bundle),
        ("rule_key", &row.rule_key),
        ("match_kind", &row.match_kind),
        ("stage", &row.stage),
        ("block_id", &row.block_id),
        ("reason_json", &row.reason_json),
        ("answers_json", &row.answers_json),
        ("targets_json", &row.targets_json),
        ("truncated", &truncated),
        ("response", &row.response),
        ("tc", &tc),
        ("answer_id", &row.answer_id),
        ("received_at", &row.received_at),
        ("age_s", &row.age_s),
        ("answer_missing", &missing),
        ("client_do", &do_),
        ("cname_json", &row.cname_json),
        ("lookups_json", &row.lookups_json),
        ("cold_unchecked_json", &row.cold_unchecked_json),
        ("upstream_json", &row.upstream_json),
        ("fw_json", &row.fw_json),
        ("timings_json", &row.timings_json),
        ("trace_json", &row.trace_json),
        ("edns_json", &row.edns_json),
        ("selected", &row.selected),
        ("attempt_id", &row.attempt_id),
        ("publication_id", &row.publication_id),
        ("temp_allowed", &temp_allowed),
    ];
    p.insert("events", &values, false)?;
    Ok(RowOutcome::Inserted {
        missing: answer_missing,
        traced,
    })
}

/// Runs `f` in one transaction on the partition (explicit `BEGIN`/`COMMIT`, so `f` may borrow
/// the partition mutably), rolling back on error.
fn in_tx<T>(o: &mut Open, f: impl FnOnce(&mut Open) -> rusqlite::Result<T>) -> rusqlite::Result<T> {
    o.part.conn.execute_batch("BEGIN IMMEDIATE")?;
    match f(o) {
        Ok(v) => match o.part.conn.execute_batch("COMMIT") {
            Ok(()) => Ok(v),
            Err(e) => {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort transaction rollback after error"
                )]
                let _ = o.part.conn.execute_batch("ROLLBACK");
                Err(e)
            }
        },
        Err(e) => {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort transaction rollback after error"
            )]
            let _ = o.part.conn.execute_batch("ROLLBACK");
            Err(e)
        }
    }
}

/// [`StoreOutcome::totals`] for the transition-only rows of `rows`, read after they are stored.
fn transition_totals(
    part: &Partition,
    rows: &[EventRow],
    out: &StoreOutcome,
) -> rusqlite::Result<std::collections::BTreeMap<String, (i64, i64)>> {
    let mut totals = std::collections::BTreeMap::new();
    let attempts: std::collections::BTreeSet<(&str, &str)> = rows
        .iter()
        .filter(|r| r.transition_only)
        .filter_map(|r| Some((r.edge_id.as_str(), r.attempt_id.as_deref()?)))
        .collect();
    if attempts.is_empty() {
        return Ok(totals);
    }
    if !part.has_table("transition_only_totals") {
        // Nothing records them here: what this job brought, not kept.
        for &i in &out.not_kept {
            if let Some(aid) = rows.get(i).and_then(|r| r.attempt_id.clone()) {
                totals.entry(aid).or_insert((0, 0)).1 += 1;
            }
        }
        return Ok(totals);
    }
    let mut st = part.conn.prepare_cached(
        "SELECT kept, not_kept FROM transition_only_totals WHERE edge_id = ?1 AND attempt_id = ?2",
    )?;
    for (edge, aid) in attempts {
        let n = st
            .query_row(rusqlite::params![edge, aid], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()?
            .unwrap_or((0, 0));
        totals.insert(aid.to_string(), n);
    }
    Ok(totals)
}

fn prev_partition_raw_total(
    prev_part: &Partition,
    edge: &str,
    attempt_id: &str,
    fallback: (i64, i64),
) -> rusqlite::Result<Option<(i64, i64)>> {
    if !prev_part.has_table("transition_only_totals") {
        return Ok(Some((fallback.0.saturating_add(fallback.1), 0)));
    }
    let Some(t) = prev_part
        .conn
        .prepare_cached(
            "SELECT kept, not_kept FROM transition_only_totals WHERE edge_id = ?1 AND attempt_id = ?2",
        )?
        .query_row(rusqlite::params![edge, attempt_id], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))
        })
        .optional()?
    else {
        return Ok(None);
    };
    Ok((t.0 > 0 || t.1 > 0).then_some(t))
}

fn count_seen_overlap(
    outer: &Partition,
    inner: &Partition,
    edge: &str,
    attempt_id: &str,
    outer_is_current: bool,
) -> rusqlite::Result<(i64, i64, i64)> {
    let mut kept_overlap = 0i64;
    let mut not_kept_overlap = 0i64;
    let mut prev_not_kept_overlap = 0i64;
    let mut st = outer.conn.prepare_cached(
        "SELECT boot, seq, kept FROM transition_only_seen INDEXED BY transition_only_seen_attempt
         WHERE edge_id = ?1 AND attempt_id = ?2",
    )?;
    let mut probe = inner.conn.prepare_cached(
        "SELECT kept FROM transition_only_seen WHERE edge_id = ?1 AND boot = ?2 AND seq = ?3",
    )?;
    let mut rows = st.query(rusqlite::params![edge, attempt_id])?;
    while let Some(r) = rows.next()? {
        let boot: String = r.get(0)?;
        let seq: i64 = r.get(1)?;
        let outer_kept: i64 = r.get(2)?;
        let Some(inner_kept) = probe
            .query_row(rusqlite::params![edge, boot, seq], |pr| pr.get::<_, i64>(0))
            .optional()?
        else {
            continue;
        };
        let (cur_kept, prev_kept) = if outer_is_current {
            (outer_kept, inner_kept)
        } else {
            (inner_kept, outer_kept)
        };
        if cur_kept != 0 && prev_kept != 0 {
            kept_overlap = kept_overlap.saturating_add(1);
        } else if cur_kept == 0 {
            not_kept_overlap = not_kept_overlap.saturating_add(1);
        } else {
            // Canonical partition recorded `kept = 0` while the legacy copy was kept and will be
            // replayed: deduct the canonical `not_kept` so the key is counted once as kept only.
            prev_not_kept_overlap = prev_not_kept_overlap.saturating_add(1);
        }
    }
    Ok((kept_overlap, not_kept_overlap, prev_not_kept_overlap))
}

type StoredDeduct = (i64, i64, i64);

fn has_deduct_columns(part: &Partition) -> bool {
    part.has_column("transition_only_totals", "kept_deduct")
        && part.has_column("transition_only_totals", "not_kept_deduct")
        && part.has_column("transition_only_totals", "next_not_kept_deduct")
}

/// Reads persisted directional cross-partition overlap deductions
/// `(kept_deduct, prev_not_kept_deduct, next_not_kept_deduct)` from `part`'s
/// `transition_only_totals` (returns `(0, 0, 0)` on schema <= 7 or missing rows). Refreshes
/// cached column metadata if another connection lazily migrated `part` since it was opened.
pub(crate) fn read_stored_deduct(
    part: &mut Partition,
    edge: &str,
    attempt_id: &str,
) -> anyhow::Result<StoredDeduct> {
    if !part.has_table("transition_only_totals") {
        return Ok((0, 0, 0));
    }
    if !has_deduct_columns(part) {
        let ver: i64 = part.conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        let ver_u32 = u32::try_from(ver).unwrap_or(0);
        if ver_u32 >= super::partition::LOG_SCHEMA_VERSION {
            part.schema_version = ver_u32;
            part.refresh_columns()?;
        }
        if !has_deduct_columns(part) {
            return Ok((0, 0, 0));
        }
    }
    Ok(part
        .conn
        .prepare_cached(
            "SELECT kept_deduct, not_kept_deduct, next_not_kept_deduct FROM transition_only_totals
             WHERE edge_id = ?1 AND attempt_id = ?2",
        )?
        .query_row(rusqlite::params![edge, attempt_id], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?))
        })
        .optional()?
        .unwrap_or((0, 0, 0)))
}

/// Persists monotonic directional overlap deductions
/// `(kept_deduct, prev_not_kept_deduct, next_not_kept_deduct)` on `part`'s
/// `transition_only_totals` row (migrating schema-7 partitions lazily in place).
pub(crate) fn persist_stored_deduct(
    part: &mut Partition,
    edge: &str,
    attempt_id: &str,
    deduct: StoredDeduct,
) -> anyhow::Result<()> {
    let (kept_d, prev_nk_d, next_nk_d) = deduct;
    if (kept_d <= 0 && prev_nk_d <= 0 && next_nk_d <= 0) || !part.has_table("transition_only_totals") {
        return Ok(());
    }
    part.ensure_transition_deduct_columns()?;
    part.conn
        .prepare_cached(
            "UPDATE transition_only_totals
             SET kept_deduct = max(kept_deduct, ?3),
                 not_kept_deduct = max(not_kept_deduct, ?4),
                 next_not_kept_deduct = max(next_not_kept_deduct, ?5)
             WHERE edge_id = ?1 AND attempt_id = ?2",
        )?
        .execute(rusqlite::params![edge, attempt_id, kept_d, prev_nk_d, next_nk_d])?;
    Ok(())
}

type TransitionCounts = (i64, i64);
type LivePairOverlap = (i64, i64, i64, Option<TransitionCounts>);
type EffectiveOverlap = (TransitionCounts, Option<TransitionCounts>);

fn live_pair_overlap(
    part: &Partition,
    prev: &Partition,
    edge: &str,
    attempt_id: &str,
    raw: TransitionCounts,
) -> rusqlite::Result<LivePairOverlap> {
    if !part.has_table("transition_only_seen") || !prev.has_table("transition_only_seen") {
        return Ok((0, 0, 0, None));
    }
    let Some(prev_raw) = prev_partition_raw_total(prev, edge, attempt_id, raw)? else {
        return Ok((0, 0, 0, None));
    };
    let part_total = raw.0.saturating_add(raw.1);
    let prev_total = prev_raw.0.saturating_add(prev_raw.1);
    let (k, nk, pnk) = if part_total <= prev_total {
        count_seen_overlap(part, prev, edge, attempt_id, true)?
    } else {
        count_seen_overlap(prev, part, edge, attempt_id, false)?
    };
    Ok((k, nk, pnk, Some(prev_raw)))
}

/// Computes effective `(kept, not_kept)` for `part` using both live overlap against `prev_part`
/// (when present) and any persisted `(kept_deduct, not_kept_deduct)` surviving deletion of an
/// adjacent partition. Persists newly discovered deductions to `part` (and reverse `not_kept`
/// deductions to `prev_part`), returning `(effective_cur, optional_effective_prev_override)`.
pub(crate) fn effective_totals_with_overlap(
    part: &mut Partition,
    prev_part: Option<&mut Partition>,
    edge: &str,
    attempt_id: &str,
    raw: TransitionCounts,
) -> anyhow::Result<EffectiveOverlap> {
    if raw.0 <= 0 && raw.1 <= 0 {
        return Ok((raw, None));
    }
    let stored = read_stored_deduct(part, edge, attempt_id)?;
    let Some(prev) = prev_part else {
        let total_nk_d = stored.1.saturating_add(stored.2);
        let eff = (
            raw.0.saturating_sub(stored.0).max(0),
            raw.1.saturating_sub(total_nk_d).max(0),
        );
        return Ok((eff, None));
    };
    let (live_k, live_nk, live_prev_nk, prev_raw) = live_pair_overlap(part, prev, edge, attempt_id, raw)?;
    let next_stored = (stored.0.max(live_k), stored.1.max(live_nk), stored.2);
    if next_stored != stored {
        persist_stored_deduct(part, edge, attempt_id, next_stored)?;
    }
    let prev_override = if live_prev_nk > 0
        && let Some(prev_raw) = prev_raw
    {
        let prev_stored = read_stored_deduct(prev, edge, attempt_id)?;
        let prev_next = (prev_stored.0, prev_stored.1, prev_stored.2.max(live_prev_nk));
        if prev_next != prev_stored {
            persist_stored_deduct(prev, edge, attempt_id, prev_next)?;
        }
        let prev_nk_total = prev_next.1.saturating_add(prev_next.2);
        Some((
            prev_raw.0.saturating_sub(prev_next.0).max(0),
            prev_raw.1.saturating_sub(prev_nk_total).max(0),
        ))
    } else {
        None
    };
    let cur_nk_total = next_stored.1.saturating_add(next_stored.2);
    let eff = (
        raw.0.saturating_sub(next_stored.0).max(0),
        raw.1.saturating_sub(cur_nk_total).max(0),
    );
    Ok((eff, prev_override))
}

fn persist_pair_overlaps(cur: &mut Partition, prev: &mut Partition) -> anyhow::Result<()> {
    if !cur.has_table("transition_only_totals")
        || !cur.has_table("transition_only_seen")
        || !prev.has_table("transition_only_seen")
    {
        return Ok(());
    }
    let entries: Vec<(String, String, (i64, i64))> = {
        let mut st = cur
            .conn
            .prepare_cached("SELECT edge_id, attempt_id, kept, not_kept FROM transition_only_totals")?;
        st.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                (r.get::<_, i64>(2)?, r.get::<_, i64>(3)?),
            ))
        })?
        .collect::<rusqlite::Result<_>>()?
    };
    for (edge, aid, raw) in entries {
        let _ = effective_totals_with_overlap(cur, Some(prev), &edge, &aid, raw)?;
    }
    Ok(())
}

/// True when an adjacent pre-epoch/epoch partition exists on disk (or in the writer cache) that
/// could share overlap keys with `hour`.
pub(crate) fn has_pre_epoch_neighbor_on_disk(store: &LogStore, hour: Timestamp) -> anyhow::Result<bool> {
    if hour > Timestamp::UNIX_EPOCH {
        return Ok(false);
    }
    if hour < Timestamp::UNIX_EPOCH {
        let next_h = super::partition::hour_end(&hour);
        if store.path_for(&next_h).try_exists()? {
            return Ok(true);
        }
    }
    if let Some(prev_h) = super::record::prev_pre_epoch_hour(hour)
        && store.path_for(&prev_h).try_exists()?
    {
        return Ok(true);
    }
    Ok(false)
}

fn has_surviving_pre_epoch_neighbor(
    store: &LogStore,
    open: &VecDeque<Open>,
    hour: Timestamp,
) -> anyhow::Result<bool> {
    if hour > Timestamp::UNIX_EPOCH {
        return Ok(false);
    }
    if hour < Timestamp::UNIX_EPOCH {
        let next_h = super::partition::hour_end(&hour);
        if open.iter().any(|o| o.hour == next_h) || store.path_for(&next_h).try_exists()? {
            return Ok(true);
        }
    }
    if let Some(prev_h) = super::record::prev_pre_epoch_hour(hour)
        && (open.iter().any(|o| o.hour == prev_h) || store.path_for(&prev_h).try_exists()?)
    {
        return Ok(true);
    }
    Ok(false)
}

/// True when `e` is a transient SQLite lock/busy failure where deferring and retrying on a later
/// pass can succeed, as opposed to a persistent unreadable/corrupt partition file.
pub(crate) fn is_transient_sqlite_err(e: &anyhow::Error) -> bool {
    e.chain().any(|cause| {
        matches!(
            cause.downcast_ref::<rusqlite::Error>(),
            Some(rusqlite::Error::SqliteFailure(code, _))
                if matches!(
                    code.code,
                    rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked
                )
        )
    })
}

fn try_persist_neighbor_overlap(
    hour: Timestamp,
    neighbor: Timestamp,
    res: anyhow::Result<()>,
) -> anyhow::Result<()> {
    match res {
        Ok(()) => Ok(()),
        Err(e) if is_transient_sqlite_err(&e) => Err(e),
        Err(e) => {
            tracing::warn!(
                hour = %hour,
                neighbor = %neighbor,
                error = %format!("{e:#}"),
                "skipping overlap persistence onto unreadable adjacent pre-epoch partition so expired partition can be deleted"
            );
            Ok(())
        }
    }
}

/// Before retention deletes a partition at or before the Unix epoch, persists any cross-partition
/// overlap deductions onto its surviving pre-epoch neighbour(s) so subsequent writes, reopen
/// reconciliation, and replay never double-count duplicates after either file is removed.
/// Skips opening `hour` when no adjacent neighbour exists so an unreadable isolated expired file
/// can still be deleted cleanly, and degrades conservatively when an adjacent neighbour has a
/// persistent read failure so readable expired data still honors log expiry.
fn persist_overlap_before_delete(
    store: &LogStore,
    open: &mut VecDeque<Open>,
    hour: Timestamp,
) -> anyhow::Result<()> {
    if !has_surviving_pre_epoch_neighbor(store, open, hour)? {
        open.retain(|o| o.hour != hour);
        return Ok(());
    }
    open.retain(|o| o.hour != hour);
    let Some(mut dying) = store.open(&hour, false)? else {
        return Ok(());
    };
    if hour < Timestamp::UNIX_EPOCH {
        let next_h = super::partition::hour_end(&hour);
        let res = if let Some(o) = open.iter_mut().find(|o| o.hour == next_h) {
            persist_pair_overlaps(&mut o.part, &mut dying)
        } else {
            store.open(&next_h, false).and_then(|opt| match opt {
                Some(mut next_p) => persist_pair_overlaps(&mut next_p, &mut dying),
                None => Ok(()),
            })
        };
        try_persist_neighbor_overlap(hour, next_h, res)?;
    }
    if let Some(prev_h) = super::record::prev_pre_epoch_hour(hour) {
        let res = if let Some(o) = open.iter_mut().find(|o| o.hour == prev_h) {
            persist_pair_overlaps(&mut dying, &mut o.part)
        } else {
            store.open(&prev_h, false).and_then(|opt| match opt {
                Some(mut prev_p) => persist_pair_overlaps(&mut dying, &mut prev_p),
                None => Ok(()),
            })
        };
        try_persist_neighbor_overlap(hour, prev_h, res)?;
    }
    Ok(())
}

/// Reads durable `transition_only_totals` for `(edge, attempts)` from `part` without creating
/// rows or attributing current-batch counts on older schemas without the table.
pub(crate) fn transition_only_totals_for_attempts(
    part: &Partition,
    edge: &str,
    attempts: &[String],
) -> rusqlite::Result<std::collections::BTreeMap<String, (i64, i64)>> {
    let mut totals = std::collections::BTreeMap::new();
    if attempts.is_empty() || !part.has_table("transition_only_totals") {
        return Ok(totals);
    }
    let mut st = part.conn.prepare_cached(
        "SELECT kept, not_kept FROM transition_only_totals WHERE edge_id = ?1 AND attempt_id = ?2",
    )?;
    for aid in attempts {
        if let Some((kept, not_kept)) = st
            .query_row(rusqlite::params![edge, aid], |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))
            })
            .optional()?
            && (kept > 0 || not_kept > 0)
        {
            totals.insert(aid.clone(), (kept, not_kept));
        }
    }
    Ok(totals)
}

fn find_two_open_mut(
    open: &mut VecDeque<Open>,
    h1: Timestamp,
    h2: Timestamp,
) -> (Option<&mut Partition>, Option<&mut Partition>) {
    let mut p1 = None;
    let mut p2 = None;
    for o in open.iter_mut() {
        if o.hour == h1 {
            p1 = Some(&mut o.part);
        } else if o.hour == h2 {
            p2 = Some(&mut o.part);
        }
    }
    (p1, p2)
}

fn withhold_unchecked_totals(
    attempts: &std::collections::BTreeSet<(&str, &str)>,
    hk: &str,
    neighbor_hk: &str,
    out: &mut StoreOutcome,
) {
    out.overlap_incomplete = true;
    for &(_, aid) in attempts {
        out.totals.remove(aid);
        out.authoritative_totals
            .remove(&(hk.to_string(), aid.to_string()));
        out.authoritative_totals
            .remove(&(neighbor_hk.to_string(), aid.to_string()));
        out.legacy_totals
            .remove(&(neighbor_hk.to_string(), aid.to_string()));
    }
}

fn deduct_store_job_prev_overlap(
    store: &LogStore,
    open: &mut VecDeque<Open>,
    hour: Timestamp,
    prev_hour: Timestamp,
    attempts: &std::collections::BTreeSet<(&str, &str)>,
    out: &mut StoreOutcome,
) -> Result<(), StoreError> {
    let (cur_cached, prev_cached) = find_two_open_mut(open, hour, prev_hour);
    let Some(cur_part) = cur_cached else {
        return Ok(());
    };
    let hk = super::partition::hour_key(&hour);
    let prev_hk = super::partition::hour_key(&prev_hour);
    let mut prev_opened = if prev_cached.is_none() {
        match store.open(&prev_hour, false) {
            Ok(p) => p,
            Err(e) => {
                tracing::warn!(
                    hour = %hk,
                    prev_hour = %prev_hk,
                    error = %format!("{e:#}"),
                    "predecessor partition unreadable after commit; withholding unchecked totals and keeping reconciliation dirty"
                );
                withhold_unchecked_totals(attempts, &hk, &prev_hk, out);
                return Ok(());
            }
        }
    } else {
        None
    };
    let mut prev_ref = prev_cached.or(prev_opened.as_mut());
    for (edge, aid) in attempts {
        let Some(&raw) = out.totals.get(*aid) else {
            continue;
        };
        let (eff, prev_override) = match effective_totals_with_overlap(
            cur_part,
            prev_ref.as_deref_mut(),
            edge,
            aid,
            raw,
        ) {
            Ok(v) => v,
            Err(e) if prev_ref.is_some() => {
                tracing::warn!(
                    hour = %hk,
                    prev_hour = %prev_hk,
                    error = %format!("{e:#}"),
                    "predecessor overlap read failed after commit; withholding unchecked totals and keeping reconciliation dirty"
                );
                withhold_unchecked_totals(attempts, &hk, &prev_hk, out);
                return Ok(());
            }
            Err(e) => return Err(StoreError::System(e.to_string())),
        };
        if eff != raw {
            out.totals.insert((*aid).to_string(), eff);
            out.authoritative_totals
                .insert((hk.clone(), (*aid).to_string()), eff);
        }
        if let Some(prev_eff) = prev_override {
            out.authoritative_totals
                .insert((prev_hk.clone(), (*aid).to_string()), prev_eff);
        }
    }
    Ok(())
}

fn recover_legacy_neighbour_totals(
    store: &LogStore,
    open: &mut VecDeque<Open>,
    hour: Timestamp,
    attempts: &std::collections::BTreeSet<(&str, &str)>,
    out: &mut StoreOutcome,
) -> Result<(), StoreError> {
    let legacy = super::partition::hour_end(&hour);
    let cur_key = super::partition::hour_key(&hour);
    let legacy_key = super::partition::hour_key(&legacy);
    let (legacy_cached, cur_cached) = find_two_open_mut(open, legacy, hour);
    let mut legacy_opened = if legacy_cached.is_none() {
        match store.open(&legacy, false) {
            Ok(p) => p,
            Err(e) => {
                tracing::warn!(
                    hour = %cur_key,
                    legacy_hour = %legacy_key,
                    error = %format!("{e:#}"),
                    "legacy neighbour partition unreadable after commit; withholding unchecked totals and keeping reconciliation dirty"
                );
                withhold_unchecked_totals(attempts, &cur_key, &legacy_key, out);
                return Ok(());
            }
        }
    } else {
        None
    };
    let Some(part) = legacy_cached.or(legacy_opened.as_mut()) else {
        return Ok(());
    };
    if !part.has_table("transition_only_totals") {
        return Ok(());
    }
    let mut cur_opened = if cur_cached.is_none() {
        store
            .open(&hour, false)
            .map_err(|e| StoreError::System(e.to_string()))?
    } else {
        None
    };
    let mut cur_ref = cur_cached.or(cur_opened.as_mut());
    // If the preceding-neighbor overlap check already failed and withheld `hour`'s bucket, do NOT
    // re-publish an authoritative override for `cur_key` from the following-neighbor pass while
    // `hour`'s preceding overlap remains unverified.
    let cur_withheld = out.overlap_incomplete;
    for (edge, aid) in attempts {
        let raw_opt = part
            .conn
            .prepare_cached(
                "SELECT kept, not_kept FROM transition_only_totals WHERE edge_id = ?1 AND attempt_id = ?2",
            )
            .and_then(|mut st| {
                st.query_row(rusqlite::params![edge, aid], |r| {
                    Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))
                })
                .optional()
            });
        let raw = match raw_opt {
            Ok(Some((k, nk))) if k > 0 || nk > 0 => (k, nk),
            Ok(_) => continue,
            Err(e) => {
                tracing::warn!(
                    hour = %cur_key,
                    legacy_hour = %legacy_key,
                    error = %e,
                    "legacy neighbour totals read failed after commit; withholding unchecked totals and keeping reconciliation dirty"
                );
                withhold_unchecked_totals(attempts, &cur_key, &legacy_key, out);
                return Ok(());
            }
        };
        let (eff, cur_override) = match effective_totals_with_overlap(
            part,
            cur_ref.as_deref_mut(),
            edge,
            aid,
            raw,
        ) {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(
                    hour = %cur_key,
                    legacy_hour = %legacy_key,
                    error = %format!("{e:#}"),
                    "legacy neighbour overlap check failed after commit; withholding unchecked totals and keeping reconciliation dirty"
                );
                withhold_unchecked_totals(attempts, &cur_key, &legacy_key, out);
                return Ok(());
            }
        };
        if !cur_withheld && let Some(cur_eff) = cur_override {
            if let Some(cur_counts) = out.totals.get_mut(*aid) {
                *cur_counts = cur_eff;
            }
            out.authoritative_totals
                .insert((cur_key.clone(), (*aid).to_string()), cur_eff);
        }
        if eff != raw {
            out.authoritative_totals
                .insert((legacy_key.clone(), (*aid).to_string()), eff);
        }
        if eff.0 > 0 || eff.1 > 0 {
            out.legacy_totals
                .insert((legacy_key.clone(), (*aid).to_string()), eff);
        }
    }
    Ok(())
}

fn store_job(store: &LogStore, open: &mut VecDeque<Open>, job: StoreJob) -> Result<StoreOutcome, StoreError> {
    let hour = job.hour;
    let mut out = store_rows(store, open, &job)?;
    if let Some(o) = open.iter().find(|o| o.hour == hour) {
        out.totals = transition_totals(&o.part, &job.rows, &out).map_err(sys)?;
    } else if let Some(part) = store
        .open(&hour, false)
        .map_err(|e| StoreError::System(e.to_string()))?
    {
        // Recover durable current-hour totals even when an all-duplicate legacy retry skipped
        // creating/opening `hour` in `store_rows`, while preserving no-create when `hour` is absent.
        let o = push_open(open, hour, part);
        out.totals = transition_totals(&o.part, &job.rows, &out).map_err(sys)?;
    }
    if hour > Timestamp::UNIX_EPOCH {
        return Ok(out);
    }
    let attempts: std::collections::BTreeSet<(&str, &str)> = job
        .rows
        .iter()
        .filter(|r| r.transition_only)
        .filter_map(|r| Some((r.edge_id.as_str(), r.attempt_id.as_deref()?)))
        .collect();
    if attempts.is_empty() {
        return Ok(out);
    }
    // 1. Deduct any live or persisted overlap with the canonical preceding partition (`hour - 1h`)
    // from `out.totals` so `hour` never double-counts keys already stored in `hour - 1h`.
    if let Some(prev_hour) = super::record::prev_pre_epoch_hour(hour) {
        deduct_store_job_prev_overlap(store, open, hour, prev_hour, &attempts, &mut out)?;
    }
    // 2. For `hour < UNIX_EPOCH`, also recover durable `transition_only_totals` from its legacy
    // neighbour `hour_end(hour)`, deducting any live or persisted overlap with `hour`.
    if hour < Timestamp::UNIX_EPOCH {
        recover_legacy_neighbour_totals(store, open, hour, &attempts, &mut out)?;
    }
    Ok(out)
}

fn partition_has_transition_dup(
    p: &Partition,
    has_t_seen: bool,
    has_t_only: bool,
    row: &EventRow,
) -> Result<bool, StoreError> {
    let sql = if has_t_seen {
        "SELECT 1 FROM transition_only_seen WHERE edge_id=?1 AND boot=?2 AND seq=?3"
    } else if has_t_only {
        "SELECT 1 FROM transition_only WHERE edge_id=?1 AND boot=?2 AND seq=?3"
    } else {
        return Ok(false);
    };
    p.conn
        .prepare_cached(sql)
        .and_then(|mut st| st.exists(rusqlite::params![row.edge_id, row.boot, row.seq]))
        .map_err(sys)
}

fn partition_event_dup_traced(
    p: &Partition,
    has_trace: bool,
    row: &EventRow,
) -> Result<Option<bool>, StoreError> {
    let sql = if row.trace_json.is_some() && has_trace {
        "SELECT trace_json IS NOT NULL FROM events WHERE edge_id=?1 AND boot=?2 AND seq=?3"
    } else {
        "SELECT 0 FROM events WHERE edge_id=?1 AND boot=?2 AND seq=?3"
    };
    p.conn
        .prepare_cached(sql)
        .and_then(|mut st| {
            st.query_row(rusqlite::params![row.edge_id, row.boot, row.seq], |r| r.get(0))
                .optional()
        })
        .map_err(sys)
}

fn scan_canonical_dups(
    canonical: &Partition,
    rows: &[EventRow],
    indices: &[usize],
    dups: &mut HashMap<usize, bool>,
) -> Result<Vec<usize>, StoreError> {
    let has_trace = canonical.has_column("events", "trace_json");
    let has_t_seen = canonical.has_table("transition_only_seen");
    let has_t_only = canonical.has_table(super::partition::TRANSITION_ONLY);
    let mut unresolved = Vec::new();
    for &i in indices {
        let row = &rows[i];
        if row.transition_only {
            if partition_has_transition_dup(canonical, has_t_seen, has_t_only, row)? {
                dups.insert(i, false);
            } else {
                unresolved.push(i);
            }
        } else if let Some(traced) = partition_event_dup_traced(canonical, has_trace, row)? {
            dups.insert(i, traced);
        } else {
            unresolved.push(i);
        }
    }
    Ok(unresolved)
}

fn scan_legacy_partition_dups(
    p: &Partition,
    rows: &[EventRow],
    indices: &[usize],
    dups: &mut HashMap<usize, bool>,
) -> Result<(), StoreError> {
    let has_trace = p.has_column("events", "trace_json");
    let has_t_seen = p.has_table("transition_only_seen");
    let has_t_only = p.has_table(super::partition::TRANSITION_ONLY);
    for &i in indices {
        let row = &rows[i];
        if row.transition_only {
            if partition_has_transition_dup(p, has_t_seen, has_t_only, row)? {
                dups.insert(i, false);
            }
        } else if let Some(traced) = partition_event_dup_traced(p, has_trace, row)? {
            dups.insert(i, traced);
        }
    }
    Ok(())
}

/// Checks whether a pre-epoch final-second row could already have been stored in the next hourly
/// partition by the old writer. Resolves canonical hits first so a retry of a key already in
/// `job.hour` does not fail if the legacy neighbour file is unreadable, and opens the legacy
/// neighbour only for unresolved keys without creating an empty partition file.
fn open_cached_or_disk<'a>(
    store: &LogStore,
    open: &'a VecDeque<Open>,
    hour: Timestamp,
) -> Result<(Option<&'a Partition>, Option<Partition>), StoreError> {
    if let Some(o) = open.iter().find(|o| o.hour == hour) {
        return Ok((Some(&o.part), None));
    }
    let opened = store
        .open(&hour, false)
        .map_err(|e| StoreError::System(e.to_string()))?;
    Ok((None, opened))
}

fn legacy_neighbour_duplicates(
    store: &LogStore,
    open: &mut VecDeque<Open>,
    job: &StoreJob,
) -> Result<HashMap<usize, bool>, StoreError> {
    if job.hour >= Timestamp::UNIX_EPOCH {
        return Ok(HashMap::new());
    }
    let mut by_legacy: std::collections::BTreeMap<Timestamp, Vec<usize>> = std::collections::BTreeMap::new();
    for (i, row) in job.rows.iter().enumerate() {
        if let Some(legacy_hour) =
            crate::util::parse_stored_ts(&row.ts).and_then(|t| super::partition::possible_legacy_hour(&t))
            && legacy_hour != job.hour
        {
            by_legacy.entry(legacy_hour).or_default().push(i);
        }
    }
    if by_legacy.is_empty() {
        return Ok(HashMap::new());
    }
    // Check an already-existing canonical partition first (without creating an empty file) so
    // retries already durable in `job.hour` report canonical trace status and never touch a
    // potentially unreadable legacy neighbour.
    let (canon_cached, canon_opened) = open_cached_or_disk(store, open, job.hour)?;
    let canonical = canon_cached.or(canon_opened.as_ref());
    let mut dups = HashMap::new();
    for (legacy_hour, indices) in by_legacy {
        let remaining = match canonical {
            Some(cp) => scan_canonical_dups(cp, &job.rows, &indices, &mut dups)?,
            None => indices,
        };
        if remaining.is_empty() {
            continue;
        }
        let (leg_cached, leg_opened) = open_cached_or_disk(store, open, legacy_hour)?;
        let Some(part) = leg_cached.or(leg_opened.as_ref()) else {
            continue;
        };
        scan_legacy_partition_dups(part, &job.rows, &remaining, &mut dups)?;
    }
    Ok(dups)
}

fn store_rows(
    store: &LogStore,
    open: &mut VecDeque<Open>,
    job: &StoreJob,
) -> Result<StoreOutcome, StoreError> {
    let legacy_dups = legacy_neighbour_duplicates(store, open, job)?;
    if !legacy_dups.is_empty() && legacy_dups.len() == job.rows.len() {
        let mut out = StoreOutcome::default();
        for i in 0..job.rows.len() {
            let traced = legacy_dups.get(&i).copied().unwrap_or(false);
            out.record(i, RowOutcome::Duplicate { traced });
        }
        return Ok(out);
    }
    let o = open_partition(store, open, job.hour)?;
    // First the whole share in one transaction.
    let whole = in_tx(o, |o| {
        let mut out = StoreOutcome::default();
        let mut room = job.room.clone();
        for (i, row) in job.rows.iter().enumerate() {
            if let Some(&traced) = legacy_dups.get(&i) {
                out.record(i, RowOutcome::Duplicate { traced });
                continue;
            }
            out.record(i, insert_row(o, row, &job.answers, &mut room)?);
        }
        Ok(out)
    });
    match whole {
        Ok(out) => Ok(out),
        Err(e) if is_system_error(&e) => {
            // A cached handle may be broken; reopen next time.
            open.retain(|x| x.hour != job.hour);
            Err(sys(e))
        }
        Err(_) => {
            // core.md §6: retried record by record; one that still fails is dropped and counted.
            o.version_sets.clear();
            let mut out = StoreOutcome::default();
            let mut room = job.room.clone();
            for (i, row) in job.rows.iter().enumerate() {
                if let Some(&traced) = legacy_dups.get(&i) {
                    out.record(i, RowOutcome::Duplicate { traced });
                    continue;
                }
                // A row that fails takes none of the room: it is spent on a copy.
                let mut left = room.clone();
                match in_tx(o, |o| insert_row(o, row, &job.answers, &mut left)) {
                    Ok(result) => {
                        room = left;
                        out.record(i, result);
                    }
                    Err(e) if is_system_error(&e) => {
                        open.retain(|x| x.hour != job.hour);
                        return Err(sys(e));
                    }
                    Err(e) => {
                        o.version_sets.clear();
                        tracing::debug!(error = %e, "a log record failed to store; dropped");
                        out.failed += 1;
                    }
                }
            }
            Ok(out)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn queued_primary_work_overtakes_a_delivery_update() {
        let dir = tempfile::tempdir().unwrap();
        let writer = LogWriter::start(LogStore::new(dir.path())).unwrap();
        let hour = Timestamp::now();
        let (release, gate) = std::sync::mpsc::channel::<()>();
        let (seen, mut order) = mpsc::unbounded_channel();
        writer
            .tx
            .send(Job::Exec(hour, Box::new(move |_| gate.recv().unwrap())))
            .await
            .unwrap();
        let marker = seen.clone();
        writer
            .tx
            .send(Job::Delivery(
                hour,
                Box::new(move |_| marker.send("delivery").unwrap()),
            ))
            .await
            .unwrap();
        writer
            .tx
            .send(Job::Exec(hour, Box::new(move |_| seen.send("primary").unwrap())))
            .await
            .unwrap();
        release.send(()).unwrap();
        assert_eq!(order.recv().await, Some("primary"));
        assert_eq!(order.recv().await, Some("delivery"));
    }

    #[tokio::test]
    async fn flush_waits_for_earlier_deferred_delivery() {
        let dir = tempfile::tempdir().unwrap();
        let writer = LogWriter::start(LogStore::new(dir.path())).unwrap();
        let hour = Timestamp::now();
        let (release_exec, gate_exec) = std::sync::mpsc::channel::<()>();
        let (delivery_started_tx, delivery_started_rx) = std::sync::mpsc::channel::<()>();
        let (release_delivery, gate_delivery) = std::sync::mpsc::channel::<()>();
        writer
            .tx
            .send(Job::Exec(hour, Box::new(move |_| gate_exec.recv().unwrap())))
            .await
            .unwrap();
        writer
            .tx
            .send(Job::Delivery(
                hour,
                Box::new(move |_| {
                    delivery_started_tx.send(()).unwrap();
                    gate_delivery.recv().unwrap();
                }),
            ))
            .await
            .unwrap();
        let (barrier_tx, mut barrier_rx) = oneshot::channel();
        writer.tx.send(Job::Barrier(None, barrier_tx)).await.unwrap();
        release_exec.send(()).unwrap();
        delivery_started_rx.recv().unwrap();
        assert!(
            matches!(barrier_rx.try_recv(), Err(oneshot::error::TryRecvError::Empty)),
            "FIFO flush barrier must stay pending while earlier deferred Delivery is still running"
        );
        release_delivery.send(()).unwrap();
        let _ = barrier_rx.await.unwrap();
    }

    #[tokio::test]
    async fn delete_removes_unreadable_expired_partition_when_no_neighbor_exists() {
        let dir = tempfile::tempdir().unwrap();
        let store = LogStore::new(dir.path());
        let h23: Timestamp = "1969-12-31T23:00:00Z".parse().unwrap();
        let path = store.path_for(&h23);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, b"corrupt-sqlite-bytes").unwrap();

        let writer = LogWriter::start(store.clone()).unwrap();
        writer
            .delete(h23)
            .await
            .expect("isolated unreadable expired pre-epoch partition with no neighbor must delete");
        assert!(!path.exists(), "expired corrupt file must be unlinked");
    }

    #[tokio::test]
    async fn all_duplicate_legacy_retry_recovers_uncached_current_hour_totals() {
        let dir = tempfile::tempdir().unwrap();
        let store = LogStore::new(dir.path());
        let h23: Timestamp = "1969-12-31T23:00:00Z".parse().unwrap();
        let h00: Timestamp = "1970-01-01T00:00:00Z".parse().unwrap();
        {
            let p23 = store.open(&h23, true).unwrap().unwrap();
            for seq in [1i64, 2] {
                p23.conn
                    .execute(
                        "INSERT INTO transition_only_seen(edge_id, boot, seq, attempt_id, kept)
                         VALUES ('e1', 'b1', ?1, 'a1', 1)",
                        [seq],
                    )
                    .unwrap();
            }
            p23.conn
                .execute(
                    "INSERT INTO transition_only_totals(edge_id, attempt_id, kept, not_kept)
                     VALUES ('e1', 'a1', 2, 0)",
                    [],
                )
                .unwrap();
            let p00 = store.open(&h00, true).unwrap().unwrap();
            p00.conn
                .execute(
                    "INSERT INTO transition_only_seen(edge_id, boot, seq, attempt_id, kept)
                     VALUES ('e1', 'b1', 1, 'a1', 1)",
                    [],
                )
                .unwrap();
            p00.conn
                .execute(
                    "INSERT INTO transition_only_totals(edge_id, attempt_id, kept, not_kept)
                     VALUES ('e1', 'a1', 1, 0)",
                    [],
                )
                .unwrap();
        }
        let writer = LogWriter::start(store).unwrap();
        let row = EventRow {
            edge_id: "e1".into(),
            boot: "b1".into(),
            seq: 1,
            ts: "1969-12-31T23:59:59.500000Z".into(),
            versions_json: "{}".into(),
            versions_blake3: String::new(),
            listener: "dns".into(),
            proto: "udp".into(),
            client_ip: "127.0.0.1".into(),
            device: None,
            profile: None,
            qname: "dup.example".into(),
            qtype: "A".into(),
            rcode: "NOERROR".into(),
            decision: "allow".into(),
            step: None,
            bundle: None,
            rule_key: None,
            match_kind: None,
            stage: None,
            block_id: None,
            reason_json: None,
            answers_json: "[]".into(),
            targets_json: "[]".into(),
            truncated: false,
            response: None,
            tc: false,
            answer_id: None,
            received_at: None,
            age_s: None,
            client_do: false,
            cname_json: "[]".into(),
            lookups_json: "[]".into(),
            cold_unchecked_json: None,
            upstream_json: None,
            fw_json: None,
            timings_json: "{}".into(),
            trace_json: None,
            edns_json: None,
            selected: None,
            attempt_id: Some("a1".into()),
            publication_id: None,
            temp_allowed: false,
            transition_only: true,
        };
        let out = writer
            .write(StoreJob {
                hour: h23,
                rows: vec![row],
                answers: Arc::new(HashMap::new()),
                room: HashMap::from([("a1".into(), 5)]),
            })
            .await
            .unwrap();
        assert_eq!(out.duplicates, 1);
        assert_eq!(
            out.totals.get("a1"),
            Some(&(2, 0)),
            "all-duplicate retry must recover uncached T23 durable totals (2, 0): {out:?}"
        );

        // T13: If T00 becomes unreadable while T23 already holds canonical key 1, retrying key 1
        // must resolve against T23 without failing on T00!
        let p00_path = writer.store().path_for(&h00);
        std::fs::write(&p00_path, b"corrupt-t00-bytes").unwrap();
        let row_ord = EventRow {
            edge_id: "e1".into(),
            boot: "b1".into(),
            seq: 99,
            ts: "1969-12-31T23:59:59.500000Z".into(),
            versions_json: "{}".into(),
            versions_blake3: String::new(),
            listener: "dns".into(),
            proto: "udp".into(),
            client_ip: "127.0.0.1".into(),
            device: None,
            profile: None,
            qname: "canon.example".into(),
            qtype: "A".into(),
            rcode: "NOERROR".into(),
            decision: "allow".into(),
            step: None,
            bundle: None,
            rule_key: None,
            match_kind: None,
            stage: None,
            block_id: None,
            reason_json: None,
            answers_json: "[]".into(),
            targets_json: "[]".into(),
            truncated: false,
            response: None,
            tc: false,
            answer_id: None,
            received_at: None,
            age_s: None,
            client_do: false,
            cname_json: "[]".into(),
            lookups_json: "[]".into(),
            cold_unchecked_json: None,
            upstream_json: None,
            fw_json: None,
            timings_json: "{}".into(),
            trace_json: Some("{\"steps\":[]}".into()),
            edns_json: None,
            selected: None,
            attempt_id: None,
            publication_id: None,
            temp_allowed: false,
            transition_only: false,
        };
        {
            let p23 = writer.store().open(&h23, false).unwrap().unwrap();
            p23.conn
                .execute(
                    "INSERT INTO events(edge_id, boot, seq, ts, qname, qtype, rcode, decision, trace_json)
                     VALUES ('e1', 'b1', 99, '1969-12-31T23:59:59.500000Z', 'canon.example', 'A', 'NOERROR', 'allow', '{\"steps\":[]}')",
                    [],
                )
                .unwrap();
        }
        let out_canon = writer
            .write(StoreJob {
                hour: h23,
                rows: vec![row_ord],
                answers: Arc::new(HashMap::new()),
                room: HashMap::new(),
            })
            .await
            .expect("canonical duplicate in T23 must resolve without failing on unreadable T00");
        assert_eq!(out_canon.duplicates, 1);
        assert_eq!(out_canon.retained_traces, vec![0]);

        // T6: delete_if_unchanged must refuse to unlink if a late transition-only write bumped gen.
        let gen_before = writer.flush_hour_gen(h23).await.unwrap();
        let row_t = EventRow {
            edge_id: "e1".into(),
            boot: "b1".into(),
            seq: 1,
            ts: "1969-12-31T23:59:59.500000Z".into(),
            versions_json: "{}".into(),
            versions_blake3: String::new(),
            listener: "dns".into(),
            proto: "udp".into(),
            client_ip: "127.0.0.1".into(),
            device: None,
            profile: None,
            qname: "dup.example".into(),
            qtype: "A".into(),
            rcode: "NOERROR".into(),
            decision: "allow".into(),
            step: None,
            bundle: None,
            rule_key: None,
            match_kind: None,
            stage: None,
            block_id: None,
            reason_json: None,
            answers_json: "[]".into(),
            targets_json: "[]".into(),
            truncated: false,
            response: None,
            tc: false,
            answer_id: None,
            received_at: None,
            age_s: None,
            client_do: false,
            cname_json: "[]".into(),
            lookups_json: "[]".into(),
            cold_unchecked_json: None,
            upstream_json: None,
            fw_json: None,
            timings_json: "{}".into(),
            trace_json: None,
            edns_json: None,
            selected: None,
            attempt_id: Some("a1".into()),
            publication_id: None,
            temp_allowed: false,
            transition_only: true,
        };
        let _ = writer
            .write(StoreJob {
                hour: h23,
                rows: vec![row_t],
                answers: Arc::new(HashMap::new()),
                room: HashMap::new(),
            })
            .await
            .unwrap();
        assert!(
            writer.delete_if_unchanged(h23, gen_before).await.is_err(),
            "stale pre-delete write generation must defer unlink after late transition-only store"
        );
        assert!(writer.store().path_for(&h23).exists());
    }

    #[test]
    fn directional_not_kept_deductions_preserve_both_neighbors() {
        let dir = tempfile::tempdir().unwrap();
        let store = LogStore::new(dir.path());
        let h22: Timestamp = "1969-12-31T22:00:00Z".parse().unwrap();
        let h23: Timestamp = "1969-12-31T23:00:00Z".parse().unwrap();
        let h00: Timestamp = "1970-01-01T00:00:00Z".parse().unwrap();
        let mut p22 = store.open(&h22, true).unwrap().unwrap();
        let mut p23 = store.open(&h23, true).unwrap().unwrap();
        let mut p00 = store.open(&h00, true).unwrap().unwrap();
        // Middle partition `23.db` has two not_kept keys: seq 1 kept in `22.db` and seq 2 kept in `00.db`.
        p22.conn
            .execute(
                "INSERT INTO transition_only_seen(edge_id, boot, seq, attempt_id, kept)
                 VALUES ('e1', 'b1', 1, 'a1', 1)",
                [],
            )
            .unwrap();
        p22.conn
            .execute(
                "INSERT INTO transition_only_totals(edge_id, attempt_id, kept, not_kept)
                 VALUES ('e1', 'a1', 1, 0)",
                [],
            )
            .unwrap();
        for seq in [1i64, 2] {
            p23.conn
                .execute(
                    "INSERT INTO transition_only_seen(edge_id, boot, seq, attempt_id, kept)
                     VALUES ('e1', 'b1', ?1, 'a1', 0)",
                    [seq],
                )
                .unwrap();
        }
        p23.conn
            .execute(
                "INSERT INTO transition_only_totals(edge_id, attempt_id, kept, not_kept)
                 VALUES ('e1', 'a1', 0, 2)",
                [],
            )
            .unwrap();
        p00.conn
            .execute(
                "INSERT INTO transition_only_seen(edge_id, boot, seq, attempt_id, kept)
                 VALUES ('e1', 'b1', 2, 'a1', 1)",
                [],
            )
            .unwrap();
        p00.conn
            .execute(
                "INSERT INTO transition_only_totals(edge_id, attempt_id, kept, not_kept)
                 VALUES ('e1', 'a1', 1, 0)",
                [],
            )
            .unwrap();
        let (eff23_first, _) =
            effective_totals_with_overlap(&mut p23, Some(&mut p22), "e1", "a1", (0, 2)).unwrap();
        assert_eq!(eff23_first, (0, 1));
        let (eff00, prev23_override) =
            effective_totals_with_overlap(&mut p00, Some(&mut p23), "e1", "a1", (1, 0)).unwrap();
        assert_eq!(eff00, (1, 0));
        assert_eq!(
            prev23_override,
            Some((0, 0)),
            "reverse deduction from next neighbor must stack with prev neighbor deduction"
        );
        // After both neighbors are gone (`prev = None`), persisted directional deductions still yield (0, 0).
        let (eff23_alone, _) = effective_totals_with_overlap(&mut p23, None, "e1", "a1", (0, 2)).unwrap();
        assert_eq!(eff23_alone, (0, 0));
        assert_eq!(read_stored_deduct(&mut p23, "e1", "a1").unwrap(), (0, 1, 1));
    }
}
