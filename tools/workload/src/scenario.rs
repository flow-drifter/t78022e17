//! The scenario: one core and one or more edges on this machine, configured through core's UI
//! API, fed synthetic lists, and put through the phases below while every phase's DNS latency
//! and the processes' resources are recorded.
//!
//! 0. **control**: before core starts, the open-loop generator against the harness's own
//!    responder ([`load::Echo`]): the latency the harness adds by itself.
//! 1. **import**: the three feeds' files are saved at once (the large initial import); timed to
//!    each feed's run, each bundle's publication and the edge answering by the new policy.
//! 2. **warmup** (not reported) and **steady**: the open-loop query mix at the profile's rate.
//! 3. **tls** (profiles with `tls_s`): DoT and DoH clients ([`crate::tls`]) beside the UDP
//!    load, with LAN-CA certificates the edge requests from core.
//! 4. **churn**: the same load while the hot feed changes `changes` times, one after the other;
//!    each change is timed stage by stage from core's own timestamps (save, ingest, debounce,
//!    heavy-lane wait, build, commit, edge config publication, edge apply), per edge when the
//!    profile runs several, and DNS latency is also reported for the activation windows.
//! 5. **restart**: the same load while core stops and starts again (the edge keeps answering
//!    and spools its logs); timed to core healthy and the edge back online.
//! 6. **saturate**: closed-loop load with a fixed number of queries outstanding.
//! 7. **drain**: no load; how long core takes to ingest the logs still in flight.

use std::collections::{BTreeMap, HashSet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use clap::Args;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::Digest;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};
use tokio::time::Instant;

use crate::api::{self, Core};
use crate::dns::{self, Outcome, Upstream};
use crate::feedgen::{self, Inputs};
use crate::load::{self, ClientSock, Mix, QueryGen};
use crate::procstat::{self, Machine, Sampler, Window, ms_to_s, to_f64};
use crate::report::{self, Better, DnsFigures, LatencyStats, MetricSummary, RunMetrics};
use crate::tls;

/// The harness's own version, recorded with every result (bump with any change to what a
/// scenario does or how a figure is computed).
pub const HARNESS: &str = "picket-workload/6";

/// How long the drain waits for the edge's next heartbeat (sent every 30 s).
const HEARTBEAT_WAIT_S: f64 = 40.0;

#[derive(Args, Clone, Debug)]
pub struct RunArgs {
    /// The picket-core binary (a release build).
    #[arg(long)]
    pub core_bin: PathBuf,
    /// The picket-test-edge binary (a release build): the edge on a simulated UniFi LAN.
    #[arg(long)]
    pub edge_bin: PathBuf,
    /// Where run-N.json, summary.json and summary.md go.
    #[arg(long)]
    pub out: PathBuf,
    /// A name for this build in reports (e.g. a short commit).
    #[arg(long)]
    pub label: String,
    /// The full commit the binaries were built from, when known.
    #[arg(long)]
    pub commit: Option<String>,
    /// How the binaries were built (profile, flags, toolchain), recorded as given.
    #[arg(long, default_value = "")]
    pub build: String,
    /// The commit of the harness itself, when known.
    #[arg(long)]
    pub harness_rev: Option<String>,
    /// `standard` or `quick`.
    #[arg(long, default_value = "standard")]
    pub profile: String,
    #[arg(long, default_value_t = 3)]
    pub repeat: usize,
    /// The first run's number (run-N.json): several invocations can fill one results
    /// directory, e.g. alternating two builds run by run so slow drifts in machine load fall on
    /// both. The summary covers every run-N.json in the directory.
    #[arg(long, default_value_t = 1)]
    pub repeat_start: usize,
    #[arg(long, default_value_t = 1)]
    pub seed: u64,
    /// Overrides the profile's open-loop rate (queries per second).
    #[arg(long)]
    pub rate: Option<f64>,
    /// Scratch space for the data directories (default: <out>/work); emptied after each run.
    #[arg(long)]
    pub work_dir: Option<PathBuf>,
    /// Keeps each run's data directories and logs.
    #[arg(long)]
    pub keep_work: bool,
    /// Optional fixed post-drain idle window (seconds) to sample core's settled RSS and capture
    /// `/proc/<pid>/smaps` before stopping processes (0 disables the settled window).
    #[arg(long, default_value_t = 0.0)]
    pub settle_s: f64,
}

/// A profile's parameters (all recorded with the results).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Profile {
    pub name: String,
    pub hot_rules: usize,
    pub cold_rules: usize,
    pub allow_rules: usize,
    pub popular_names: usize,
    pub churn_changes: usize,
    pub churn_rules: usize,
    pub clients: usize,
    pub rate_qps: f64,
    pub warmup_s: f64,
    pub steady_s: f64,
    pub restart: bool,
    pub saturate_s: f64,
    pub saturate_concurrency: usize,
    pub upstream_ttl: u32,
    /// Seconds without a new ingested log record that end the drain.
    pub drain_quiet_s: f64,
    pub drain_max_s: f64,
    /// Edges on the one core, each answering at an address of its own. The loads go to the
    /// first; churn times every edge's apply.
    #[serde(default = "one")]
    pub edges: usize,
    /// Seconds of the control load (0: none).
    #[serde(default)]
    pub control_s: f64,
    /// Seconds of the DoT and DoH load (0: none), clients per transport, each transport's rate
    /// in queries a second, and the queries a connection carries before it reconnects.
    #[serde(default)]
    pub tls_s: f64,
    #[serde(default)]
    pub tls_clients: usize,
    #[serde(default)]
    pub tls_rate_qps: f64,
    #[serde(default)]
    pub tls_reconnect_every: u64,
}

fn one() -> usize {
    1
}

pub fn profile(name: &str) -> Result<Profile> {
    // A smoke run of every phase in about a minute and a half (half of it the drain's wait for
    // a heartbeat); the fan-out and TLS profiles start from it.
    let quick = Profile {
        name: name.into(),
        hot_rules: 20_000,
        cold_rules: 40_000,
        allow_rules: 500,
        popular_names: 1_000,
        churn_changes: 2,
        churn_rules: 200,
        clients: 16,
        rate_qps: 500.0,
        warmup_s: 2.0,
        steady_s: 8.0,
        restart: true,
        saturate_s: 5.0,
        saturate_concurrency: 32,
        upstream_ttl: 300,
        drain_quiet_s: 3.0,
        drain_max_s: 60.0,
        edges: 1,
        control_s: 3.0,
        tls_s: 0.0,
        tls_clients: 0,
        tls_rate_qps: 0.0,
        tls_reconnect_every: 0,
    };
    Ok(match name {
        // Sized for a 4-CPU machine: about 3–4 minutes per run. A home profile's lists (a
        // 150k-rule ad list hot, a 300k-name threat list cold) at a busy household's peak rate.
        "standard" => Profile {
            hot_rules: 150_000,
            cold_rules: 300_000,
            allow_rules: 2_000,
            popular_names: 5_000,
            churn_changes: 3,
            churn_rules: 1_000,
            clients: 32,
            rate_qps: 1000.0,
            warmup_s: 5.0,
            steady_s: 30.0,
            saturate_s: 15.0,
            saturate_concurrency: 64,
            drain_quiet_s: 5.0,
            drain_max_s: 180.0,
            control_s: 5.0,
            ..quick
        },
        "quick" => quick,
        // Three edges on one core: each edge's apply after a feed change, and what publishing to
        // several costs core. No restart (the edges' reconnects are the restart phase's subject).
        "fanout" => Profile {
            edges: 3,
            churn_changes: 3,
            restart: false,
            ..quick
        },
        // DoT and DoH clients beside the UDP load: 8 connections per transport at 200 queries a
        // second each, reconnecting every 50 queries (about every 2 s), so handshakes and
        // admission are part of the mix.
        "tls" => Profile {
            tls_s: 15.0,
            tls_clients: 8,
            tls_rate_qps: 200.0,
            tls_reconnect_every: 50,
            restart: false,
            ..quick
        },
        other => bail!("unknown profile {other:?} (standard, quick, fanout, tls)"),
    })
}

/// A feed's identity in the results.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct InputFile {
    pub feed: String,
    pub format: String,
    pub rules: usize,
    pub bytes: usize,
    pub sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Binary {
    /// The binary's file name (where it was built is no part of the result; `sha256` identifies
    /// it).
    pub path: String,
    pub sha256: String,
    pub version: String,
    pub bytes: u64,
}

/// Everything a summary is about: build, inputs, configuration, machine.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Meta {
    pub harness: String,
    pub harness_rev: Option<String>,
    pub generator: String,
    pub label: String,
    pub commit: Option<String>,
    pub build: String,
    pub core: Binary,
    pub edge: Binary,
    pub profile: Profile,
    #[serde(default)]
    pub settle_s: f64,
    pub seed: u64,
    pub mix: Value,
    pub inputs: Vec<InputFile>,
    pub machine: Machine,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Phase {
    pub name: String,
    pub from_ms: u64,
    pub to_ms: u64,
    pub resources: Window,
    pub contended: bool,
    pub dns: Option<DnsFigures>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Import {
    pub upload_ms: BTreeMap<String, f64>,
    /// From the start of the import to each feed's run stored.
    pub ingested_ms: BTreeMap<String, f64>,
    /// From the start of the import to each bundle's version published (core's `built_at`).
    pub published_ms: BTreeMap<String, f64>,
    /// From the start of the import to the edge answering by the new policy.
    pub effective_ms: f64,
    pub bundle_stats: BTreeMap<String, Value>,
}

/// One feed change, stage by stage (milliseconds; `None` where a stage wasn't observed). The
/// stages from the debounce on are core's own timestamps: the build's request (`built_at` less
/// the build's `duration_ms`, which runs from the request), the end of its setup and its commit
/// (core's log lines "bundle build started" and "bundle built"), the commit's start
/// (`built_at`) and each edge's delivery object (`manifest_published_at`, or the historical
/// `config_published_at`). Ingest and the edges'
/// answers are polled (every 50 and 20 ms).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Change {
    pub index: usize,
    pub added: usize,
    pub removed: usize,
    /// The save request (upload and parse into staging).
    pub save_ms: f64,
    /// Save answered → the feed's run stored and the feed idle.
    pub ingest_ms: Option<f64>,
    /// Run stored → the bundle's build requested: the feed → bundle debounce (10 s by design).
    pub debounce_ms: Option<f64>,
    /// Requested → the build set up: the heavy-lane wait and the build's first step, which
    /// reads the definition, the feeds' runs and the previous head (core logs "bundle build
    /// started" at its end).
    pub lane_wait_ms: Option<f64>,
    /// Set up → its commit began: the build itself.
    pub build_ms: Option<f64>,
    /// Commit began → committed: the write transaction and what runs right after it.
    pub commit_ms: Option<f64>,
    /// Committed → the first edge's delivery object published: the publisher's 300 ms debounce
    /// (by design), the render and its store.
    pub config_ms: Option<f64>,
    /// The first edge's delivery object published → it answers by the new version: the edge's fetch,
    /// verify and activation.
    pub apply_ms: Option<f64>,
    /// Save started → the last edge answers by it.
    pub total_ms: Option<f64>,
    /// Save started → committed (where the activation window starts).
    pub committed_at_ms: Option<f64>,
    /// Per edge, in setup order: committed → its delivery object published, and that publication →
    /// it answers by it.
    pub edge_config_ms: Vec<Option<f64>>,
    pub edge_apply_ms: Vec<Option<f64>>,
    /// A pre-answer object observation and the publication log events used to attribute it.
    /// Ambiguous publications leave config/apply unavailable, with the reason recorded here.
    pub edge_delivery: Vec<DeliveryEvidence>,
    /// Per edge: save started → it answers by the new version.
    pub edge_effective_ms: Vec<f64>,
    /// Core's CPU time from the commit to the last edge answering, between the sampler's samples
    /// that bracket it (250 ms apart), and how much of it is above core's steady-phase rate over
    /// that span: what publishing to the edges cost it.
    pub fanout_core_cpu_ms: Option<f64>,
    pub fanout_core_excess_ms: Option<f64>,
    /// DNS latency for queries sent from the commit to one second after the last edge applied
    /// it.
    pub during_activation: Option<LatencyStats>,
    pub error: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct DeliveryEvidence {
    pub publication: Option<api::DeliveryPublication>,
    pub observed_at_us: Option<i64>,
    pub answered_at_us: Option<i64>,
    pub log_publications: Vec<DeliveryMark>,
    pub unavailable: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DeliveryMark {
    pub at_us: i64,
    /// Legacy config publication logs carry its 16-character short id; manifest logs do not.
    pub id: Option<String>,
}

struct DeliveryWindow {
    committed_at_us: Option<i64>,
    built_at_us: Option<i64>,
    saved_at_us: i64,
    answered_ms: f64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Restart {
    pub stop_ms: f64,
    /// Started → `/healthz` answers.
    pub start_ms: f64,
    /// Started → the edge's session is back (core shows it online).
    pub edge_online_ms: Option<f64>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Drain {
    /// Load stopped → the last newly ingested log record.
    pub secs: f64,
    /// Records core ingested over the run (its counters restart with core, so this adds the
    /// count before the restart).
    pub log_records: f64,
    /// Queries the edge answered over the run (every load, probes excluded).
    pub answered: u64,
}

/// One encrypted transport's load.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct TlsTransport {
    pub dns: DnsFigures,
    /// Connections made (DoT: connect and handshake; DoH: a new client's first exchange).
    pub connects: u64,
    pub connect_errors: u64,
    pub connect_p50_us: u32,
    pub connect_p99_us: u32,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct TlsResult {
    pub dot: TlsTransport,
    pub doh: TlsTransport,
}

/// Core's settled resident memory over a fixed post-drain window.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct SettledMemory {
    pub condition: String,
    pub drain_quiet_met: bool,
    pub drain_heartbeat_seen: bool,
    pub drain_deadline_hit: bool,
    pub drain_quiet_samples: usize,
    pub drain_scrape_failures: usize,
    #[serde(default)]
    pub drain_log_resets: usize,
    pub restarted: bool,
    #[serde(default)]
    pub shutdown_graceful: bool,
    #[serde(default)]
    pub shutdown_forced: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shutdown_exit_code: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initial_core_pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launcher_pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub core_exe_name: Option<String>,
    pub pid: u32,
    pub pids_seen: usize,
    pub pid_matches_expected: bool,
    #[serde(default)]
    pub core_start_clock_verified: bool,
    pub sample_interval_ms: u64,
    pub target_duration_s: f64,
    pub duration_s: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_start_since_core_start_s: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_end_since_core_start_s: Option<f64>,
    pub samples: usize,
    pub hwm_start_mib: f64,
    pub hwm_end_mib: f64,
    pub rss_median_mib: f64,
    pub rss_min_mib: f64,
    pub rss_max_mib: f64,
    pub rss_start_mib: f64,
    pub rss_end_mib: f64,
    pub rss_anon_median_mib: f64,
    pub rss_anon_min_mib: f64,
    pub rss_anon_max_mib: f64,
    pub rss_anon_end_mib: f64,
    pub rss_file_median_mib: f64,
    pub rss_file_min_mib: f64,
    pub rss_file_max_mib: f64,
    pub rss_file_end_mib: f64,
    pub rss_shmem_median_mib: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub smaps: Option<procstat::SmapsSummary>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct RunResult {
    pub repeat: usize,
    pub started_unix_s: i64,
    /// Provenance binding this repeat to its binaries, harness, ordered inputs, seed, and profile.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Meta>,
    pub phases: Vec<Phase>,
    pub import: Import,
    pub changes: Vec<Change>,
    pub restart: Option<Restart>,
    #[serde(default)]
    pub tls: Option<TlsResult>,
    pub drain: Drain,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settled_core: Option<SettledMemory>,
    pub core_data_bytes: u64,
    pub core_data: BTreeMap<String, u64>,
    pub edge_data_bytes: u64,
    pub edge_data: BTreeMap<String, u64>,
    /// Selected series of core's `/metrics` at the end (core's own and the edge's heartbeat).
    pub core_metrics: BTreeMap<String, f64>,
    /// Queries the local upstream answered (the edge's cache misses and refreshes).
    pub upstream_answered: u64,
    /// One row per second: t, core CPU, edge CPU, core RSS MiB, edge RSS MiB, foreign CPU.
    pub timeline: Vec<[f64; 6]>,
    pub errors: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Summary {
    pub meta: Meta,
    pub runs: usize,
    /// Phase windows (`run-N/phase`) where other processes used CPU.
    pub contended: Vec<String>,
    pub metrics: BTreeMap<String, MetricSummary>,
}

fn sha256_file(p: &Path) -> Result<(String, u64)> {
    let b = std::fs::read(p).with_context(|| format!("reading {}", p.display()))?;
    Ok((
        hex(&sha2::Sha256::digest(&b)),
        u64::try_from(b.len()).unwrap_or(u64::MAX),
    ))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

async fn binary(p: &Path) -> Result<Binary> {
    let (sha256, bytes) = sha256_file(p)?;
    let version = run_cmd(p, &["--version"]).await?.trim().to_string();
    Ok(Binary {
        path: p
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default(),
        sha256,
        version,
        bytes,
    })
}

/// `n` different free TCP+UDP ports of 127.0.0.1: all are held until the last is assigned, so
/// neither Core, the edges, nor an already-bound UDP upstream or TCP controller can collide.
fn alloc_ports(n: usize) -> Result<Vec<u16>> {
    if n == 0 {
        return Ok(Vec::new());
    }
    let mut held_tcp = Vec::with_capacity(n);
    let mut held_udp = Vec::with_capacity(n);
    let mut ports = Vec::with_capacity(n);
    for _ in 0..(n.saturating_mul(16).max(16)) {
        let tcp = std::net::TcpListener::bind("127.0.0.1:0")?;
        let port = tcp.local_addr()?.port();
        if let Ok(udp) = std::net::UdpSocket::bind(("127.0.0.1", port)) {
            ports.push(port);
            if ports.len() == n {
                return Ok(ports);
            }
            held_udp.push(udp);
        }
        held_tcp.push(tcp);
    }
    anyhow::bail!("could not allocate {n} free TCP+UDP ports on 127.0.0.1")
}

/// `N` different free ports of 127.0.0.1: all are held until the last is assigned.
#[cfg(test)]
fn free_ports<const N: usize>() -> Result<[u16; N]> {
    let ports = alloc_ports(N)?;
    ports
        .try_into()
        .map_err(|_| anyhow!("allocated port count mismatch"))
}

#[derive(Clone, Copy, Debug)]
struct StopOutcome {
    elapsed: Duration,
    graceful: bool,
    forced: bool,
    exit_code: Option<i32>,
    stranded_cleaned: bool,
}

/// Armed RAII guard for an isolated process group (`pgid`). Calls `kill -KILL -- -<pgid>` on drop
/// unless explicitly disarmed after the group is confirmed empty, so cancellation or unwinding
/// mid-shutdown cannot strand a child tree.
struct ProcessGroupGuard(Option<u32>);

impl ProcessGroupGuard {
    fn new(pgid: Option<u32>) -> Self {
        Self(pgid)
    }

    fn pgid(&self) -> Option<u32> {
        self.0
    }

    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for ProcessGroupGuard {
    fn drop(&mut self) {
        if let Some(pgid) = self.0.take() {
            kill_process_group_sync(pgid);
        }
    }
}

fn kill_process_group_sync(pgid: u32) {
    if pgid == 0 || pgid == std::process::id() {
        return;
    }
    let _ = std::process::Command::new("kill")
        .args(["-KILL", "--", &format!("-{pgid}")])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

async fn signal_process_group(sig: &str, pgid: u32) {
    if pgid == 0 || pgid == std::process::id() {
        return;
    }
    let _ = Command::new("kill")
        .args([sig, "--", &format!("-{pgid}")])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await;
}

async fn wait_pgid_gone(pgid: u32, within: Duration) -> bool {
    let end = Instant::now() + within;
    loop {
        if !procstat::pgid_alive(pgid) {
            return true;
        }
        if Instant::now() >= end {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

/// Sends SIGTERM to `target_pid` (when a launcher wraps the real target as a child, e.g.
/// `heaptrack`) and waits up to `wait` for `child` (the launcher and its recorder) to flush and
/// exit cleanly, keeping `guard` armed throughout the awaited shutdown until both `child` exits
/// and zero members remain in the process group. Any timeout or stranded group member is
/// forcefully cleaned up and marked `forced`.
async fn stop_child_tree(
    child: &mut Child,
    target_pid: Option<u32>,
    guard: &mut ProcessGroupGuard,
    wait: Duration,
) -> StopOutcome {
    let t = Instant::now();
    let child_pid = child.id();
    let pgid = guard.pgid();
    let sig_pid = target_pid.or(child_pid);
    if let Some(pid) = sig_pid {
        let _ = Command::new("kill")
            .args(["-TERM", &pid.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await;
    }

    let mut forced = false;
    let mut stranded_cleaned = false;
    let mut exit_code: Option<i32> = None;
    let mut status_ok = false;

    match tokio::time::timeout(wait, child.wait()).await {
        Ok(Ok(status)) => {
            exit_code = status.code();
            status_ok = status.success();
            if let Some(pg) = pgid
                && !wait_pgid_gone(pg, Duration::from_millis(200)).await
            {
                stranded_cleaned = true;
                forced = true;
                signal_process_group("-TERM", pg).await;
                if !wait_pgid_gone(pg, Duration::from_secs(2)).await {
                    signal_process_group("-KILL", pg).await;
                    let _ = wait_pgid_gone(pg, Duration::from_secs(2)).await;
                }
            }
        }
        Ok(Err(_)) => {
            forced = true;
            if let Some(pg) = pgid {
                signal_process_group("-KILL", pg).await;
                let _ = wait_pgid_gone(pg, Duration::from_secs(2)).await;
            }
        }
        Err(_) => {
            forced = true;
            if let Some(pg) = pgid {
                signal_process_group("-TERM", pg).await;
            } else if let Some(cpid) = child_pid
                && Some(cpid) != sig_pid
            {
                let _ = Command::new("kill")
                    .args(["-TERM", &cpid.to_string()])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .await;
            }
            let term_grace = Duration::from_secs(5).min(wait.max(Duration::from_millis(300)));
            match tokio::time::timeout(term_grace, child.wait()).await {
                Ok(Ok(status)) => {
                    exit_code = status.code();
                }
                _ => {
                    if let Some(pg) = pgid {
                        signal_process_group("-KILL", pg).await;
                    } else if let Some(tpid) = target_pid
                        && Some(tpid) != child_pid
                    {
                        let _ = Command::new("kill")
                            .args(["-KILL", &tpid.to_string()])
                            .stdin(Stdio::null())
                            .stdout(Stdio::null())
                            .stderr(Stdio::null())
                            .status()
                            .await;
                    }
                    let _ = child.kill().await;
                    if let Ok(status) = child.wait().await {
                        exit_code = status.code();
                    }
                }
            }
            if let Some(pg) = pgid
                && !wait_pgid_gone(pg, Duration::from_millis(200)).await
            {
                stranded_cleaned = true;
                signal_process_group("-KILL", pg).await;
                let _ = wait_pgid_gone(pg, Duration::from_secs(2)).await;
            }
        }
    }

    // Disarm only once the process group is confirmed empty; otherwise leave armed for Drop.
    if pgid.is_none_or(|pg| !procstat::pgid_alive(pg)) {
        guard.disarm();
    } else {
        forced = true;
        status_ok = false;
    }

    StopOutcome {
        elapsed: t.elapsed(),
        graceful: !forced && status_ok,
        forced,
        exit_code,
        stranded_cleaned,
    }
}

async fn until<F, Fut>(what: &str, within: Duration, every: Duration, mut f: F) -> Result<()>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let end = Instant::now() + within;
    loop {
        if f().await {
            return Ok(());
        }
        if Instant::now() >= end {
            bail!("timed out after {within:?} waiting for {what}");
        }
        tokio::time::sleep(every).await;
    }
}

fn ms_since(t: Instant) -> f64 {
    t.elapsed().as_secs_f64() * 1000.0
}

/// A directory removed when dropped, even when a run fails part way.
struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Exclusively creates a short per-edge runtime directory (`create_dir` fails on collision) so
/// concurrent runs cannot share a socket path and Unix socket paths stay well under 107 bytes.
fn exclusive_runtime_dir() -> Result<TempDir> {
    static NEXT_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let tmp = std::env::temp_dir();
    let base = if tmp.as_os_str().len() <= 64 {
        tmp
    } else {
        PathBuf::from("/tmp")
    };
    let pid = std::process::id();
    for _ in 0..1024 {
        let seq = NEXT_SEQ.fetch_add(1, Ordering::Relaxed);
        let candidate = base.join(format!("pwl-{pid}-{seq}"));
        match std::fs::create_dir(&candidate) {
            Ok(()) => return Ok(TempDir(candidate)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(anyhow!(
                    "creating exclusive runtime dir {}: {e}",
                    candidate.display()
                ));
            }
        }
    }
    bail!(
        "could not allocate an exclusive edge runtime directory under {}",
        base.display()
    )
}

/// One edge of the run's core.
struct EdgeProc {
    /// Its name in the sampler, the results and its log file: `edge`, then `edge-2`, `edge-3`, …
    name: String,
    id: String,
    dir: PathBuf,
    /// Its runtime dir; held so it goes when the edge does.
    _run_dir: TempDir,
    /// `--config`, `--data-dir` and `--runtime-dir`.
    common: Vec<String>,
    /// Where it answers plain DNS, DoT and DoH.
    dns: SocketAddr,
    dot: SocketAddr,
    doh: SocketAddr,
    child: Option<Child>,
    pgid_guard: ProcessGroupGuard,
}

impl EdgeProc {
    async fn stop(&mut self, wait: Duration) -> Option<StopOutcome> {
        let mut child = self.child.take()?;
        let cid = child.id();
        let mut guard = std::mem::replace(&mut self.pgid_guard, ProcessGroupGuard::new(None));
        Some(stop_child_tree(&mut child, cid, &mut guard, wait).await)
    }
}

/// The suffix of edge `i`'s names: none for the first, then `-2`, `-3`, …
fn edge_suffix(i: usize) -> String {
    if i == 0 {
        String::new()
    } else {
        format!("-{}", i + 1)
    }
}

/// One run's processes and endpoints.
struct Instance {
    work: PathBuf,
    core_bin: PathBuf,
    edge_bin: PathBuf,
    core_dir: PathBuf,
    core: Option<Child>,
    /// Armed process-group guard for `core` (and any launcher/recorder descendants).
    core_guard: ProcessGroupGuard,
    /// Verified `picket-core` `(pid, start_ticks)` identity (differs from `core.id()` when launched
    /// under a profiler wrapper; `start_ticks` prevents signaling or sampling a reused PID).
    core_target_pid: Option<(u32, u64)>,
    /// Sampler timestamp (ms) verified against the actual `picket-core` child's kernel start time.
    core_started_at_ms: Option<u64>,
    api: Core,
    /// At least one. The loads go to the first.
    edges: Vec<EdgeProc>,
    /// The UniFi controller every edge reads.
    controller: Option<Controller>,
    /// The first edge's id and plain DNS.
    edge_id: String,
    dns: SocketAddr,
    upstream: Upstream,
}

/// Justified kernel tick and syscall quantization tolerance for child start-time alignment:
/// `/proc/uptime` (10 ms) + `/proc/<pid>/stat` `starttime` (1 clock tick) + syscall read jitter.
fn start_clock_tolerance_ms(tck: f64) -> u64 {
    let tick_ms = if tck.is_finite() && tck > 0.0 {
        Duration::try_from_secs_f64(2.0 / tck)
            .ok()
            .and_then(|d| u64::try_from(d.as_millis()).ok())
            .unwrap_or(20)
    } else {
        20
    };
    tick_ms.saturating_add(80)
}

/// Aligns the verified `picket-core` child's start timestamp on the sampler clock using kernel
/// `/proc/<pid>/stat` `starttime` within `[spawn_before_ms, spawn_healthy_ms]`.
/// Rejects (`None`) estimates outside the justified kernel tick/measurement tolerance rather than
/// silently clamping arbitrary or stale process ages into the spawn window.
fn aligned_core_start_ms(
    spawn_before_ms: u64,
    spawn_healthy_ms: u64,
    now_after_ms: u64,
    proc_age_ms: Option<u64>,
    tol_ms: u64,
) -> Option<u64> {
    let age_ms = proc_age_ms?;
    let hi = spawn_healthy_ms.max(spawn_before_ms);
    let est = i128::from(now_after_ms) - i128::from(age_ms);
    let lo_i = i128::from(spawn_before_ms);
    let hi_i = i128::from(hi);
    let tol_i = i128::from(tol_ms);
    if est < lo_i - tol_i || est > hi_i + tol_i {
        return None;
    }
    let clamped = est.clamp(lo_i, hi_i);
    u64::try_from(clamped).ok()
}

impl Instance {
    fn core_command(&self) -> Result<Command> {
        let mut c = Command::new(&self.core_bin);
        c.args(["run", "--data-dir"])
            .arg(&self.core_dir)
            // Pinned: the harness's machine may run no time service (README).
            .env("PICKET_CLOCK_SYNCED", "1")
            // What the service unit sets; `run` would otherwise re-exec itself to set them.
            .env("SQLITE_TMPDIR", self.core_dir.join("tmp"))
            .env("MALLOC_ARENA_MAX", "2")
            // A plain log: the churn's stages read its build lines.
            .env("NO_COLOR", "1")
            .env("RUST_LOG", "info")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(log_file(&self.work.join("core.log"))?)
            .process_group(0)
            .kill_on_drop(true);
        Ok(c)
    }

    async fn start_core(&mut self, sampler: &Sampler) -> Result<()> {
        let spawn_before_ms = sampler.now_ms();
        self.core_started_at_ms = None;
        self.core_target_pid = None;
        let child = self.core_command()?.spawn().context("starting picket-core")?;
        let spawned_pid = child.id();
        if let Some(pid) = spawned_pid {
            sampler.track("core", pid);
        }
        self.core_guard = ProcessGroupGuard::new(spawned_pid);
        self.core = Some(child);
        let api = self.api.clone();
        until(
            "core's /healthz",
            Duration::from_secs(120),
            Duration::from_millis(50),
            || {
                let api = api.clone();
                async move { api.healthy().await }
            },
        )
        .await?;
        let spawn_healthy_ms = sampler.now_ms();
        // Resolve the actual `picket-core` process strictly; never fall back to the launcher PID
        // or launcher clock if `picket-core` cannot be identified.
        let actual_pid = spawned_pid.and_then(|root| procstat::resolve_descendant_pid(root, "picket-core"));
        if let Some(pid) = actual_pid {
            self.core_target_pid = procstat::proc_start_ticks(pid).map(|ticks| (pid, ticks));
            if Some(pid) != spawned_pid {
                sampler.track("core", pid);
            }
            let tck = procstat::clk_tck();
            let age_before_ms = sampler.now_ms();
            let proc_age_ms = procstat::proc_start_age_ms(pid, tck);
            let now_after_ms = sampler.now_ms();
            let tol_ms = start_clock_tolerance_ms(tck);
            let bracket_ms = now_after_ms.saturating_sub(age_before_ms);
            self.core_started_at_ms = if bracket_ms <= tol_ms {
                aligned_core_start_ms(
                    spawn_before_ms,
                    spawn_healthy_ms,
                    now_after_ms,
                    proc_age_ms,
                    tol_ms,
                )
            } else {
                None
            };
        }
        Ok(())
    }

    /// Resolves the live verified `picket-core` PID without falling back to a launcher PID.
    fn resolved_core_pid(&self) -> Option<u32> {
        let launcher = self.core.as_ref().and_then(Child::id);
        launcher
            .and_then(|root| procstat::resolve_descendant_pid(root, "picket-core"))
            .or_else(|| {
                self.core_target_pid
                    .filter(|(pid, ticks)| procstat::pid_matches_instance(*pid, *ticks, "picket-core"))
                    .map(|(pid, _)| pid)
            })
    }

    /// Stops `core`, signaling the live resolved child PID when under a launcher, keeping the
    /// process group guard armed throughout the awaited shutdown, and guaranteeing cleanup on every
    /// path. Never signals a stale cached numeric PID if no live descendant is found; falls back
    /// to launcher/process-group cleanup so a reused PID cannot be signaled.
    async fn stop_core(&mut self, wait: Duration) -> Option<StopOutcome> {
        let mut child = self.core.take()?;
        let mut guard = std::mem::replace(&mut self.core_guard, ProcessGroupGuard::new(None));
        let launcher_pid = child.id();
        self.core_target_pid = None;
        let target_pid = launcher_pid
            .and_then(|root| procstat::resolve_descendant_pid(root, "picket-core"))
            .or(launcher_pid);
        let effective_wait = if target_pid != launcher_pid {
            wait.max(Duration::from_secs(120))
        } else {
            wait
        };
        Some(stop_child_tree(&mut child, target_pid, &mut guard, effective_wait).await)
    }
}

fn log_file(p: &Path) -> Result<Stdio> {
    let f = std::fs::OpenOptions::new().create(true).append(true).open(p)?;
    Ok(Stdio::from(f))
}

/// Runs a one-shot setup/metadata command inside its own process group with an armed
/// [`ProcessGroupGuard`] so cancelling the future (e.g. on harness `SIGTERM`) cleans up both
/// the command and any child processes it spawned.
async fn run_cmd(bin: &Path, args: &[&str]) -> Result<String> {
    let child = Command::new(bin)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .kill_on_drop(true)
        .spawn()
        .with_context(|| format!("spawning {}", bin.display()))?;
    let mut guard = ProcessGroupGuard::new(child.id());
    let out = child.wait_with_output().await?;
    if let Some(pg) = guard.pgid()
        && !wait_pgid_gone(pg, Duration::from_millis(200)).await
    {
        signal_process_group("-KILL", pg).await;
        let _ = wait_pgid_gone(pg, Duration::from_secs(2)).await;
    }
    if guard.pgid().is_none_or(|pg| !procstat::pgid_alive(pg)) {
        guard.disarm();
    }
    if !out.status.success() {
        bail!(
            "{} {}: {}\n{}",
            bin.display(),
            args.join(" "),
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Creates the data directories, registers the edges, starts core and configures it, then
/// starts the edges.
async fn setup(args: &RunArgs, p: &Profile, work: &Path, sampler: &Sampler) -> Result<Instance> {
    let core_dir = work.join("core");
    let edge_count = p.edges.max(1);
    let upstream = Upstream::start(p.upstream_ttl)?;
    let controller = Controller::start(&args.edge_bin).await?;
    let mut all_ports = alloc_ports(4 + 3 * edge_count)?.into_iter();
    let mut next_port = || {
        all_ports
            .next()
            .ok_or_else(|| anyhow!("port allocation exhausted"))
    };
    let (web, edge_api, downloads, metrics) = (next_port()?, next_port()?, next_port()?, next_port()?);
    let core_dir_s = core_dir.display().to_string();
    let out = run_cmd(
        &args.core_bin,
        &[
            "init",
            "--data-dir",
            &core_dir_s,
            "--web-port",
            &web.to_string(),
            "--edge-port",
            &edge_api.to_string(),
            "--downloads-port",
            &downloads.to_string(),
            "--metrics-port",
            &metrics.to_string(),
        ],
    )
    .await?;
    let fingerprint = out
        .lines()
        .find_map(|l| l.strip_prefix("Identity: "))
        .and_then(|l| l.split_whitespace().next())
        .ok_or_else(|| anyhow!("no identity in init's output"))?
        .to_string();
    let password = out
        .lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .ok_or_else(|| anyhow!("no password in init's output"))?
        .trim()
        .to_string();
    let cfg = work.join("edge.json");
    tokio::fs::write(
        &cfg,
        serde_json::to_vec_pretty(&json!({
            "core_url": format!("https://127.0.0.1:{edge_api}"),
            "core_key": fingerprint,
            "updates_enabled": false,
        }))?,
    )
    .await?;
    let mut edges = Vec::new();
    for i in 0..edge_count {
        let suffix = edge_suffix(i);
        let name = format!("edge{suffix}");
        let dir = work.join(&name);
        // The edge's admin socket lives in its runtime dir and a Unix socket path holds at most
        // 107 bytes, which a results directory deep in a checkout can exceed: an exclusively
        // created short directory under the temp dir instead.
        let run_dir = exclusive_runtime_dir()?;
        let common = vec![
            "--config".to_string(),
            cfg.display().to_string(),
            "--data-dir".to_string(),
            dir.display().to_string(),
            "--runtime-dir".to_string(),
            run_dir.0.display().to_string(),
        ];
        let mut key_args: Vec<&str> = vec!["key"];
        key_args.extend(common.iter().map(String::as_str));
        let key = run_cmd(&args.edge_bin, &key_args).await?.trim().to_string();
        let bench = format!("bench{suffix}");
        let id = run_cmd(
            &args.core_bin,
            &[
                "edges",
                "add",
                "--data-dir",
                &core_dir_s,
                "--name",
                &bench,
                "--key",
                &key,
            ],
        )
        .await?
        .trim()
        .to_string();
        let [dns, dot, doh] =
            [next_port()?, next_port()?, next_port()?].map(|port| SocketAddr::from(([127, 0, 0, 1], port)));
        edges.push(EdgeProc {
            name,
            id,
            dir,
            _run_dir: run_dir,
            common,
            dns,
            dot,
            doh,
            child: None,
            pgid_guard: ProcessGroupGuard::new(None),
        });
    }
    let (edge_id, dns) = edges
        .first()
        .map(|e| (e.id.clone(), e.dns))
        .ok_or_else(|| anyhow!("no edge"))?;
    let mut inst = Instance {
        work: work.to_path_buf(),
        core_bin: args.core_bin.clone(),
        edge_bin: args.edge_bin.clone(),
        core_dir,
        core: None,
        core_guard: ProcessGroupGuard::new(None),
        core_target_pid: None,
        core_started_at_ms: None,
        api: Core::new(web, metrics, &password)?,
        edges,
        controller: Some(controller),
        edge_id,
        dns,
        upstream,
    };
    inst.start_core(sampler).await?;
    configure(&inst).await?;
    for e in &mut inst.edges {
        let mut edge_args: Vec<&str> = vec!["run"];
        edge_args.extend(e.common.iter().map(String::as_str));
        let child = Command::new(&inst.edge_bin)
            .args(&edge_args)
            .env("PICKET_CLOCK_SYNCED", "1")
            .env("PICKET_TEST_DNS", e.dns.to_string())
            .env("PICKET_TEST_DOT", e.dot.to_string())
            .env("PICKET_TEST_DOH", e.doh.to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(log_file(&work.join(format!("{}.log", e.name)))?)
            .process_group(0)
            .kill_on_drop(true)
            .spawn()
            .context("starting picket-test-edge")?;
        if let Some(pid) = child.id() {
            sampler.track(&e.name, pid);
            e.pgid_guard = ProcessGroupGuard::new(Some(pid));
        }
        e.child = Some(child);
    }
    assign(&inst).await?;
    Ok(inst)
}

/// `picket-test-edge controller`: the UniFi controller that lists the edges' simulated LAN.
struct Controller {
    /// What core needs to connect an edge to it (`url`, `api_key`, `pin_sha256`, `network`).
    connection: Value,
    _child: Child,
    _pgid_guard: ProcessGroupGuard,
}

impl Controller {
    async fn start(edge_bin: &Path) -> Result<Self> {
        let mut child = Command::new(edge_bin)
            .arg("controller")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .process_group(0)
            .kill_on_drop(true)
            .spawn()
            .with_context(|| format!("spawning {}", edge_bin.display()))?;
        let guard = ProcessGroupGuard::new(child.id());
        let out = child.stdout.take().context("the controller's stdout")?;
        let mut line = String::new();
        tokio::time::timeout(Duration::from_secs(10), BufReader::new(out).read_line(&mut line))
            .await
            .context("the test controller printed nothing")??;
        Ok(Self {
            connection: serde_json::from_str(&line).context("reading the test controller's line")?,
            _child: child,
            _pgid_guard: guard,
        })
    }
}

/// Connects each edge to the controller and gives its network the default profile, once the edge
/// has read it.
async fn assign(inst: &Instance) -> Result<()> {
    let a = &inst.api;
    let c = &inst.controller.as_ref().context("no test controller")?.connection;
    a.send(
        reqwest::Method::PUT,
        "/secrets/bench_unifi",
        &json!({"value": c["api_key"]}),
    )
    .await?;
    for e in &inst.edges {
        let controller = a
            .send(
                reqwest::Method::PUT,
                &format!("/unifi/controllers/{}", e.id),
                &json!({"url": c["url"], "pin_sha256": c["pin_sha256"], "api_key_secret": "bench_unifi"}),
            )
            .await?;
        let read = || async {
            let status = a.get("/unifi/status").await.ok()?;
            let edge = status["edges"].as_array()?.iter().find(|x| x["edge"] == e.id)?;
            Some(edge["site"]["read_id"].as_str()?.to_owned())
        };
        until(
            "the edge to read its controller",
            Duration::from_secs(60),
            Duration::from_millis(50),
            || async { read().await.is_some() },
        )
        .await?;
        // A save sends back the token of the preview of the same change.
        let change = json!({"upsert": [{"edge": e.id, "generation": controller["generation"],
                "object": c["network"], "profile": "default"}]});
        let preview = a.send(reqwest::Method::POST, "/unifi/preview", &change).await?;
        let token = preview["edges"][0]["token"]
            .as_str()
            .context("the preview gives no token")?;
        a.send(
            reqwest::Method::POST,
            &format!("/unifi/bindings?token={token}"),
            &change,
        )
        .await?;
    }
    Ok(())
}

/// The run's configuration through core's UI API: the local upstream, the three manual feeds,
/// two bundles over them, the default profile, and each edge's limits.
async fn configure(inst: &Instance) -> Result<()> {
    let a = &inst.api;
    a.put_entity(
        "upstreams",
        "bench-up",
        json!({"id": "bench-up", "name": "bench-up", "protocol": "udp", "ip": "127.0.0.1",
               "port": inst.upstream.addr.port(), "operator": "local"}),
    )
    .await?;
    a.put_entity(
        "upstream-groups",
        "bench",
        json!({"id": "bench", "name": "bench", "upstreams": ["bench-up"]}),
    )
    .await?;
    // Category `privacy` for both block feeds: a `security` feed's blocks raise alerts, and at
    // these rates alerts would be most of what core does.
    a.manual_feed("bench-hot", "adblock", "privacy").await?;
    a.manual_feed("bench-cold", "plain", "privacy").await?;
    a.manual_feed("bench-allow", "adblock", "mixed").await?;
    a.put_entity(
        "bundles",
        "bench-block",
        json!({"id": "bench-block", "name": "bench-block", "purpose": "block",
               "feeds": [{"feed": "bench-hot"}, {"feed": "bench-cold", "tier": "cold"}]}),
    )
    .await?;
    a.put_entity(
        "bundles",
        "bench-allow",
        json!({"id": "bench-allow", "name": "bench-allow", "purpose": "allow",
               "feeds": [{"feed": "bench-allow"}]}),
    )
    .await?;
    let mut prof = a.get("/profiles/default").await?;
    prof["upstream_group"] = json!("bench");
    prof["allow"] = json!(["allow-common", "bench-allow"]);
    prof["block"] = json!(["block-common", "bench-block"]);
    // The firewall helper isn't part of this harness (#156 owns reply-side firewall costs).
    prof["firewall"]["add_entries"] = json!(false);
    a.send(reqwest::Method::PUT, "/profiles/default", &prof).await?;
    for e in &inst.edges {
        // The per-client admission limit (100 q/s by default) would make the saturate phase
        // measure REFUSED answers. 100,000 is current core's maximum and stays above
        // the generated rate; the results still report refusals if it ever binds (README).
        let mut edge = a.get(&format!("/edges/{}", e.id)).await?;
        // The read view adds `status` and `gateway_id`, which a write refuses.
        if let Some(view) = edge.as_object_mut() {
            view.remove("status");
            view.remove("gateway_id");
        }
        edge["limits"]["client_qps"] = json!(100_000);
        a.send(reqwest::Method::PUT, &format!("/edges/{}", e.id), &edge)
            .await?;
    }
    Ok(())
}

/// A probe socket on 127.0.0.1 with its own ids.
struct Prober {
    sock: tokio::net::UdpSocket,
    id: std::sync::atomic::AtomicU16,
    target: SocketAddr,
}

impl Prober {
    async fn new(target: SocketAddr) -> Result<Self> {
        Ok(Self {
            sock: tokio::net::UdpSocket::bind("127.0.0.1:0").await?,
            id: std::sync::atomic::AtomicU16::new(1),
            target,
        })
    }

    async fn ask(&self, name: &str) -> Option<Outcome> {
        let id = self.id.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        load::probe(&self.sock, self.target, name, dns::TYPE_A, id).await
    }

    async fn is(&self, name: &str, want: Outcome) -> bool {
        self.ask(name).await == Some(want)
    }
}

async fn import(inst: &Instance, inputs: &Inputs, prober: &Prober) -> Result<Import> {
    let mut r = Import::default();
    let a = &inst.api;
    // The bundles were built empty when they were defined: the import's versions are the next.
    let mut before = BTreeMap::new();
    for b in ["bench-block", "bench-allow"] {
        before.insert(b.to_string(), a.bundle_status(b).await?.head);
    }
    let t0 = Instant::now();
    let mut versions = BTreeMap::new();
    // Saved one after the other, as an operator adding three lists would; the runs overlap.
    for f in [&inputs.hot, &inputs.cold, &inputs.allow] {
        let t = Instant::now();
        let v = a.save_file(f.id, &f.render()).await?;
        r.upload_ms.insert(f.id.to_string(), ms_since(t));
        versions.insert(f.id.to_string(), v);
    }
    let deadline = Instant::now() + Duration::from_secs(1800);
    let mut pending_feeds: Vec<String> = versions.keys().cloned().collect();
    let mut pending_bundles = vec!["bench-block".to_string(), "bench-allow".to_string()];
    let probes = [
        (
            inputs.hot_blocked.first().cloned().unwrap_or_default(),
            Outcome::Blocked,
        ),
        (
            inputs.cold_blocked.first().cloned().unwrap_or_default(),
            Outcome::Blocked,
        ),
        (
            inputs.allow.names.first().cloned().unwrap_or_default(),
            Outcome::NoError,
        ),
    ];
    let t0_us = api::now_us() - i64::try_from(t0.elapsed().as_micros()).unwrap_or(0);
    loop {
        if Instant::now() > deadline {
            bail!(
                "the import didn't finish in 30 minutes: feeds {pending_feeds:?}, bundles {pending_bundles:?}"
            );
        }
        let mut still = Vec::new();
        for f in pending_feeds.drain(..) {
            let want = versions.get(&f).cloned().flatten();
            let run = a.newest_run(&f).await.ok().flatten();
            let done =
                matches!(&run, Some((_, v, Some(_))) if *v == want) && !a.feed_busy(&f).await.unwrap_or(true);
            if done {
                r.ingested_ms.insert(f, ms_since(t0));
            } else {
                still.push(f);
            }
        }
        pending_feeds = still;
        if pending_feeds.is_empty() {
            let mut still = Vec::new();
            for b in pending_bundles.drain(..) {
                let s = a.bundle_status(&b).await.unwrap_or_default();
                if s.status == "ok" && !s.building && s.head.is_some() && before.get(&b) != Some(&s.head) {
                    let at = s
                        .built_at
                        .as_deref()
                        .and_then(api::parse_ts_us)
                        .unwrap_or_else(api::now_us);
                    r.published_ms.insert(b.clone(), (at - t0_us) as f64 / 1000.0);
                    r.bundle_stats.insert(b, s.stats);
                } else {
                    still.push(b);
                }
            }
            pending_bundles = still;
        }
        if pending_feeds.is_empty() && pending_bundles.is_empty() {
            let mut all = true;
            for (n, want) in &probes {
                all &= prober.is(n, *want).await;
            }
            if all {
                r.effective_ms = ms_since(t0);
                return Ok(r);
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// The build lines of core's log that place a build in time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LogMark {
    /// "bundle build started": the build's setup step is done (its first on the heavy lane).
    Started,
    /// "bundle built": the commit and what runs right after it are done.
    Built,
}

/// `line` without ANSI escapes (core colours its log unless `NO_COLOR` is set).
fn strip_ansi(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        if c != '\u{1b}' {
            out.push(c);
            continue;
        }
        // CSI: ESC [ parameters, then a final byte in @..=~.
        if chars.next() == Some('[') {
            for c in chars.by_ref() {
                if ('@'..='~').contains(&c) {
                    break;
                }
            }
        }
    }
    out
}

/// `bundle`'s build lines in core's log, with their times (wall clock, microseconds). The log
/// is `tracing`'s default format: the time, the level, the target, the message, then
/// `key=value` fields.
fn log_marks(log: &str, bundle: &str) -> Vec<(LogMark, i64)> {
    let field = format!("bundle={bundle}");
    log.lines()
        .filter_map(|l| {
            let l = strip_ansi(l);
            let mark = if l.contains(" bundle build started ") {
                LogMark::Started
            } else if l.contains(" bundle built ") {
                LogMark::Built
            } else {
                return None;
            };
            if !l.split_whitespace().any(|t| t == field) {
                return None;
            }
            Some((mark, api::parse_ts_us(l.split_whitespace().next()?)?))
        })
        .collect()
}

/// Publications of one edge's delivery channel. Keep every event: selecting only the latest
/// would hide a replacement between the API observation and the DNS answer.
fn delivery_marks(log: &str, edge: &str, kind: api::DeliveryKind) -> Vec<DeliveryMark> {
    let message = match kind {
        api::DeliveryKind::Config => " edge config published ",
        api::DeliveryKind::Manifest => " edge manifest published ",
    };
    let field = format!("edge={edge}");
    log.lines()
        .filter_map(|line| {
            let line = strip_ansi(line);
            if !line.contains(message) || !line.split_whitespace().any(|v| v == field) {
                return None;
            }
            let id = if kind == api::DeliveryKind::Config {
                line.split_whitespace()
                    .find_map(|v| v.strip_prefix("config="))
                    .map(str::to_owned)
            } else {
                None
            };
            Some(DeliveryMark {
                at_us: api::parse_ts_us(line.split_whitespace().next()?)?,
                id,
            })
        })
        .collect()
}

/// Attribute only a unique publication observed before this edge's first successful probes.
/// A later edge may answer after another publication; its status must not retime earlier edges.
fn attributed_delivery(
    log: &str,
    edge: &str,
    evidence: &mut DeliveryEvidence,
    window: &DeliveryWindow,
) -> Option<i64> {
    let checked = (|| -> Result<i64, &'static str> {
        let publication = evidence
            .publication
            .as_ref()
            .ok_or("no pre-answer publication observation")?;
        let observed = evidence.observed_at_us.ok_or("missing observation time")?;
        let answered = evidence.answered_at_us.ok_or("missing answer time")?;
        let bound = window
            .committed_at_us
            .or(window.built_at_us)
            .ok_or("missing build boundary")?;
        evidence.log_publications = delivery_marks(log, edge, publication.kind)
            .into_iter()
            .filter(|m| m.at_us >= bound && m.at_us <= answered)
            .collect();
        if !(bound <= publication.published_at_us
            && publication.published_at_us <= observed
            && observed <= answered)
        {
            return Err("publication was not observed between commit and answer");
        }
        if evidence.log_publications.len() != 1 {
            return Err("publication log is missing or ambiguous before answer");
        }
        let mark = &evidence.log_publications[0];
        if mark.at_us < publication.published_at_us || mark.at_us > observed {
            return Err("publication log does not precede its API observation");
        }
        // Core logs the first 16 characters of legacy config hashes (ids::short_id).
        let short_id = publication.id.get(..16).unwrap_or(&publication.id);
        if publication.kind == api::DeliveryKind::Config && mark.id.as_deref() != Some(short_id) {
            return Err("publication log names a different config");
        }
        let elapsed = window.answered_ms - ms_between(window.saved_at_us, publication.published_at_us);
        if !elapsed.is_finite() || elapsed < 0.0 {
            return Err("publication would produce a negative or invalid apply duration");
        }
        Ok(publication.published_at_us)
    })();
    match checked {
        Ok(at) => Some(at),
        Err(reason) => {
            evidence.unavailable = Some(reason.into());
            None
        }
    }
}

/// Milliseconds from `a` to `b` (microsecond timestamps).
fn ms_between(a: i64, b: i64) -> f64 {
    (b - a) as f64 / 1000.0
}

/// What a change is measured against.
struct ChangeCtx<'a> {
    inst: &'a Instance,
    /// One per edge, in setup order.
    probers: &'a [Prober],
    sampler: &'a Sampler,
    tck: f64,
    /// Core's CPU in the steady phase, in cores (the fan-out's baseline).
    steady_core_cores: f64,
}

/// One change to the hot feed: `remove` names out, `add` names in; timed stage by stage.
async fn change(
    cx: &ChangeCtx<'_>,
    index: usize,
    hot: &mut Vec<String>,
    add: &[String],
    remove: &[String],
    cold: &HashSet<String>,
) -> Change {
    let mut c = Change {
        index,
        added: add.len(),
        removed: remove.len(),
        ..Change::default()
    };
    let (inst, probers) = (cx.inst, cx.probers);
    let a = &inst.api;
    let gone: HashSet<&String> = remove.iter().collect();
    hot.retain(|n| !gone.contains(n));
    hot.extend(add.iter().cloned());
    let remaining: HashSet<String> = hot.iter().cloned().collect();
    // A removed name nothing else covers, so its unblocking shows the new version.
    let removed_probe = remove
        .iter()
        .find(|n| !feedgen::covered(n, &remaining) && !feedgen::covered(n, cold))
        .cloned();
    let added_probe = add.first().cloned().unwrap_or_default();
    let prev_head = a.bundle_status("bench-block").await.ok().and_then(|s| s.head);
    let content = feedgen::render("adblock", false, hot);
    let t0 = Instant::now();
    let t0_us = api::now_us();
    let version = match a.save_file("bench-hot", &content).await {
        Ok(v) => v,
        Err(e) => {
            c.error = Some(format!("{e:#}"));
            return c;
        }
    };
    c.save_ms = ms_since(t0);
    let mut ingested: Option<f64> = None;
    let mut published: Option<api::BundleStatus> = None;
    let mut answered: Vec<Option<f64>> = vec![None; probers.len()];
    c.edge_delivery = vec![DeliveryEvidence::default(); probers.len()];
    let deadline = Instant::now() + Duration::from_secs(600);
    let last_answer_ms = loop {
        if Instant::now() > deadline {
            c.error = Some(format!(
                "not effective within 10 minutes (ingested {ingested:?}, published {}, {} of {} edges answering by it)",
                published.is_some(),
                answered.iter().flatten().count(),
                probers.len()
            ));
            return c;
        }
        if ingested.is_none() {
            let run = a.newest_run("bench-hot").await.ok().flatten();
            if matches!(&run, Some((_, v, Some(_))) if *v == version)
                && !a.feed_busy("bench-hot").await.unwrap_or(true)
            {
                ingested = Some(ms_since(t0));
            }
        }
        if published.is_none() {
            let s = a.bundle_status("bench-block").await.unwrap_or_default();
            if s.status == "ok" && s.head.is_some() && s.head != prev_head {
                published = Some(s);
            }
        }
        if published.is_none() {
            tokio::time::sleep(Duration::from_millis(50)).await;
            continue;
        }
        for (i, (pr, at)) in probers.iter().zip(answered.iter_mut()).enumerate() {
            if at.is_some() {
                continue;
            }
            let evidence = &mut c.edge_delivery[i];
            if evidence.publication.is_none() {
                let candidate = a
                    .get(&format!("/edges/{}/status", inst.edges[i].id))
                    .await
                    .ok()
                    .and_then(|v| api::delivery_publication(&v))
                    .filter(|p| {
                        published
                            .as_ref()
                            .and_then(|s| s.built_at.as_deref())
                            .and_then(api::parse_ts_us)
                            .is_some_and(|b| p.published_at_us >= b)
                    });
                if let Some(candidate) = candidate {
                    evidence.publication = Some(candidate);
                    evidence.observed_at_us = Some(api::now_us());
                }
            }
            let added_ok = pr.is(&added_probe, Outcome::Blocked).await;
            let removed_ok = match &removed_probe {
                Some(n) => pr.is(n, Outcome::NoError).await,
                None => true,
            };
            if added_ok && removed_ok {
                *at = Some(ms_since(t0));
                evidence.answered_at_us = Some(api::now_us());
            }
        }
        if answered.iter().all(Option::is_some) {
            break cx.sampler.now_ms();
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    let answered: Vec<f64> = answered.into_iter().flatten().collect();
    c.total_ms = answered.iter().copied().reduce(f64::max);
    c.ingest_ms = ingested.map(|i| i - c.save_ms);
    let rel = |us: i64| ms_between(t0_us, us);
    // Core's own times of the stages.
    let Some(s) = published else { return c };
    let built_us = s.built_at.as_deref().and_then(api::parse_ts_us);
    let requested_us = built_us.zip(
        s.stats
            .get("duration_ms")
            .and_then(Value::as_u64)
            .and_then(|d| i64::try_from(d).ok()),
    );
    let requested_us = requested_us.map(|(b, d)| b - d.saturating_mul(1000));
    let core_log = tokio::fs::read_to_string(inst.work.join("core.log"))
        .await
        .unwrap_or_default();
    let marks = log_marks(&core_log, "bench-block");
    let lane_us = built_us.and_then(|b| {
        marks
            .iter()
            .filter(|(m, t)| *m == LogMark::Started && *t >= t0_us && *t <= b)
            .map(|(_, t)| *t)
            .max()
    });
    let committed_us = built_us.and_then(|b| {
        marks
            .iter()
            .filter(|(m, t)| *m == LogMark::Built && *t >= b)
            .map(|(_, t)| *t)
            .min()
    });
    let delivery_us: Vec<Option<i64>> = inst
        .edges
        .iter()
        .zip(&mut c.edge_delivery)
        .zip(&answered)
        .map(|((edge, evidence), answered_ms)| {
            attributed_delivery(
                &core_log,
                &edge.id,
                evidence,
                &DeliveryWindow {
                    committed_at_us: committed_us,
                    built_at_us: built_us,
                    saved_at_us: t0_us,
                    answered_ms: *answered_ms,
                },
            )
        })
        .collect();
    c.debounce_ms = requested_us.zip(ingested).map(|(r, i)| rel(r) - i);
    c.lane_wait_ms = requested_us.zip(lane_us).map(|(r, l)| ms_between(r, l));
    c.build_ms = lane_us.zip(built_us).map(|(l, b)| ms_between(l, b));
    c.commit_ms = built_us.zip(committed_us).map(|(b, k)| ms_between(b, k));
    c.committed_at_ms = committed_us.or(built_us).map(rel);
    c.edge_config_ms = delivery_us
        .iter()
        .map(|f| committed_us.zip(*f).map(|(k, f)| ms_between(k, f)))
        .collect();
    c.edge_apply_ms = delivery_us
        .iter()
        .zip(&answered)
        .map(|(f, at)| f.map(|f| at - rel(f)))
        .collect();
    c.config_ms = c.edge_config_ms.first().copied().flatten();
    c.apply_ms = c.edge_apply_ms.first().copied().flatten();
    c.edge_effective_ms = answered;
    // Core's CPU from the commit to the last edge answering: wait for a sample past the last
    // answer, then read the samples that bracket the span.
    if let Some(k) = committed_us.or(built_us) {
        tokio::time::sleep(Duration::from_millis(300)).await;
        let back = u64::try_from((api::now_us() - k) / 1000).unwrap_or(0);
        let from = cx.sampler.now_ms().saturating_sub(back);
        if let Some((cpu, span)) =
            procstat::cpu_ms_between(&cx.sampler.snapshot(), "core", from, last_answer_ms, cx.tck)
        {
            c.fanout_core_cpu_ms = Some(cpu);
            c.fanout_core_excess_ms = Some((cpu - cx.steady_core_cores * span).max(0.0));
        }
    }
    c
}

fn phase(
    name: &str,
    from_ms: u64,
    to_ms: u64,
    samples: &[procstat::Sample],
    tck: f64,
    dns: Option<DnsFigures>,
) -> Phase {
    let resources = procstat::window(samples, from_ms, to_ms, tck);
    Phase {
        name: name.into(),
        from_ms,
        to_ms,
        contended: resources.foreign_cpu_mean > report::CONTENDED_FOREIGN_CPU,
        resources,
        dns,
    }
}

async fn log_records(a: &Core) -> Result<f64> {
    a.metric_counter_sum("picket_log_records_total")
        .await?
        .ok_or_else(|| anyhow!("picket_log_records_total missing from /metrics"))
}

/// Both counters describe the same completed metrics response.
async fn drain_counters(core: &Core) -> (Option<f64>, Option<f64>) {
    let Ok(body) = core.metrics_body().await else {
        return (None, None);
    };
    let counter = |name| api::parse_metric_counter_sum(&body, name).ok().flatten();
    (
        counter("picket_log_records_total"),
        counter("picket_queries_total"),
    )
}

/// Scrapes both drain counters from one `/metrics` response before the absolute `deadline`.
async fn drain_counters_before(core: &Core, deadline: Instant) -> (Option<f64>, Option<f64>) {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return (None, None);
    }
    tokio::time::timeout(remaining, drain_counters(core))
        .await
        .unwrap_or((None, None))
}

/// Observes single-response drain counters while bounding the initial scrape, every later scrape,
/// and every inter-observation sleep by the absolute `max_s` deadline.
async fn run_drain(
    core: &Core,
    quiet_s: f64,
    heartbeat_wait_s: f64,
    max_s: f64,
    poll_interval: Duration,
) -> (Instant, DrainTracker, bool, bool) {
    let t = Instant::now();
    let deadline = t + Duration::from_secs_f64(max_s.max(0.0));
    let (initial_logs, initial_queries) = drain_counters_before(core, deadline).await;
    let initial_logs_at = Instant::now();
    let mut drain_tracker = DrainTracker::new(
        t,
        quiet_s,
        heartbeat_wait_s,
        max_s,
        initial_queries,
        initial_logs,
        initial_logs_at,
    );
    let (drain_quiet_met, drain_deadline_hit) = loop {
        let now = Instant::now();
        if let Some(done) = drain_tracker.done(now) {
            break done;
        }
        let remaining = deadline.saturating_duration_since(now);
        if remaining.is_zero() {
            break (drain_tracker.quiet_met(), true);
        }
        tokio::time::sleep(poll_interval.min(remaining)).await;
        let before_scrape = Instant::now();
        if let Some(done) = drain_tracker.done(before_scrape) {
            break done;
        }
        let scrape_sent_at = Instant::now();
        let (logs, queries) = drain_counters_before(core, deadline).await;
        let logs_at = Instant::now();
        drain_tracker.observe(scrape_sent_at, logs_at, logs, queries);
    };
    (t, drain_tracker, drain_quiet_met, drain_deadline_hit)
}

/// The open loop on a blocking thread of its own, so the async runtime keeps serving the API
/// polling and the probes; `stop` ends the sending early.
#[cfg(test)]
fn open_loop_thread(
    target: SocketAddr,
    socks: &[Arc<ClientSock>],
    qgen: QueryGen,
    rate: f64,
    secs: f64,
    stop: Option<Arc<AtomicBool>>,
) -> tokio::task::JoinHandle<load::Recorded> {
    let socks = socks.to_vec();
    tokio::task::spawn_blocking(move || load::open_loop(target, &socks, qgen, rate, secs, stop.as_deref()))
}

async fn joined(h: tokio::task::JoinHandle<load::Recorded>, what: &str) -> Result<load::Recorded> {
    h.await.map_err(|e| anyhow!("{what} load: {e}"))
}

/// Runs a fixed-duration blocking open-loop load that aborts promptly on future cancellation.
async fn run_open_loop_cancellable(
    what: &str,
    target: SocketAddr,
    socks: &[Arc<ClientSock>],
    qgen: QueryGen,
    rate: f64,
    secs: f64,
) -> Result<load::Recorded> {
    let abort = AbortOnDrop(Arc::new(AtomicBool::new(false)));
    let (socks, abort_w) = (socks.to_vec(), abort.0.clone());
    let h = tokio::task::spawn_blocking(move || {
        load::open_loop_abortable(target, &socks, qgen, rate, secs, None, Some(&abort_w))
    });
    joined(h, what).await
}

/// Runs a fixed-duration blocking closed-loop load that aborts promptly on future cancellation.
async fn run_closed_loop_cancellable(
    what: &str,
    target: SocketAddr,
    socks: &[Arc<ClientSock>],
    qgen: QueryGen,
    seed: u64,
    secs: f64,
) -> Result<load::Recorded> {
    let abort = AbortOnDrop(Arc::new(AtomicBool::new(false)));
    let (socks, abort_w) = (socks.to_vec(), abort.0.clone());
    let h = tokio::task::spawn_blocking(move || {
        load::closed_loop_abortable(target, &socks, &qgen, seed, secs, Some(&abort_w))
    });
    joined(h, what).await
}

/// Runs `work` under a blocking open-loop load that stops promptly via [`AbortOnDrop`] if the
/// future is cancelled (e.g. on harness `SIGTERM`/`SIGINT`), while normal completion uses `stop`
/// and joins the worker cleanly.
async fn run_cancellable_load<T, Fut>(
    what: &str,
    target: SocketAddr,
    socks: &[Arc<ClientSock>],
    qgen: QueryGen,
    rate: f64,
    secs: f64,
    work: Fut,
) -> Result<(T, load::Recorded)>
where
    Fut: std::future::Future<Output = T>,
{
    let stop = Arc::new(AtomicBool::new(false));
    let abort = AbortOnDrop(Arc::new(AtomicBool::new(false)));
    let (socks, stop_w, abort_w) = (socks.to_vec(), stop.clone(), abort.0.clone());
    let load = tokio::task::spawn_blocking(move || {
        load::open_loop_abortable(target, &socks, qgen, rate, secs, Some(&stop_w), Some(&abort_w))
    });
    let value = work.await;
    stop.store(true, Ordering::Relaxed);
    let rec = joined(load, what).await?;
    Ok((value, rec))
}

/// Signals `abort` on drop so future cancellation or unwinding interrupts the restart load worker
/// promptly. Because `Drop` cannot await the blocking `JoinHandle`, guaranteed join applies to
/// normal (`Ok`) and error (`Err`) returns from [`run_restart_load`], while cancellation detaches
/// the worker after signaling abort.
struct AbortOnDrop(Arc<AtomicBool>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

/// Runs `work` under an open-loop load with separate normal-stop and abort flags.
///
/// - `Ok`: sets `stop` (preserving any already-scheduled send and the [`load::TIMEOUT`] reply
///   drain) and joins the worker before returning.
/// - `Err`: sets `abort` (interrupting long pacing waits and skipping the reply drain) and joins
///   the worker before returning `work`'s error.
/// - Cancellation / unwind: drops [`AbortOnDrop`], signaling `abort` so the detached worker exits
///   promptly.
async fn run_restart_load<T, Fut>(
    target: SocketAddr,
    socks: &[Arc<ClientSock>],
    qgen: QueryGen,
    rate: f64,
    secs: f64,
    work: Fut,
) -> Result<(T, load::Recorded)>
where
    Fut: std::future::Future<Output = Result<T>>,
{
    let stop = Arc::new(AtomicBool::new(false));
    let abort = AbortOnDrop(Arc::new(AtomicBool::new(false)));
    let (socks, stop_w, abort_w) = (socks.to_vec(), stop.clone(), abort.0.clone());
    let load = tokio::task::spawn_blocking(move || {
        load::open_loop_abortable(target, &socks, qgen, rate, secs, Some(&stop_w), Some(&abort_w))
    });
    let outcome = work.await;
    if outcome.is_ok() {
        stop.store(true, Ordering::Relaxed);
    } else {
        abort.0.store(true, Ordering::Relaxed);
    }
    let rec = joined(load, "restart").await;
    match outcome {
        Ok(value) => Ok((value, rec?)),
        Err(err) => Err(err),
    }
}

#[derive(Clone, Copy)]
struct RestartTiming {
    load_window_s: f64,
    pre_stop: Duration,
    post_online: Duration,
}

impl RestartTiming {
    const DEFAULT: Self = Self {
        load_window_s: 3600.0,
        pre_stop: Duration::from_secs(3),
        post_online: Duration::from_secs(5),
    };
}

/// The restart phase: stops and starts core under open-loop load, waiting for the edge to come
/// back online. Normal and error returns stop and join the worker before returning; cancellation
/// signals abort via [`AbortOnDrop`] so the detached worker exits promptly.
async fn restart_phase(
    inst: &mut Instance,
    sampler: &Sampler,
    socks: &[Arc<ClientSock>],
    qgen: QueryGen,
    rate: f64,
    errors: &mut Vec<String>,
    timing: RestartTiming,
) -> Result<(f64, Restart, load::Recorded)> {
    let ((records_before_restart, res), rec) =
        run_restart_load(inst.dns, socks, qgen, rate, timing.load_window_s, async {
            tokio::time::sleep(timing.pre_stop).await;
            let records_before_restart = log_records(&inst.api)
                .await
                .context("reading pre-restart picket_log_records_total")?;
            let mut res = Restart::default();
            if let Some(outcome) = inst.stop_core(Duration::from_secs(60)).await {
                res.stop_ms = outcome.elapsed.as_secs_f64() * 1000.0;
                if outcome.forced || !outcome.graceful {
                    errors.push(format!(
                        "restart: core stop exited uncleanly (graceful={}, forced={}, exit_code={:?}, stranded_cleaned={})",
                        outcome.graceful, outcome.forced, outcome.exit_code, outcome.stranded_cleaned
                    ));
                }
            }
            let t = Instant::now();
            inst.start_core(sampler).await?;
            res.start_ms = ms_since(t);
            let (api, id) = (inst.api.clone(), inst.edge_id.clone());
            let online = until(
                "the edge back online",
                Duration::from_secs(120),
                Duration::from_millis(50),
                || {
                    let (api, id) = (api.clone(), id.clone());
                    async move {
                        api.get(&format!("/edges/{id}/status"))
                            .await
                            .is_ok_and(|v| v["online"].as_bool() == Some(true))
                    }
                },
            )
            .await;
            match online {
                Ok(()) => res.edge_online_ms = Some(ms_since(t)),
                Err(e) => errors.push(format!("restart: {e:#}")),
            }
            tokio::time::sleep(timing.post_online).await;
            Ok((records_before_restart, res))
        })
        .await?;
    Ok((records_before_restart, res, rec))
}

fn transport(l: &tls::TlsLoad) -> TlsTransport {
    let mut c = l.connects_us.clone();
    c.sort_unstable();
    TlsTransport {
        dns: report::dns_figures(&l.rec),
        connects: u64::try_from(c.len()).unwrap_or(u64::MAX),
        connect_errors: l.connect_errors,
        connect_p50_us: report::pct(&c, 50.0),
        connect_p99_us: report::pct(&c, 99.0),
    }
}

/// The TLS phase: DoT and DoH on the first edge, once it has its LAN-CA certificates, then the
/// UDP load and both encrypted loads at once. Returns the UDP load, the encrypted ones, and the
/// encrypted queries the edge served (it logs those too).
async fn tls_phase(
    inst: &Instance,
    p: &Profile,
    socks: &[Arc<ClientSock>],
    qgen: &QueryGen,
    seed: u64,
    rate: f64,
    allowed: &str,
) -> Result<(load::Recorded, TlsResult, u64)> {
    let (dot, doh) = (inst.edges[0].dot, inst.edges[0].doh);
    let url = format!("https://{doh}/dns-query");
    // The edge asks core to sign its certificates first.
    until(
        "the edge's DoT and DoH",
        Duration::from_secs(180),
        Duration::from_millis(250),
        || {
            let (url, name) = (url.clone(), allowed.to_string());
            async move {
                tls::dot_probe(dot, &name).await == Some(Outcome::NoError)
                    && tls::doh_probe(&url, &name).await == Some(Outcome::NoError)
            }
        },
    )
    .await?;
    let udp_abort = AbortOnDrop(Arc::new(AtomicBool::new(false)));
    let (udp_socks, udp_abort_w) = (socks.to_vec(), udp_abort.0.clone());
    let udp_qgen = qgen.fork(seed, "tls-udp");
    let udp_target = inst.dns;
    let udp_secs = p.tls_s;
    let udp = tokio::task::spawn_blocking(move || {
        load::open_loop_abortable(
            udp_target,
            &udp_socks,
            udp_qgen,
            rate,
            udp_secs,
            None,
            Some(&udp_abort_w),
        )
    });
    let (d, h) = tokio::join!(
        tls::dot(
            dot,
            p.tls_clients,
            p.tls_rate_qps,
            p.tls_s,
            p.tls_reconnect_every,
            qgen,
            seed
        ),
        tls::doh(
            &url,
            p.tls_clients,
            p.tls_rate_qps,
            p.tls_s,
            p.tls_reconnect_every,
            qgen,
            seed
        ),
    );
    let udp = joined(udp, "UDP").await?;
    let (d, h) = (d?, h?);
    Ok((
        udp,
        TlsResult {
            dot: transport(&d),
            doh: transport(&h),
        },
        served(&d.rec) + served(&h.rec),
    ))
}

async fn run_once(
    args: &RunArgs,
    p: &Profile,
    inputs: &Inputs,
    mix: &Mix,
    rep: usize,
    work: &Path,
) -> Result<RunResult> {
    let tck = procstat::clk_tck();
    let sampler = Sampler::start(Duration::from_millis(250));
    sampler.track("harness", std::process::id());
    let mut r = RunResult {
        repeat: rep,
        started_unix_s: api::now_us() / 1_000_000,
        ..RunResult::default()
    };
    let mut marks: Vec<(String, u64, u64, Option<DnsFigures>)> = Vec::new();
    let mut answered: u64 = 0;
    let socks = load::bind_clients(p.clients, 0)?;
    let qgen = QueryGen::new(inputs, mix, args.seed, &format!("load-{rep}"));
    let rate = args.rate.unwrap_or(p.rate_qps);

    // 0. control: the same generator and sockets against the harness's own responder, before
    // core or an edge runs.
    if p.control_s > 0.0 {
        let echo = load::Echo::start()?;
        let from = sampler.now_ms();
        let rec = run_open_loop_cancellable(
            "control",
            echo.addr,
            &socks,
            qgen.fork(args.seed, &format!("control-{rep}")),
            rate,
            p.control_s,
        )
        .await?;
        marks.push((
            "control".into(),
            from,
            sampler.now_ms(),
            Some(report::dns_figures(&rec)),
        ));
    }

    let mut inst = setup(args, p, work, &sampler).await?;
    let initial_core_pid = inst.resolved_core_pid();
    let mut probers = Vec::new();
    for e in &inst.edges {
        probers.push(Prober::new(e.dns).await?);
    }
    let prober = probers.first().ok_or_else(|| anyhow!("no edge"))?;

    // Every edge answers (allowed names go upstream) before any list is in.
    let first = inputs.popular.first().cloned().unwrap_or_default();
    for pr in &probers {
        until(
            "the edges' listeners",
            Duration::from_secs(300),
            Duration::from_millis(100),
            || {
                let n = first.clone();
                async move { pr.is(&n, Outcome::NoError).await }
            },
        )
        .await?;
    }

    // 1. import
    let from = sampler.now_ms();
    r.import = import(&inst, inputs, prober).await?;
    // The other edges on the imported policy too, before the loads start.
    let hot_probe = inputs.hot_blocked.first().cloned().unwrap_or_default();
    for pr in probers.iter().skip(1) {
        until(
            "every edge on the imported policy",
            Duration::from_secs(300),
            Duration::from_millis(100),
            || {
                let n = hot_probe.clone();
                async move { pr.is(&n, Outcome::Blocked).await }
            },
        )
        .await?;
    }
    marks.push(("import".into(), from, sampler.now_ms(), None));

    // 2. warmup, steady
    let w = run_open_loop_cancellable(
        "warmup",
        inst.dns,
        &socks,
        qgen.fork(args.seed, &format!("warmup-{rep}")),
        rate,
        p.warmup_s,
    )
    .await?;
    answered += served(&w);
    let from = sampler.now_ms();
    let rec = run_open_loop_cancellable(
        "steady",
        inst.dns,
        &socks,
        qgen.fork(args.seed, &format!("steady-{rep}")),
        rate,
        p.steady_s,
    )
    .await?;
    let to = sampler.now_ms();
    answered += served(&rec);
    marks.push(("steady".into(), from, to, Some(report::dns_figures(&rec))));
    let steady_core_cores = procstat::window(&sampler.snapshot(), from, to, tck)
        .procs
        .get("core")
        .map_or(0.0, |w| w.cpu_mean);

    // 3. tls
    if p.tls_s > 0.0 {
        let from = sampler.now_ms();
        let seed = args.seed.wrapping_add(u64::try_from(rep).unwrap_or(0));
        match tls_phase(&inst, p, &socks, &qgen, seed, rate, &first).await {
            Ok((udp, t, tls_served)) => {
                answered += served(&udp) + tls_served;
                marks.push((
                    "tls".into(),
                    from,
                    sampler.now_ms(),
                    Some(report::dns_figures(&udp)),
                ));
                r.tls = Some(t);
            }
            Err(e) => r.errors.push(format!("tls: {e:#}")),
        }
    }

    // 4. churn
    let from = sampler.now_ms();
    let load_start = Instant::now();
    let mut hot = inputs.hot.names.clone();
    let cold: HashSet<String> = inputs.cold.names.iter().cloned().collect();
    let ((changes, windows, churn_errors), rec) = run_cancellable_load(
        "churn",
        inst.dns,
        &socks,
        qgen.fork(args.seed, &format!("churn-{rep}")),
        rate,
        3600.0,
        async {
            let mut changes = Vec::new();
            let mut windows = Vec::new();
            let mut churn_errors = Vec::new();
            let cx = ChangeCtx {
                inst: &inst,
                probers: &probers,
                sampler: &sampler,
                tck,
                steady_core_cores,
            };
            for k in 0..p.churn_changes {
                tokio::time::sleep(Duration::from_secs(2)).await;
                let n = p.churn_rules;
                let add = &inputs.churn_pool
                    [(k * n).min(inputs.churn_pool.len())..((k + 1) * n).min(inputs.churn_pool.len())];
                let remove = &inputs.churn_remove
                    [(k * n).min(inputs.churn_remove.len())..((k + 1) * n).min(inputs.churn_remove.len())];
                let base_ms = ms_since(load_start);
                let c = change(&cx, k, &mut hot, add, remove, &cold).await;
                if let (Some(from_ms), Some(total)) = (c.committed_at_ms, c.total_ms) {
                    // Load-relative window: the commit to one second after the last edge applied it.
                    windows.push((k, base_ms + from_ms, base_ms + total + 1000.0));
                }
                if let Some(e) = &c.error {
                    churn_errors.push(format!("change {k}: {e}"));
                }
                changes.push(c);
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
            (changes, windows, churn_errors)
        },
    )
    .await?;
    r.changes = changes;
    r.errors.extend(churn_errors);
    let to = sampler.now_ms();
    answered += served(&rec);
    for (k, f, t) in windows {
        let during: Vec<load::Sample> = rec
            .samples
            .iter()
            .filter(|s| f64::from(s.at_ms) >= f && f64::from(s.at_ms) <= t)
            .copied()
            .collect();
        if let Some(c) = r.changes.get_mut(k) {
            c.during_activation = Some(report::latency(during.iter()));
        }
    }
    marks.push(("churn".into(), from, to, Some(report::dns_figures(&rec))));

    // 5. restart
    let mut records_before_restart = 0.0;
    if p.restart {
        let from = sampler.now_ms();
        let (before, res, rec) = restart_phase(
            &mut inst,
            &sampler,
            &socks,
            qgen.fork(args.seed, &format!("restart-{rep}")),
            rate,
            &mut r.errors,
            RestartTiming::DEFAULT,
        )
        .await?;
        let to = sampler.now_ms();
        records_before_restart = before;
        answered += served(&rec);
        marks.push(("restart".into(), from, to, Some(report::dns_figures(&rec))));
        r.restart = Some(res);
    }

    // 6. saturate
    let from = sampler.now_ms();
    let csocks = load::bind_clients(p.saturate_concurrency, 100)?;
    let (target, g, secs) = (inst.dns, qgen.fork(args.seed, "saturate"), p.saturate_s);
    let seed = args.seed.wrapping_add(u64::try_from(rep).unwrap_or(0));
    let rec = run_closed_loop_cancellable("saturate", target, &csocks, g, seed, secs).await?;
    let to = sampler.now_ms();
    answered += served(&rec);
    marks.push(("saturate".into(), from, to, Some(report::dns_figures(&rec))));

    // 7. drain. The edge's own counts (queries, dropped log records) reach core only in its
    // heartbeat, every 30 s: the drain also waits for the first heartbeat sent after the load
    // ended, seen as a confirmed advance in the edge's query count, so the counts read below are
    // final. Scrape failures are missing evidence, never heartbeats or quiet zeros.
    let from = sampler.now_ms();
    let (t, drain_tracker, drain_quiet_met, drain_deadline_hit) = run_drain(
        &inst.api,
        p.drain_quiet_s,
        HEARTBEAT_WAIT_S,
        p.drain_max_s,
        Duration::from_millis(250),
    )
    .await;
    let heartbeat = drain_tracker.heartbeat_seen;
    if drain_deadline_hit {
        r.errors.push(format!(
            "drain: hit drain_max_s ({} s) before settling (quiet_met={drain_quiet_met}, \
             heartbeat_seen={heartbeat}, quiet_samples={}, scrape_failures={}, log_resets={})",
            p.drain_max_s,
            drain_tracker.quiet_ok_samples,
            drain_tracker.scrape_failures,
            drain_tracker.log_resets
        ));
    }
    if drain_tracker.log_resets > 0 {
        r.errors.push(format!(
            "drain: log counter decreased {} time(s) during drain",
            drain_tracker.log_resets
        ));
    }
    if !heartbeat {
        r.errors.push(format!(
            "drain: no confirmed edge heartbeat within {HEARTBEAT_WAIT_S} s of the load's end; \
             the edge's dropped-record count may be stale"
        ));
    }
    r.drain = Drain {
        secs: drain_tracker
            .last_change
            .saturating_duration_since(t)
            .as_secs_f64(),
        log_records: records_before_restart + drain_tracker.last_log_records.unwrap_or(0.0),
        answered,
    };
    marks.push(("drain".into(), from, sampler.now_ms(), None));

    let mut settle_window: Option<(u64, u64, SettleSpec, Option<procstat::SmapsSummary>)> = None;
    if args.settle_s > 0.0 {
        let settle_from = sampler.now_ms();
        tokio::time::sleep(Duration::from_secs_f64(args.settle_s)).await;
        let settle_to = sampler.now_ms();
        let launcher_pid = inst.core.as_ref().and_then(Child::id);
        let expected_pid = inst.resolved_core_pid();
        let core_exe_name = expected_pid.and_then(procstat::proc_exe_name);
        let smaps = expected_pid.and_then(|pid| procstat::read_smaps(pid, &inst.core_bin, &inst.work));
        marks.push(("settle".into(), settle_from, settle_to, None));
        let condition = format_drain_condition(
            drain_quiet_met,
            heartbeat,
            drain_deadline_hit,
            p.drain_quiet_s,
            p.drain_max_s,
        );
        settle_window = Some((
            settle_from,
            settle_to,
            SettleSpec {
                condition,
                drain_quiet_met,
                drain_heartbeat_seen: heartbeat,
                drain_deadline_hit,
                drain_quiet_samples: drain_tracker.quiet_ok_samples,
                drain_scrape_failures: drain_tracker.scrape_failures,
                drain_log_resets: drain_tracker.log_resets,
                restarted: p.restart,
                initial_core_pid,
                expected_pid,
                launcher_pid: launcher_pid.filter(|lp| Some(*lp) != expected_pid),
                core_exe_name,
                core_started_at_ms: inst.core_started_at_ms,
                sample_interval_ms: 250,
                target_duration_s: args.settle_s,
            },
            smaps,
        ));
    }

    r.core_metrics = inst
        .api
        .metrics(&[
            "picket_job_ms",
            "picket_log_",
            "picket_logs_dropped",
            "picket_queries_total",
            "picket_cache_",
            "picket_spool_",
            "picket_queue_depth",
            "picket_heavy_jobs",
            "picket_jobs_dropped",
            "picket_bundle_",
            "picket_convergence_lag",
            "picket_core_",
            "picket_db_bytes",
            "picket_latency_us_count",
            "picket_latency_us_sum",
        ])
        .await
        .unwrap_or_default();
    // Histogram buckets are bulky; the sums and counts stay.
    r.core_metrics.retain(|k, _| !k.contains("_bucket"));
    (r.core_data_bytes, r.core_data) = procstat::dir_sizes(&inst.core_dir);
    if let Some(e) = inst.edges.first() {
        (r.edge_data_bytes, r.edge_data) = procstat::dir_sizes(&e.dir);
    }
    let samples = sampler.snapshot();
    if let Some((settle_from, settle_to, spec, smaps)) = settle_window {
        r.settled_core = summarize_settled(&samples, settle_from, settle_to, spec, smaps);
    }
    // The processes' high-water marks at the end of the run.
    let end = sampler.now_ms();
    marks.push(("run".into(), 0, end, None));
    r.phases = marks
        .into_iter()
        .map(|(n, f, t, d)| phase(&n, f, t, &samples, tck, d))
        .collect();
    r.timeline = timeline(&samples, tck);
    for e in &mut inst.edges {
        let _ = e.stop(Duration::from_secs(30)).await;
    }
    if let Some(outcome) = inst.stop_core(Duration::from_secs(60)).await {
        if let Some(sc) = r.settled_core.as_mut() {
            sc.shutdown_graceful = outcome.graceful;
            sc.shutdown_forced = outcome.forced;
            sc.shutdown_exit_code = outcome.exit_code;
        }
        if outcome.forced || !outcome.graceful {
            r.errors.push(format!(
                "shutdown: core exited uncleanly (graceful={}, forced={}, exit_code={:?}, stranded_cleaned={})",
                outcome.graceful, outcome.forced, outcome.exit_code, outcome.stranded_cleaned
            ));
        }
    } else {
        r.errors
            .push("shutdown: core process was missing before final stop".into());
    }
    r.upstream_answered = inst.upstream.answered.load(Ordering::Relaxed);
    Ok(r)
}

/// Queries the edge answered other than with REFUSED (refused ones aren't logged).
fn served(r: &load::Recorded) -> u64 {
    r.samples
        .iter()
        .filter(|s| s.outcome != Outcome::Timeout && s.outcome != Outcome::Refused)
        .count()
        .try_into()
        .unwrap_or(u64::MAX)
}

/// One row per second of the run. CPU follows each name across restarts (summed per pid), and
/// foreign CPU is the machine's busy time less every tracked process's.
fn timeline(samples: &[procstat::Sample], tck: f64) -> Vec<[f64; 6]> {
    let s: Vec<&procstat::Sample> = samples.iter().collect();
    let mut names: Vec<&String> = s.iter().flat_map(|x| x.procs.keys()).collect();
    names.sort();
    names.dedup();
    let cpu_of: BTreeMap<&str, Vec<Option<u64>>> = names
        .iter()
        .map(|n| (n.as_str(), procstat::continuous(&s, n, |p| p.cpu_ticks)))
        .collect();
    let at = |v: &[Option<u64>], i: usize| v.get(i).copied().flatten().unwrap_or(0);
    let ours: Vec<u64> = (0..s.len())
        .map(|i| cpu_of.values().map(|v| at(v, i)).sum())
        .collect();
    let mut out = Vec::new();
    let mut prev: Option<usize> = None;
    for (i, a) in s.iter().enumerate() {
        let Some(j) = prev else {
            prev = Some(i);
            continue;
        };
        let Some(b) = s.get(j) else { continue };
        if a.t_ms.saturating_sub(b.t_ms) < 1000 {
            continue;
        }
        let dt = ms_to_s(a.t_ms - b.t_ms);
        let rate = |now: u64, then: u64| to_f64(now.saturating_sub(then)) / tck / dt;
        let cpu = |k: &str| cpu_of.get(k).map_or(0.0, |v| rate(at(v, i), at(v, j)));
        let rss = |k: &str| a.procs.get(k).map_or(0.0, |x| to_f64(x.rss_kib) / 1024.0);
        let ours_cpu = rate(
            ours.get(i).copied().unwrap_or(0),
            ours.get(j).copied().unwrap_or(0),
        );
        let machine = rate(a.busy_ticks, b.busy_ticks);
        let r2 = |x: f64| (x * 100.0).round() / 100.0;
        out.push([
            r2(ms_to_s(a.t_ms)),
            r2(cpu("core")),
            r2(cpu("edge")),
            r2(rss("core")),
            r2(rss("edge")),
            r2((machine - ours_cpu).max(0.0)),
        ]);
        prev = Some(i);
    }
    out
}

fn add(m: &mut RunMetrics, k: &str, v: f64, b: Better, unit: &str) {
    if v.is_finite() {
        m.insert(k.to_string(), (v, b, unit.to_string()));
    }
}

fn valid_counter(v: Option<f64>) -> Option<f64> {
    v.filter(|x| x.is_finite() && *x >= 0.0)
}

/// Tracks post-load drain state using only confirmed successful metrics scrapes.
/// Scrape failures, non-finite/negative values, and counter changes (including resets) reset
/// the quiet interval; quiet duration is measured strictly between confirmed observations.
struct DrainTracker {
    quiet_s: f64,
    heartbeat_wait_s: f64,
    max_s: f64,
    q_baseline: Option<f64>,
    heartbeat_seen: bool,
    last_log_records: Option<f64>,
    last_change: Instant,
    quiet_start: Option<Instant>,
    quiet_last_ok: Option<Instant>,
    quiet_ok_samples: usize,
    scrape_failures: usize,
    log_resets: usize,
    started: Instant,
}

impl DrainTracker {
    fn new(
        started: Instant,
        quiet_s: f64,
        heartbeat_wait_s: f64,
        max_s: f64,
        initial_queries: Option<f64>,
        initial_logs: Option<f64>,
        initial_logs_at: Instant,
    ) -> Self {
        let initial_queries = valid_counter(initial_queries);
        let initial_logs = valid_counter(initial_logs);
        let mut scrape_failures = 0;
        if initial_queries.is_none() {
            scrape_failures += 1;
        }
        let (quiet_start, quiet_last_ok, quiet_ok_samples, last_change) = match initial_logs {
            Some(_) => (Some(initial_logs_at), Some(initial_logs_at), 1, initial_logs_at),
            None => {
                scrape_failures += 1;
                (None, None, 0, started)
            }
        };
        Self {
            quiet_s,
            heartbeat_wait_s,
            max_s,
            q_baseline: initial_queries,
            heartbeat_seen: false,
            last_log_records: initial_logs,
            last_change,
            quiet_start,
            quiet_last_ok,
            quiet_ok_samples,
            scrape_failures,
            log_resets: 0,
            started,
        }
    }

    /// Records one scrape whose request was sent at `sent_at` and whose response arrived at `recv_at`.
    /// Quiet start is anchored at `recv_at` when a value first appears; confirming unchanged samples
    /// advance `quiet_last_ok` only to `sent_at` so a delayed HTTP response cannot inflate quiet time.
    fn observe(
        &mut self,
        sent_at: Instant,
        recv_at: Instant,
        log_sample: Option<f64>,
        query_sample: Option<f64>,
    ) {
        match valid_counter(log_sample) {
            Some(v) => match self.last_log_records {
                None => {
                    self.last_log_records = Some(v);
                    self.last_change = recv_at;
                    self.quiet_start = Some(recv_at);
                    self.quiet_last_ok = Some(recv_at);
                    self.quiet_ok_samples = 1;
                }
                Some(prev) if v != prev => {
                    if v < prev {
                        self.log_resets += 1;
                    }
                    self.last_log_records = Some(v);
                    self.last_change = recv_at;
                    self.quiet_start = Some(recv_at);
                    self.quiet_last_ok = Some(recv_at);
                    self.quiet_ok_samples = 1;
                }
                Some(_) => {
                    if self.quiet_start.is_none() {
                        self.quiet_start = Some(recv_at);
                        self.quiet_last_ok = Some(recv_at);
                        self.quiet_ok_samples = 1;
                    } else {
                        self.quiet_last_ok = Some(sent_at);
                        self.quiet_ok_samples += 1;
                    }
                }
            },
            None => {
                self.scrape_failures += 1;
                self.quiet_start = None;
                self.quiet_last_ok = None;
                self.quiet_ok_samples = 0;
            }
        }
        if !self.heartbeat_seen {
            match valid_counter(query_sample) {
                Some(q) => match self.q_baseline {
                    None => self.q_baseline = Some(q),
                    Some(base) if q > base => self.heartbeat_seen = true,
                    Some(base) if q < base => self.q_baseline = Some(q),
                    Some(_) => {}
                },
                None => {
                    self.scrape_failures += 1;
                }
            }
        }
    }

    fn quiet_met(&self) -> bool {
        self.quiet_ok_samples >= 2
            && self
                .quiet_start
                .zip(self.quiet_last_ok)
                .is_some_and(|(s, e)| e.saturating_duration_since(s).as_secs_f64() >= self.quiet_s)
    }

    /// Returns `Some((quiet_met, deadline_hit))` once the drain loop should stop.
    /// Enforces `max_s` deadline BEFORE accepting quiet/heartbeat completion.
    fn done(&self, now: Instant) -> Option<(bool, bool)> {
        let quiet = self.quiet_met();
        let waited = now.saturating_duration_since(self.started).as_secs_f64();
        if waited >= self.max_s {
            return Some((quiet, true));
        }
        if quiet && (self.heartbeat_seen || waited >= self.heartbeat_wait_s) {
            return Some((true, false));
        }
        None
    }
}

struct SettleSpec {
    condition: String,
    drain_quiet_met: bool,
    drain_heartbeat_seen: bool,
    drain_deadline_hit: bool,
    drain_quiet_samples: usize,
    drain_scrape_failures: usize,
    drain_log_resets: usize,
    restarted: bool,
    initial_core_pid: Option<u32>,
    expected_pid: Option<u32>,
    launcher_pid: Option<u32>,
    core_exe_name: Option<String>,
    core_started_at_ms: Option<u64>,
    sample_interval_ms: u64,
    target_duration_s: f64,
}

fn format_drain_condition(
    quiet_met: bool,
    heartbeat_seen: bool,
    deadline_hit: bool,
    drain_quiet_s: f64,
    drain_max_s: f64,
) -> String {
    if deadline_hit {
        format!(
            "drain deadline reached after {drain_max_s}s (quiet_met={quiet_met}, heartbeat_seen={heartbeat_seen})"
        )
    } else if heartbeat_seen {
        format!("drained (quiet >= {drain_quiet_s}s and post-load edge heartbeat received)")
    } else {
        format!("drained (quiet >= {drain_quiet_s}s; heartbeat wait expired after {HEARTBEAT_WAIT_S}s)")
    }
}

fn summarize_settled(
    samples: &[procstat::Sample],
    from_ms: u64,
    to_ms: u64,
    spec: SettleSpec,
    smaps: Option<procstat::SmapsSummary>,
) -> Option<SettledMemory> {
    let core: Vec<(u64, procstat::ProcSample)> = samples
        .iter()
        .filter(|s| s.t_ms >= from_ms && s.t_ms <= to_ms)
        .filter_map(|s| s.procs.get("core").map(|p| (s.t_ms, *p)))
        .collect();
    let (first_t, first) = *core.first()?;
    let (last_t, last) = *core.last()?;
    let mut pids: Vec<u32> = core.iter().map(|(_, p)| p.pid).collect();
    pids.sort_unstable();
    pids.dedup();
    let single_expected_pid = pids.len() == 1 && spec.expected_pid == Some(last.pid);
    let pid_matches_expected = if spec.restarted {
        single_expected_pid && spec.initial_core_pid.is_some_and(|init| init != last.pid)
    } else {
        single_expected_pid && spec.initial_core_pid == Some(last.pid)
    };
    let mib = |k: u64| to_f64(k) / 1024.0;
    let stats = |f: fn(&procstat::ProcSample) -> u64| -> (f64, f64, f64) {
        let vals: Vec<f64> = core.iter().map(|(_, p)| mib(f(p))).collect();
        let lo = vals.iter().copied().fold(f64::INFINITY, f64::min);
        let hi = vals.iter().copied().fold(f64::NEG_INFINITY, f64::max);
        (med(vals), lo, hi)
    };
    let (rss_med, rss_min, rss_max) = stats(|p| p.rss_kib);
    let (anon_med, anon_min, anon_max) = stats(|p| p.rss_anon_kib);
    let (file_med, file_min, file_max) = stats(|p| p.rss_file_kib);
    let (shmem_med, _, _) = stats(|p| p.rss_shmem_kib);
    let (core_start_clock_verified, window_start_since_core_start_s, window_end_since_core_start_s) =
        match spec.core_started_at_ms {
            Some(started_ms) if first_t >= started_ms && last_t >= first_t => (
                true,
                Some(ms_to_s(first_t - started_ms)),
                Some(ms_to_s(last_t - started_ms)),
            ),
            _ => (false, None, None),
        };
    Some(SettledMemory {
        condition: spec.condition,
        drain_quiet_met: spec.drain_quiet_met,
        drain_heartbeat_seen: spec.drain_heartbeat_seen,
        drain_deadline_hit: spec.drain_deadline_hit,
        drain_quiet_samples: spec.drain_quiet_samples,
        drain_scrape_failures: spec.drain_scrape_failures,
        drain_log_resets: spec.drain_log_resets,
        restarted: spec.restarted,
        shutdown_graceful: false,
        shutdown_forced: false,
        shutdown_exit_code: None,
        initial_core_pid: spec.initial_core_pid,
        expected_pid: spec.expected_pid,
        launcher_pid: spec.launcher_pid,
        core_exe_name: spec.core_exe_name,
        pid: last.pid,
        pids_seen: pids.len(),
        pid_matches_expected,
        core_start_clock_verified,
        sample_interval_ms: spec.sample_interval_ms,
        target_duration_s: spec.target_duration_s,
        duration_s: ms_to_s(last_t.saturating_sub(first_t)),
        window_start_since_core_start_s,
        window_end_since_core_start_s,
        samples: core.len(),
        hwm_start_mib: mib(first.hwm_kib),
        hwm_end_mib: mib(last.hwm_kib),
        rss_median_mib: rss_med,
        rss_min_mib: rss_min,
        rss_max_mib: rss_max,
        rss_start_mib: mib(first.rss_kib),
        rss_end_mib: mib(last.rss_kib),
        rss_anon_median_mib: anon_med,
        rss_anon_min_mib: anon_min,
        rss_anon_max_mib: anon_max,
        rss_anon_end_mib: mib(last.rss_anon_kib),
        rss_file_median_mib: file_med,
        rss_file_min_mib: file_min,
        rss_file_max_mib: file_max,
        rss_file_end_mib: mib(last.rss_file_kib),
        rss_shmem_median_mib: shmem_med,
        smaps,
    })
}

fn med(mut v: Vec<f64>) -> f64 {
    v.retain(|x| x.is_finite());
    v.sort_by(f64::total_cmp);
    match v.len() {
        0 => f64::NAN,
        n if n % 2 == 1 => v[n / 2],
        n => (v[n / 2 - 1] + v[n / 2]) / 2.0,
    }
}

/// The DNS figures of a load as metrics under `prefix`: latency percentiles (`lat`), answered
/// rate (`qps`), and the answers that weren't the expected ones.
fn dns_metrics(m: &mut RunMetrics, prefix: &str, d: &DnsFigures, lat: Better, qps: Better) {
    use Better::{Info, Lower};
    let l = &d.latency;
    for (k, v) in [
        ("p50", l.p50_us),
        ("p90", l.p90_us),
        ("p99", l.p99_us),
        ("p999", l.p999_us),
    ] {
        add(m, &format!("{prefix}.{k}"), f64::from(v), lat, "µs");
    }
    add(m, &format!("{prefix}.max"), f64::from(l.max_us), Info, "µs");
    add(m, &format!("{prefix}.answered_qps"), d.answered_qps, qps, "q/s");
    add(
        m,
        &format!("{prefix}.refused"),
        to_f64(d.refused),
        Lower,
        "queries",
    );
    add(
        m,
        &format!("{prefix}.send_lag_p99"),
        f64::from(d.send_lag_p99_us),
        Info,
        "µs",
    );
    add(
        m,
        &format!("{prefix}.timeouts"),
        to_f64(l.timeouts),
        Lower,
        "queries",
    );
    add(
        m,
        &format!("{prefix}.unexpected"),
        to_f64(d.unexpected.values().sum::<u64>()),
        Lower,
        "queries",
    );
}

/// A slowest-edge interval is known only when every edge has an attributed interval.
fn complete_max(values: &[Option<f64>]) -> Option<f64> {
    let complete: Option<Vec<f64>> = values.iter().copied().collect();
    complete?.into_iter().reduce(f64::max)
}

/// One of a change's stages.
type Stage = fn(&Change) -> Option<f64>;

/// One run's figures as named metrics (the names reports and comparisons use).
pub fn metrics(r: &RunResult) -> RunMetrics {
    use Better::{Higher, Info, Lower};
    let mut m = RunMetrics::new();
    let ph = |n: &str| r.phases.iter().find(|p| p.name == n);
    add(
        &mut m,
        "import.effective_s",
        r.import.effective_ms / 1000.0,
        Lower,
        "s",
    );
    for (f, v) in &r.import.ingested_ms {
        add(&mut m, &format!("import.ingested_s.{f}"), v / 1000.0, Lower, "s");
    }
    for (b, v) in &r.import.published_ms {
        add(&mut m, &format!("import.published_s.{b}"), v / 1000.0, Lower, "s");
    }
    // The control load: the harness's own floor, for reading the others (never a regression).
    if let Some(d) = ph("control").and_then(|p| p.dns.as_ref()) {
        let l = &d.latency;
        for (k, v) in [("p50", l.p50_us), ("p99", l.p99_us), ("p999", l.p999_us)] {
            add(&mut m, &format!("control.dns.{k}"), f64::from(v), Info, "µs");
        }
        add(
            &mut m,
            "control.dns.send_lag_p99",
            f64::from(d.send_lag_p99_us),
            Info,
            "µs",
        );
        add(
            &mut m,
            "control.dns.timeouts",
            to_f64(l.timeouts),
            Info,
            "queries",
        );
    }
    let settled_valid = r.settled_core.as_ref().is_some_and(settled_core_is_valid);
    for name in [
        "import", "steady", "tls", "churn", "restart", "saturate", "drain", "settle",
    ] {
        if name == "settle" && !settled_valid {
            continue;
        }
        let Some(p) = ph(name) else { continue };
        // Core and every edge (`edge`, `edge-2`, …).
        for (proc, w) in p
            .resources
            .procs
            .iter()
            .filter(|(k, _)| k.as_str() == "core" || k.starts_with("edge"))
        {
            add(
                &mut m,
                &format!("{name}.{proc}.cpu_mean"),
                w.cpu_mean,
                Lower,
                "cores",
            );
            add(
                &mut m,
                &format!("{name}.{proc}.cpu_peak_1s"),
                w.cpu_peak_1s,
                Lower,
                "cores",
            );
            add(
                &mut m,
                &format!("{name}.{proc}.rss_peak"),
                w.rss_peak_mib,
                Lower,
                "MiB",
            );
            add(&mut m, &format!("{name}.{proc}.write"), w.write_mib, Lower, "MiB");
        }
        add(
            &mut m,
            &format!("{name}.foreign_cpu"),
            p.resources.foreign_cpu_mean,
            Info,
            "cores",
        );
        if let Some(d) = &p.dns {
            let (lat_b, q_b) = if name == "saturate" {
                (Info, Higher)
            } else {
                (Lower, Info)
            };
            dns_metrics(&mut m, &format!("{name}.dns"), d, lat_b, q_b);
            if name == "steady" {
                for (k, s) in &d.by_kind {
                    add(
                        &mut m,
                        &format!("steady.dns.{k}.p50"),
                        f64::from(s.p50_us),
                        Lower,
                        "µs",
                    );
                    add(
                        &mut m,
                        &format!("steady.dns.{k}.p99"),
                        f64::from(s.p99_us),
                        Lower,
                        "µs",
                    );
                }
            }
        }
    }
    if let Some(t) = &r.tls {
        for (k, x) in [("dot", &t.dot), ("doh", &t.doh)] {
            dns_metrics(&mut m, &format!("tls.{k}"), &x.dns, Lower, Info);
            add(
                &mut m,
                &format!("tls.{k}.connect_p50"),
                f64::from(x.connect_p50_us),
                Lower,
                "µs",
            );
            add(
                &mut m,
                &format!("tls.{k}.connect_p99"),
                f64::from(x.connect_p99_us),
                Lower,
                "µs",
            );
            add(
                &mut m,
                &format!("tls.{k}.connect_errors"),
                to_f64(x.connect_errors),
                Lower,
                "connections",
            );
        }
    }
    if let Some(s) = r.settled_core.as_ref().filter(|s| settled_core_is_valid(s)) {
        add(&mut m, "settle.core.rss_median", s.rss_median_mib, Lower, "MiB");
        add(&mut m, "settle.core.rss_min", s.rss_min_mib, Info, "MiB");
        add(&mut m, "settle.core.rss_max", s.rss_max_mib, Info, "MiB");
        add(
            &mut m,
            "settle.core.rss_anon_median",
            s.rss_anon_median_mib,
            Lower,
            "MiB",
        );
        add(
            &mut m,
            "settle.core.rss_file_median",
            s.rss_file_median_mib,
            Lower,
            "MiB",
        );
        add(&mut m, "settle.core.hwm", s.hwm_end_mib, Lower, "MiB");
    }
    if let Some(p) = ph("run") {
        for (proc, w) in p
            .resources
            .procs
            .iter()
            .filter(|(k, _)| k.as_str() == "core" || k.starts_with("edge"))
        {
            add(&mut m, &format!("run.{proc}.hwm"), w.hwm_mib, Lower, "MiB");
            add(&mut m, &format!("run.{proc}.write"), w.write_mib, Lower, "MiB");
        }
    }
    let ok: Vec<&Change> = r.changes.iter().filter(|c| c.error.is_none()).collect();
    let field = |f: &dyn Fn(&Change) -> Option<f64>| med(ok.iter().filter_map(|c| f(c)).collect());
    let stages: [(&str, Stage); 9] = [
        ("total", |c| c.total_ms),
        ("save", |c| Some(c.save_ms)),
        ("ingest", |c| c.ingest_ms),
        ("debounce", |c| c.debounce_ms),
        ("lane_wait", |c| c.lane_wait_ms),
        ("build", |c| c.build_ms),
        ("commit", |c| c.commit_ms),
        ("config", |c| c.config_ms),
        ("apply", |c| c.apply_ms),
    ];
    for (k, f) in stages {
        add(&mut m, &format!("churn.change.{k}"), field(&f), Lower, "ms");
    }
    // Several edges: the slowest edge's apply and config, how far apart the edges took the
    // version, and what publishing to all of them cost core.
    if ok.iter().any(|c| c.edge_effective_ms.len() > 1) {
        add(
            &mut m,
            "churn.change.apply_last",
            field(&|c| complete_max(&c.edge_apply_ms)),
            Lower,
            "ms",
        );
        add(
            &mut m,
            "churn.change.config_last",
            field(&|c| complete_max(&c.edge_config_ms)),
            Lower,
            "ms",
        );
        add(
            &mut m,
            "churn.change.apply_spread",
            field(&|c| {
                let v = &c.edge_effective_ms;
                let hi = v.iter().copied().reduce(f64::max)?;
                let lo = v.iter().copied().reduce(f64::min)?;
                Some(hi - lo)
            }),
            Lower,
            "ms",
        );
        add(
            &mut m,
            "churn.change.fanout_core_cpu",
            field(&|c| c.fanout_core_cpu_ms),
            Lower,
            "ms",
        );
        add(
            &mut m,
            "churn.change.fanout_core_excess",
            field(&|c| c.fanout_core_excess_ms),
            Lower,
            "ms",
        );
    }
    add(
        &mut m,
        "churn.activation.dns.p99",
        med(ok
            .iter()
            .filter_map(|c| c.during_activation.as_ref().map(|l| f64::from(l.p99_us)))
            .collect()),
        Lower,
        "µs",
    );
    add(
        &mut m,
        "churn.change.failed",
        to_f64(u64::try_from(r.changes.len() - ok.len()).unwrap_or(u64::MAX)),
        Lower,
        "changes",
    );
    if let Some(x) = &r.restart {
        add(&mut m, "restart.core_stop", x.stop_ms, Lower, "ms");
        add(&mut m, "restart.core_start", x.start_ms, Lower, "ms");
        add(
            &mut m,
            "restart.edge_online",
            x.edge_online_ms.unwrap_or(f64::NAN),
            Lower,
            "ms",
        );
    }
    add(&mut m, "drain.secs", r.drain.secs, Lower, "s");
    // The edge's own count of log records it dropped, from its first heartbeat after the load
    // (the edge drops when its 10,000-record buffer is full, which the saturate phase's rate
    // can do).
    let dropped: f64 = r
        .core_metrics
        .iter()
        .filter(|(k, _)| k.starts_with("picket_logs_dropped"))
        .map(|(_, v)| v)
        .sum();
    add(&mut m, "drain.edge_logs_dropped", dropped, Lower, "records");
    if r.drain.answered > 0 {
        add(
            &mut m,
            "drain.logged_ratio",
            r.drain.log_records / to_f64(r.drain.answered),
            Info,
            "ratio",
        );
    }
    add(
        &mut m,
        "end.core_data",
        to_f64(r.core_data_bytes) / 1_048_576.0,
        Lower,
        "MiB",
    );
    add(
        &mut m,
        "end.edge_data",
        to_f64(r.edge_data_bytes) / 1_048_576.0,
        Lower,
        "MiB",
    );
    m
}

fn summary_of(meta: Meta, runs: &[RunResult]) -> Summary {
    let per: Vec<RunMetrics> = runs.iter().map(metrics).collect();
    let mut contended = Vec::new();
    for r in runs {
        for p in &r.phases {
            if p.contended && p.name != "run" {
                contended.push(format!(
                    "run-{}/{} ({:.2} cores)",
                    r.repeat, p.name, p.resources.foreign_cpu_mean
                ));
            }
        }
    }
    Summary {
        meta,
        runs: runs.len(),
        contended,
        metrics: report::summarize(&per),
    }
}

fn render_summary_md(s: &Summary, runs: &[RunResult]) -> String {
    let m = &s.meta;
    let mut md = format!("# Workload baseline: {}\n\n", m.label);
    md.push_str(&format!(
        "- harness: {} (rev {}), inputs {} seed {}, profile `{}`, {} run(s)\n",
        m.harness,
        m.harness_rev.as_deref().unwrap_or("unknown"),
        m.generator,
        m.seed,
        m.profile.name,
        s.runs
    ));
    md.push_str(&format!(
        "- build: commit {}; {}\n- picket-core: `{}` sha256 {}\n- picket-test-edge: `{}` sha256 {}\n",
        m.commit.as_deref().unwrap_or("unknown"),
        if m.build.is_empty() {
            "build not recorded"
        } else {
            &m.build
        },
        m.core.version,
        &m.core.sha256[..16.min(m.core.sha256.len())],
        m.edge.version,
        &m.edge.sha256[..16.min(m.edge.sha256.len())]
    ));
    md.push_str(&format!(
        "- machine: {} × {} ({}), {} MiB RAM, kernel {}, cgroup cpu.max {}, memory.max {}\n",
        m.machine.cpus,
        m.machine.cpu_model,
        m.machine.arch,
        m.machine.mem_total_mib,
        m.machine.kernel,
        m.machine.cgroup_cpu_max.as_deref().unwrap_or("-"),
        m.machine.cgroup_memory_max.as_deref().unwrap_or("-")
    ));
    md.push_str("- inputs:\n");
    for i in &m.inputs {
        md.push_str(&format!(
            "  - {} ({}, {} rules, {} bytes) sha256 {}\n",
            i.feed, i.format, i.rules, i.bytes, i.sha256
        ));
    }
    md.push_str("- load average (1 min) at each phase's start → end:\n");
    for r in runs {
        let mut parts = Vec::new();
        for p in r.phases.iter().filter(|p| p.name != "run") {
            parts.push(format!(
                "{} {:.2}→{:.2} (foreign {:.2})",
                p.name, p.resources.load1_start, p.resources.load1_end, p.resources.foreign_cpu_mean
            ));
        }
        md.push_str(&format!("  - run-{}: {}\n", r.repeat, parts.join("; ")));
    }
    if s.contended.is_empty() {
        md.push_str("\nNo phase ran with other processes using more than 0.25 cores on average.\n\n");
    } else {
        md.push_str(&format!(
            "\n**Contended:** {} phase window(s) ran with other processes using more than 0.25 cores on average: {}. \
             Treat their figures as upper bounds and prefer a rerun on a quiet machine.\n\n",
            s.contended.len(),
            s.contended.join(", ")
        ));
    }
    let errors: Vec<String> = runs
        .iter()
        .flat_map(|r| r.errors.iter().map(move |e| format!("run-{}: {e}", r.repeat)))
        .collect();
    if !errors.is_empty() {
        md.push_str("**Errors:**\n\n");
        for e in errors {
            md.push_str(&format!("- {e}\n"));
        }
        md.push('\n');
    }
    md.push_str(&report::markdown_table(&s.metrics));
    md
}

fn write_summary(dir: &Path, s: &Summary, runs: &[RunResult]) -> Result<()> {
    std::fs::write(dir.join("summary.json"), serde_json::to_vec_pretty(s)?)?;
    std::fs::write(dir.join("summary.md"), render_summary_md(s, runs))?;
    Ok(())
}

async fn write_summary_async(dir: &Path, s: &Summary, runs: &[RunResult]) -> Result<()> {
    tokio::fs::write(dir.join("summary.json"), serde_json::to_vec_pretty(s)?).await?;
    tokio::fs::write(dir.join("summary.md"), render_summary_md(s, runs)).await?;
    Ok(())
}

fn read_runs_excluding(dir: &Path, exclude: &std::collections::HashSet<String>) -> Result<Vec<RunResult>> {
    let mut runs = Vec::new();
    for e in std::fs::read_dir(dir)?.filter_map(Result::ok) {
        let n = e.file_name().to_string_lossy().into_owned();
        if n.starts_with("run-") && n.ends_with(".json") && !exclude.contains(&n) {
            runs.push(serde_json::from_str::<RunResult>(&std::fs::read_to_string(
                e.path(),
            )?)?);
        }
    }
    runs.sort_by_key(|r| r.repeat);
    Ok(runs)
}

fn read_runs(dir: &Path) -> Result<Vec<RunResult>> {
    read_runs_excluding(dir, &std::collections::HashSet::new())
}

fn settled_core_is_valid(s: &SettledMemory) -> bool {
    !s.drain_deadline_hit
        && s.drain_quiet_met
        && s.drain_heartbeat_seen
        && s.drain_log_resets == 0
        && s.pid_matches_expected
}

/// Verifies that every repeat matches the expected provenance metadata before aggregating.
/// Rejects mixing unbound legacy repeats (`meta == None`) with verified repeats (`meta == Some`).
/// When `allow_all_legacy` is true (read-only summarization of legacy directories), a wholly
/// unbound dataset is still permitted.
fn verify_run_binding(expected: &Meta, runs: &[RunResult], allow_all_legacy: bool) -> Result<()> {
    let expected_profile = serde_json::to_value(&expected.profile)?;
    let any_bound = runs.iter().any(|r| r.meta.is_some());
    let any_unbound = runs.iter().any(|r| r.meta.is_none());
    if any_unbound && (any_bound || !allow_all_legacy) {
        bail!("cannot mix unbound legacy repeats with verified repeats");
    }
    for r in runs {
        let Some(rm) = &r.meta else {
            continue;
        };
        if rm.harness != expected.harness || rm.harness_rev != expected.harness_rev {
            bail!("run-{}: harness provenance mismatch", r.repeat);
        }
        if rm.generator != expected.generator || rm.label != expected.label || rm.commit != expected.commit {
            bail!("run-{}: commit or label provenance mismatch", r.repeat);
        }
        if rm.core != expected.core || rm.edge != expected.edge {
            bail!("run-{}: binary provenance mismatch", r.repeat);
        }
        if rm.seed != expected.seed || rm.inputs != expected.inputs || rm.mix != expected.mix {
            bail!("run-{}: inputs or seed provenance mismatch", r.repeat);
        }
        if serde_json::to_value(&rm.profile)? != expected_profile {
            bail!("run-{}: profile provenance mismatch", r.repeat);
        }
        if (rm.settle_s - expected.settle_s).abs() > 1e-6 {
            bail!("run-{}: settle_s provenance mismatch", r.repeat);
        }
    }
    Ok(())
}

struct StageDirGuard {
    path: PathBuf,
    active: bool,
}

impl StageDirGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, active: true }
    }

    fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for StageDirGuard {
    fn drop(&mut self) {
        if self.active {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }
}

/// Exclusive advisory OS lock (`flock`) on `<out_dir>/.run.lock`.
/// Acquired synchronously with no `.await` points so future cancellation cannot leak ownership.
/// Released explicitly on drop, and by the kernel if the process exits.
struct OutDirLock {
    file: std::fs::File,
}

impl Drop for OutDirLock {
    fn drop(&mut self) {
        // Closing the descriptor alone is not enough: a process being spawned on another thread
        // holds a copy of it between fork and exec, and the `flock` stays held until every copy
        // closes. Unlocking releases it for all copies at once.
        let _ = self.file.unlock();
    }
}

fn acquire_out_dir_lock(dir: &Path) -> Result<OutDirLock> {
    let lock_path = dir.join(".run.lock");
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&lock_path)
        .with_context(|| format!("opening lock file {}", lock_path.display()))?;
    file.try_lock().with_context(|| {
        format!(
            "another picket-workload writer holds {} (concurrent operations on the same --out are not allowed)",
            lock_path.display()
        )
    })?;
    Ok(OutDirLock { file })
}

fn rollback_staged_publish(
    out_dir: &Path,
    backup_dir: &Path,
    installed: &[String],
    backed_up: &[String],
) -> Result<(), Vec<String>> {
    for fname in installed.iter().rev() {
        let _ = std::fs::remove_file(out_dir.join(fname));
    }
    let mut failed_restores = Vec::new();
    for fname in backed_up.iter().rev() {
        if std::fs::rename(backup_dir.join(fname), out_dir.join(fname)).is_err() {
            failed_restores.push(fname.clone());
        }
    }
    if failed_restores.is_empty() {
        Ok(())
    } else {
        Err(failed_restores)
    }
}

/// Synchronously installs a staged generation (`run-*.json`, `summary.json`, `summary.md`) into
/// `out_dir` with no `.await` points so async cancellation (`SIGINT`/`SIGTERM`) cannot drop the
/// future mid-commit. If rollback itself cannot restore any backed-up file, `stage_guard` is
/// disarmed so the backup directory is preserved for manual recovery and its path is reported.
fn publish_staged_generation(
    out_dir: &Path,
    stage_dir: &Path,
    filenames: &[String],
    stage_guard: &mut StageDirGuard,
) -> Result<()> {
    let mut existing: Vec<String> = Vec::new();
    for fname in filenames {
        let dst = out_dir.join(fname);
        match std::fs::symlink_metadata(&dst) {
            Ok(meta) => {
                if meta.is_dir() {
                    bail!("refusing to publish over directory {}", dst.display());
                }
                existing.push(fname.clone());
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e).with_context(|| format!("inspecting {}", dst.display())),
        }
    }
    let backup_dir = stage_dir.join("backup");
    std::fs::create_dir_all(&backup_dir)?;
    let mut backed_up: Vec<String> = Vec::new();
    for fname in &existing {
        if let Err(e) = std::fs::rename(out_dir.join(fname), backup_dir.join(fname)) {
            if let Err(failed) = rollback_staged_publish(out_dir, &backup_dir, &[], &backed_up) {
                stage_guard.disarm();
                bail!(
                    "backing up {fname} failed ({e}); rollback also failed for {} — backups preserved in {}",
                    failed.join(", "),
                    backup_dir.display()
                );
            }
            return Err(e).with_context(|| format!("backing up {fname}"));
        }
        backed_up.push(fname.clone());
    }
    let mut installed: Vec<String> = Vec::new();
    for fname in filenames {
        if let Err(e) = std::fs::rename(stage_dir.join(fname), out_dir.join(fname)) {
            if let Err(failed) = rollback_staged_publish(out_dir, &backup_dir, &installed, &backed_up) {
                stage_guard.disarm();
                bail!(
                    "publishing {fname} failed ({e}); rollback also failed for {} — backups preserved in {}",
                    failed.join(", "),
                    backup_dir.display()
                );
            }
            return Err(e).with_context(|| format!("publishing {fname}"));
        }
        installed.push(fname.clone());
    }
    Ok(())
}

/// Allocates a fresh staging directory inside `out_dir` via exclusive `create_dir`, choosing a
/// new suffix on collision so an existing `.staging-*` directory (which may hold recovery backups)
/// is never deleted or reused.
fn create_exclusive_stage_dir(out_dir: &Path) -> Result<PathBuf> {
    let pid = std::process::id();
    for attempt in 0u64..10_000 {
        let candidate = out_dir.join(format!(".staging-{pid}-{attempt}"));
        match std::fs::create_dir(&candidate) {
            Ok(()) => return Ok(candidate),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e).with_context(|| format!("creating staging dir {}", candidate.display())),
        }
    }
    bail!(
        "exhausted staging directory names under {} for pid {pid}",
        out_dir.display()
    );
}

/// Rejects proceeding when a prior interrupted publication left displaced files inside any
/// `.staging-*/backup` directory under `out_dir`, forcing explicit inspection/recovery before
/// another writer or summarizer can omit those repeats.
fn ensure_no_pending_staging_backups(out_dir: &Path) -> Result<()> {
    let Ok(rd) = std::fs::read_dir(out_dir) else {
        return Ok(());
    };
    for entry in rd.filter_map(Result::ok) {
        let name = entry.file_name();
        if !name.to_string_lossy().starts_with(".staging-") {
            continue;
        }
        let backup = entry.path().join("backup");
        if let Ok(mut b_rd) = std::fs::read_dir(&backup)
            && b_rd.next().is_some()
        {
            bail!(
                "refusing to proceed: prior interrupted publication left recovery backups in {}; inspect and restore or remove before retrying",
                backup.display()
            );
        }
    }
    Ok(())
}

pub fn summarize_dir(dir: &Path) -> Result<()> {
    let _out_lock = acquire_out_dir_lock(dir)?;
    ensure_no_pending_staging_backups(dir)?;
    let s: Summary = serde_json::from_str(&std::fs::read_to_string(dir.join("summary.json"))?)?;
    let runs = read_runs(dir)?;
    verify_run_binding(&s.meta, &runs, true)?;
    let s = summary_of(s.meta, &runs);
    write_summary(dir, &s, &runs)
}

pub async fn run(args: RunArgs) -> Result<()> {
    let mut p = profile(&args.profile)?;
    if let Some(rate) = args.rate {
        p.rate_qps = rate;
    }
    tokio::fs::create_dir_all(&args.out).await?;
    let _out_lock = acquire_out_dir_lock(&args.out)?;
    ensure_no_pending_staging_backups(&args.out)?;
    let work_root = args.work_dir.clone().unwrap_or_else(|| args.out.join("work"));
    let mix = Mix::default();
    let churn = p.churn_changes * p.churn_rules;
    eprintln!("generating inputs (seed {})", args.seed);
    let inputs = feedgen::generate(
        args.seed,
        p.hot_rules,
        p.cold_rules,
        p.allow_rules,
        p.popular_names,
        churn,
    );
    let input_files = [&inputs.hot, &inputs.cold, &inputs.allow]
        .iter()
        .map(|f| {
            let body = f.render();
            InputFile {
                feed: f.id.into(),
                format: f.format.into(),
                rules: f.names.len(),
                bytes: body.len(),
                sha256: hex(&sha2::Sha256::digest(body.as_bytes())),
            }
        })
        .collect();
    let meta = Meta {
        harness: HARNESS.into(),
        harness_rev: args.harness_rev.clone(),
        generator: feedgen::GENERATOR.into(),
        label: args.label.clone(),
        commit: args.commit.clone(),
        build: args.build.clone(),
        core: binary(&args.core_bin).await?,
        edge: binary(&args.edge_bin).await?,
        profile: p.clone(),
        settle_s: args.settle_s,
        seed: args.seed,
        mix: serde_json::to_value(&mix)?,
        inputs: input_files,
        machine: procstat::machine(),
    };
    let replace_range = args.repeat_start..args.repeat_start + args.repeat;
    let replace_files: std::collections::HashSet<String> = replace_range
        .clone()
        .map(|rep| format!("run-{rep}.json"))
        .collect();
    let retained = read_runs_excluding(&args.out, &replace_files)?;
    verify_run_binding(&meta, &retained, false)?;

    let stage_dir = create_exclusive_stage_dir(&args.out)?;
    let mut stage_guard = StageDirGuard::new(stage_dir.clone());
    let mut staged_runs: Vec<(usize, RunResult)> = Vec::new();

    for rep in replace_range {
        let work = work_root.join(format!("run-{rep}"));
        let _ = tokio::fs::remove_dir_all(&work).await;
        tokio::fs::create_dir_all(&work).await?;
        eprintln!("run {rep}: starting");
        let (l1, _, _) = procstat::loadavg();
        let r = run_once(&args, &p, &inputs, &mix, rep, &work).await;
        let (l2, _, _) = procstat::loadavg();
        match r {
            Ok(mut r) => {
                r.meta = Some(meta.clone());
                eprintln!(
                    "run {rep}: import {:.1}s, steady p99 {} µs, load average {l1:.2}→{l2:.2}{}",
                    r.import.effective_ms / 1000.0,
                    r.phases
                        .iter()
                        .find(|p| p.name == "steady")
                        .and_then(|p| p.dns.as_ref())
                        .map_or(0, |d| d.latency.p99_us),
                    if r.errors.is_empty() {
                        String::new()
                    } else {
                        format!(", {} error(s)", r.errors.len())
                    }
                );
                tokio::fs::write(stage_dir.join(format!("run-{rep}.json")), serde_json::to_vec(&r)?).await?;
                staged_runs.push((rep, r));
            }
            Err(e) => {
                eprintln!("run {rep} failed: {e:#}");
                return Err(e);
            }
        }
        if !args.keep_work {
            let _ = tokio::fs::remove_dir_all(&work).await;
        }
    }
    if !args.keep_work {
        let _ = tokio::fs::remove_dir(&work_root).await;
    }
    // Validate the complete combined set (retained + newly staged) and write the staged summary
    // before publishing the entire generation transactionally with rollback on any error.
    let mut combined = retained;
    combined.extend(staged_runs.iter().map(|(_, r)| r.clone()));
    combined.sort_by_key(|r| r.repeat);
    verify_run_binding(&meta, &combined, false)?;
    let s = summary_of(meta, &combined);
    write_summary_async(&stage_dir, &s, &combined).await?;
    let mut publish_names: Vec<String> = staged_runs
        .iter()
        .map(|(rep, _)| format!("run-{rep}.json"))
        .collect();
    publish_names.push("summary.json".into());
    publish_names.push("summary.md".into());
    publish_staged_generation(&args.out, &stage_dir, &publish_names, &mut stage_guard)?;
    eprintln!("wrote summary.md ({} runs)", combined.len());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slowest_edge_requires_all_edge_timings() {
        assert_eq!(complete_max(&[Some(10.0), None, Some(20.0)]), None);
        assert_eq!(complete_max(&[Some(10.0), Some(30.0), Some(20.0)]), Some(30.0));
        assert_eq!(complete_max(&[None]), None);
        assert_eq!(complete_max(&[]), None);
    }

    #[test]
    fn build_lines_are_read_from_core_log() {
        let log = concat!(
            "2026-11-29T12:00:00.100000Z  INFO picket_core::compiler::build: bundle build started bundle=bench-block mode=incremental\n",
            "2026-11-29T12:00:00.150000Z  INFO picket_core::compiler::build: bundle build started bundle=other mode=full\n",
            "2026-11-29T12:00:00.200000Z  INFO picket_core::feeds: feed run stored feed=bench-hot\n",
            // A coloured line (no NO_COLOR): the same once the escapes go.
            "\u{1b}[2m2026-11-29T12:00:00.400000Z\u{1b}[0m \u{1b}[32m INFO\u{1b}[0m \u{1b}[2mpicket_core::compiler::commit\u{1b}[0m\u{1b}[2m:\u{1b}[0m bundle built ",
            "\u{1b}[3mbundle\u{1b}[0m\u{1b}[2m=\u{1b}[0mbench-block \u{1b}[3mms\u{1b}[0m\u{1b}[2m=\u{1b}[0m300\n",
        );
        let t0 = api::parse_ts_us("2026-11-29T12:00:00Z").unwrap();
        assert_eq!(
            log_marks(log, "bench-block"),
            vec![(LogMark::Started, t0 + 100_000), (LogMark::Built, t0 + 400_000)]
        );
    }

    fn publication_line(kind: &str, edge: &str, second: u8, id: &str) -> String {
        format!("1970-01-01T00:00:{second:02}Z INFO core: edge {kind} published edge={edge} config={id}\n")
    }

    fn delivery_fixture() -> (DeliveryEvidence, DeliveryWindow) {
        (
            DeliveryEvidence {
                publication: Some(api::DeliveryPublication {
                    kind: api::DeliveryKind::Manifest,
                    id: "manifest-a".into(),
                    published_at_us: 3_000_000,
                }),
                observed_at_us: Some(4_000_000),
                answered_at_us: Some(5_000_000),
                ..DeliveryEvidence::default()
            },
            DeliveryWindow {
                committed_at_us: Some(2_000_000),
                built_at_us: Some(1_500_000),
                saved_at_us: 1_000_000,
                answered_ms: 4000.0,
            },
        )
    }

    #[test]
    fn later_publications_do_not_retime_an_earlier_edges_answer() {
        let (mut evidence, window) = delivery_fixture();
        let log = publication_line("manifest", "edge-a", 3, "config")
            + &publication_line("manifest", "edge-a", 6, "config")
            + &publication_line("manifest", "edge-b", 4, "config")
            + &publication_line("config", "edge-a", 4, "config");
        assert_eq!(
            attributed_delivery(&log, "edge-a", &mut evidence, &window),
            Some(3_000_000)
        );
        assert_eq!(evidence.log_publications.len(), 1);
        assert!(evidence.unavailable.is_none());
        // A later edge with the same observation has two possible publications before answering.
        evidence.answered_at_us = Some(7_000_000);
        assert_eq!(attributed_delivery(&log, "edge-a", &mut evidence, &window), None);
        assert!(evidence.unavailable.as_deref().unwrap().contains("ambiguous"));
    }

    #[test]
    fn unavailable_or_out_of_order_publications_never_report_apply_time() {
        let log = publication_line("manifest", "edge-a", 3, "config");
        for case in 0..6 {
            let (mut evidence, mut window) = delivery_fixture();
            let source = match case {
                0 => "",
                1 => {
                    evidence.publication = None;
                    &log
                }
                2 => {
                    evidence.publication.as_mut().unwrap().published_at_us = 6_000_000;
                    &log
                }
                3 => {
                    evidence.observed_at_us = Some(6_000_000);
                    &log
                }
                4 => {
                    window.answered_ms = 1000.0;
                    &log
                }
                5 => {
                    evidence.observed_at_us = Some(2_500_000);
                    &log
                }
                _ => unreachable!(),
            };
            assert_eq!(
                attributed_delivery(source, "edge-a", &mut evidence, &window),
                None,
                "case {case}"
            );
            assert!(evidence.unavailable.is_some(), "case {case}");
        }
    }

    #[test]
    fn legacy_publications_must_match_the_observed_config_identity() {
        let (mut evidence, window) = delivery_fixture();
        let publication = evidence.publication.as_mut().unwrap();
        publication.kind = api::DeliveryKind::Config;
        publication.id = "0123456789abcdef0123456789abcdef".into();
        let log = publication_line("config", "edge-a", 3, "config-b");
        assert_eq!(attributed_delivery(&log, "edge-a", &mut evidence, &window), None);
        assert!(
            evidence
                .unavailable
                .as_deref()
                .unwrap()
                .contains("different config")
        );
        evidence.unavailable = None;
        let log = publication_line("config", "edge-a", 3, "0123456789abcdef");
        assert_eq!(
            attributed_delivery(&log, "edge-a", &mut evidence, &window),
            Some(3_000_000)
        );
    }

    #[test]
    fn a_profile_an_older_harness_wrote_still_reads() {
        let mut v = serde_json::to_value(profile("quick").unwrap()).unwrap();
        for k in [
            "edges",
            "control_s",
            "tls_s",
            "tls_clients",
            "tls_rate_qps",
            "tls_reconnect_every",
        ] {
            v.as_object_mut().unwrap().remove(k);
        }
        let p: Profile = serde_json::from_value(v).unwrap();
        assert_eq!(p.edges, 1);
        assert!(p.tls_s.abs() < 1e-12 && p.control_s.abs() < 1e-12);
    }

    #[test]
    fn every_profile_resolves() {
        for n in ["standard", "quick", "fanout", "tls"] {
            assert_eq!(profile(n).unwrap().name, n);
        }
        assert_eq!(profile("fanout").unwrap().edges, 3);
        assert!(profile("tls").unwrap().tls_s > 0.0);
        assert!(profile("nope").is_err());
    }

    struct ObservingEcho {
        addr: SocketAddr,
        received: Arc<std::sync::atomic::AtomicUsize>,
        stop: Arc<AtomicBool>,
        thread: Option<std::thread::JoinHandle<()>>,
    }

    impl ObservingEcho {
        fn start() -> Self {
            let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            sock.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
            let addr = sock.local_addr().unwrap();
            let received = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let stop = Arc::new(AtomicBool::new(false));
            let (rx_count, stop_w) = (received.clone(), stop.clone());
            let thread = std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                while !stop_w.load(Ordering::Relaxed) {
                    if let Ok((n, from)) = sock.recv_from(&mut buf)
                        && n >= 12
                    {
                        buf[2] |= 0x80;
                        buf[3] &= 0xf0;
                        let _ = sock.send_to(&buf[..n], from);
                        rx_count.fetch_add(1, Ordering::Relaxed);
                    }
                }
            });
            Self {
                addr,
                received,
                stop,
                thread: Some(thread),
            }
        }

        fn count(&self) -> usize {
            self.received.load(Ordering::Relaxed)
        }

        async fn wait_first_sent_and_second_scheduled(&self, sock: &ClientSock) {
            until(
                "query 1 received and query 2 scheduled",
                Duration::from_secs(5),
                Duration::from_millis(5),
                || async { self.count() >= 1 && sock.ids_allocated() >= 2 },
            )
            .await
            .unwrap();
        }
    }

    impl Drop for ObservingEcho {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            if let Some(t) = self.thread.take() {
                let _ = t.join();
            }
        }
    }

    fn test_qgen() -> QueryGen {
        let inputs = feedgen::generate(1, 50, 50, 10, 20, 10);
        QueryGen::new(&inputs, &Mix::default(), 1, "test-restart")
    }

    fn test_runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap()
    }

    #[test]
    fn restart_load_preserves_scheduled_send_on_success_and_aborts_on_error_or_cancel() {
        // Bounded pacing fixture: 0.5 q/s (2 s between query 1 and query 2) over an 8 s window.
        let rt = test_runtime();

        // 1. Baseline open_loop: normal stop while query 2 is scheduled still sends query 2
        // at its scheduled time and drains replies.
        let base_echo = ObservingEcho::start();
        let base_socks = load::bind_clients(1, 0).unwrap();
        let base_stop = Arc::new(AtomicBool::new(false));
        let base_rec = rt.block_on(async {
            let h = open_loop_thread(
                base_echo.addr,
                &base_socks,
                test_qgen(),
                0.5,
                8.0,
                Some(base_stop.clone()),
            );
            base_echo
                .wait_first_sent_and_second_scheduled(&base_socks[0])
                .await;
            base_stop.store(true, Ordering::Relaxed);
            joined(h, "baseline").await.unwrap()
        });
        assert_eq!(base_rec.sent, 2);
        assert_eq!(base_rec.samples.len(), 2);
        assert!(base_rec.samples.iter().all(|s| s.outcome == Outcome::NoError));

        // 2. Success path matches baseline count and reply drain exactly.
        let ok_echo = ObservingEcho::start();
        let ok_socks = load::bind_clients(1, 10).unwrap();
        let (value, ok_rec) = rt
            .block_on(run_restart_load(
                ok_echo.addr,
                &ok_socks,
                test_qgen(),
                0.5,
                8.0,
                async {
                    ok_echo.wait_first_sent_and_second_scheduled(&ok_socks[0]).await;
                    Ok(7usize)
                },
            ))
            .unwrap();
        assert_eq!(Arc::strong_count(&ok_socks[0]), 1, "worker not joined on Ok");
        assert_eq!(value, 7);
        assert_eq!(ok_rec.sent, base_rec.sent);
        assert_eq!(ok_rec.samples.len(), base_rec.samples.len());
        assert!(ok_rec.samples.iter().all(|s| s.outcome == Outcome::NoError));

        // 3. Error path aborts before query 2 is sent and joins before returning the error.
        let err_echo = ObservingEcho::start();
        let err_socks = load::bind_clients(1, 20).unwrap();
        let started = std::time::Instant::now();
        let outcome: Result<((), load::Recorded)> = rt.block_on(run_restart_load(
            err_echo.addr,
            &err_socks,
            test_qgen(),
            0.5,
            8.0,
            async {
                err_echo.wait_first_sent_and_second_scheduled(&err_socks[0]).await;
                bail!("simulated core restart failure")
            },
        ));
        let err_elapsed = started.elapsed();
        let err = outcome.err().expect("expected simulated restart error");
        assert!(
            format!("{err:#}").contains("simulated core restart failure"),
            "{err:#}"
        );
        assert_eq!(Arc::strong_count(&err_socks[0]), 1, "worker not joined on Err");
        assert_eq!(
            err_echo.count(),
            1,
            "error path must abort before scheduled query 2"
        );
        assert!(err_elapsed < Duration::from_secs(2), "took {err_elapsed:?}");

        // 4. Cancellation drops AbortOnDrop, aborting the detached worker before query 2.
        let cancel_echo = ObservingEcho::start();
        let cancel_socks = load::bind_clients(1, 30).unwrap();
        let started = std::time::Instant::now();
        rt.block_on(async {
            let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
            let run_fut = run_restart_load(cancel_echo.addr, &cancel_socks, test_qgen(), 0.5, 8.0, async {
                cancel_echo
                    .wait_first_sent_and_second_scheduled(&cancel_socks[0])
                    .await;
                let _ = ready_tx.send(());
                std::future::pending::<Result<()>>().await
            });
            tokio::select! {
                _ = run_fut => panic!("pending work should not finish"),
                res = ready_rx => res.unwrap(),
            }
            until(
                "cancelled worker exit",
                Duration::from_secs(2),
                Duration::from_millis(10),
                || async { Arc::strong_count(&cancel_socks[0]) == 1 },
            )
            .await
            .unwrap();
        });
        assert_eq!(
            cancel_echo.count(),
            1,
            "cancellation must abort before scheduled query 2"
        );
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    fn spawn_mock_metrics_server(body: &'static str) -> u16 {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        });
        port
    }

    #[tokio::test]
    async fn drain_reads_logs_and_queries_from_one_response() {
        // This server closes after serving exactly one request.
        let port = spawn_mock_metrics_server("picket_log_records_total 12\npicket_queries_total 37\n");
        let api = Core::new_http_for_test(port).unwrap();
        assert_eq!(drain_counters(&api).await, (Some(12.0), Some(37.0)));
    }

    #[tokio::test]
    async fn drain_bounds_initial_scrape_later_scrape_and_sleep_by_deadline() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        fn spawn_scripted_metrics(
            steps: Vec<(Duration, Option<&'static str>)>,
        ) -> (u16, Arc<std::sync::atomic::AtomicUsize>) {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let hits_w = hits.clone();
            std::thread::spawn(move || {
                for (delay, body) in steps {
                    let Ok((mut stream, _)) = listener.accept() else {
                        break;
                    };
                    hits_w.fetch_add(1, Ordering::Relaxed);
                    let mut buf = [0u8; 512];
                    let _ = stream.read(&mut buf);
                    if !delay.is_zero() {
                        std::thread::sleep(delay);
                    }
                    if let Some(b) = body {
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            b.len(),
                            b
                        );
                        let _ = stream.write_all(resp.as_bytes());
                    }
                }
            });
            (port, hits)
        }

        // 1. Initial scrape hangs far past drain_max_s: must stop at the absolute deadline.
        let (p1, _) = spawn_scripted_metrics(vec![(Duration::from_secs(5), None)]);
        let api1 = Core::new_http_for_test(p1).unwrap();
        let t1 = Instant::now();
        let (_, tr1, q1, d1) = run_drain(&api1, 0.05, 5.0, 0.2, Duration::from_millis(50)).await;
        assert!(
            t1.elapsed() < Duration::from_secs(1),
            "initial scrape overshot deadline: {:?}",
            t1.elapsed()
        );
        assert!(d1 && !q1 && tr1.scrape_failures >= 1);

        // 2. Initial scrape succeeds, second scrape hangs: must stop at the absolute deadline.
        let (p2, _) = spawn_scripted_metrics(vec![
            (
                Duration::ZERO,
                Some("picket_log_records_total 10\npicket_queries_total 50\n"),
            ),
            (Duration::from_secs(5), None),
        ]);
        let api2 = Core::new_http_for_test(p2).unwrap();
        let t2 = Instant::now();
        let (_, tr2, q2, d2) = run_drain(&api2, 0.05, 5.0, 0.25, Duration::from_millis(30)).await;
        assert!(
            t2.elapsed() < Duration::from_secs(1),
            "later scrape overshot deadline: {:?}",
            t2.elapsed()
        );
        assert!(d2 && !q2 && tr2.scrape_failures >= 1);

        // 3. Inter-observation sleep larger than remaining time: capped to deadline, no extra scrape.
        let (p3, hits3) = spawn_scripted_metrics(vec![
            (
                Duration::ZERO,
                Some("picket_log_records_total 10\npicket_queries_total 50\n"),
            ),
            (
                Duration::ZERO,
                Some("picket_log_records_total 10\npicket_queries_total 50\n"),
            ),
        ]);
        let api3 = Core::new_http_for_test(p3).unwrap();
        let t3 = Instant::now();
        let (_, _, _, d3) = run_drain(&api3, 0.05, 5.0, 0.18, Duration::from_secs(3)).await;
        assert!(
            t3.elapsed() < Duration::from_secs(1),
            "sleep overshot deadline: {:?}",
            t3.elapsed()
        );
        assert!(d3);
        assert_eq!(
            hits3.load(Ordering::Relaxed),
            1,
            "must not launch a scrape past deadline"
        );

        // 4. Healthy single-response quiet + heartbeat completes before deadline with 2 responses total.
        let (p4, hits4) = spawn_scripted_metrics(vec![
            (
                Duration::ZERO,
                Some("picket_log_records_total 12\npicket_queries_total 100\n"),
            ),
            (
                Duration::ZERO,
                Some("picket_log_records_total 12\npicket_queries_total 105\n"),
            ),
        ]);
        let api4 = Core::new_http_for_test(p4).unwrap();
        let (_, tr4, q4, d4) = run_drain(&api4, 0.03, 5.0, 2.0, Duration::from_millis(40)).await;
        assert!(q4 && !d4 && tr4.heartbeat_seen && tr4.scrape_failures == 0);
        assert_eq!(hits4.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn restart_phase_stops_and_joins_worker_when_core_restart_fails() {
        let echo = load::Echo::start().unwrap();
        let socks = load::bind_clients(1, 40).unwrap();
        let work = TempDir(std::env::temp_dir().join(format!(
            "pwl-test-157-{}-{}",
            std::process::id(),
            free_ports::<1>().unwrap()[0]
        )));
        std::fs::create_dir_all(&work.0).unwrap();
        let sampler = Sampler::start(Duration::from_millis(50));
        let metrics_port = spawn_mock_metrics_server("picket_log_records_total 10\n");
        let mut inst = Instance {
            work: work.0.clone(),
            core_bin: work.0.join("missing-picket-core"),
            edge_bin: work.0.join("missing-picket-test-edge"),
            core_dir: work.0.join("core"),
            core: None,
            core_guard: ProcessGroupGuard::new(None),
            core_target_pid: None,
            core_started_at_ms: None,
            api: Core::new_http_for_test(metrics_port).unwrap(),
            edges: Vec::new(),
            controller: None,
            edge_id: "edge-1".into(),
            dns: echo.addr,
            upstream: Upstream::start(60).unwrap(),
        };
        let mut errors = Vec::new();
        let timing = RestartTiming {
            load_window_s: 8.0,
            pre_stop: Duration::ZERO,
            post_online: Duration::ZERO,
        };
        let rt = test_runtime();
        let started = std::time::Instant::now();
        let outcome = rt.block_on(restart_phase(
            &mut inst,
            &sampler,
            &socks,
            test_qgen(),
            0.5,
            &mut errors,
            timing,
        ));
        let elapsed = started.elapsed();
        let err = outcome.err().expect("expected core restart to fail");
        assert!(format!("{err:#}").contains("starting picket-core"), "{err:#}");
        assert!(errors.is_empty(), "unexpected recorded errors: {errors:?}");
        assert_eq!(
            Arc::strong_count(&socks[0]),
            1,
            "expected restart_phase to join the load worker before returning"
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "expected failed restart_phase to return promptly, took {elapsed:?}"
        );
    }

    #[test]
    fn restart_phase_fails_visibly_when_pre_restart_metrics_missing() {
        let echo = load::Echo::start().unwrap();
        let socks = load::bind_clients(1, 50).unwrap();
        let work = TempDir(std::env::temp_dir().join(format!(
            "pwl-test-158-pre-{}-{}",
            std::process::id(),
            free_ports::<1>().unwrap()[0]
        )));
        std::fs::create_dir_all(&work.0).unwrap();
        let sampler = Sampler::start(Duration::from_millis(50));
        let metrics_port = spawn_mock_metrics_server("# empty metrics\n");
        let mut inst = Instance {
            work: work.0.clone(),
            core_bin: work.0.join("missing-picket-core"),
            edge_bin: work.0.join("missing-picket-test-edge"),
            core_dir: work.0.join("core"),
            core: None,
            core_guard: ProcessGroupGuard::new(None),
            core_target_pid: None,
            core_started_at_ms: None,
            api: Core::new_http_for_test(metrics_port).unwrap(),
            edges: Vec::new(),
            controller: None,
            edge_id: "edge-1".into(),
            dns: echo.addr,
            upstream: Upstream::start(60).unwrap(),
        };
        let mut errors = Vec::new();
        let timing = RestartTiming {
            load_window_s: 8.0,
            pre_stop: Duration::ZERO,
            post_online: Duration::ZERO,
        };
        let rt = test_runtime();
        let outcome = rt.block_on(restart_phase(
            &mut inst,
            &sampler,
            &socks,
            test_qgen(),
            0.5,
            &mut errors,
            timing,
        ));
        let err = outcome
            .err()
            .expect("missing pre-restart metrics must fail visibly");
        assert!(
            format!("{err:#}").contains("picket_log_records_total missing from /metrics"),
            "{err:#}"
        );
        assert_eq!(Arc::strong_count(&socks[0]), 1);
    }

    #[test]
    fn settled_memory_summarizes_window_and_verifies_pid_and_drain_condition() {
        let mk = |t_ms: u64, pid: u32, rss: u64, anon: u64, file: u64, hwm: u64| procstat::Sample {
            t_ms,
            procs: BTreeMap::from([(
                "core".to_string(),
                procstat::ProcSample {
                    pid,
                    rss_kib: rss * 1024,
                    rss_anon_kib: anon * 1024,
                    rss_file_kib: file * 1024,
                    hwm_kib: hwm * 1024,
                    ..procstat::ProcSample::default()
                },
            )]),
            busy_ticks: 0,
            total_ticks: 0,
            load1: 0.0,
        };
        let samples = vec![
            mk(500, 10, 120, 80, 40, 120),
            mk(1000, 42, 88, 50, 38, 90),
            mk(1250, 42, 86, 48, 38, 90),
            mk(1500, 42, 87, 49, 38, 91),
            mk(2000, 42, 99, 60, 39, 99),
        ];
        let cond = format_drain_condition(true, true, false, 5.0, 180.0);
        assert!(
            cond.contains("quiet >= 5s") && cond.contains("heartbeat received"),
            "{cond}"
        );
        let settled = summarize_settled(
            &samples,
            1000,
            1500,
            SettleSpec {
                condition: cond,
                drain_quiet_met: true,
                drain_heartbeat_seen: true,
                drain_deadline_hit: false,
                drain_quiet_samples: 10,
                drain_scrape_failures: 0,
                drain_log_resets: 0,
                restarted: true,
                initial_core_pid: Some(10),
                expected_pid: Some(42),
                launcher_pid: Some(40),
                core_exe_name: Some("picket-core".into()),
                core_started_at_ms: Some(600),
                sample_interval_ms: 250,
                target_duration_s: 0.5,
            },
            None,
        )
        .unwrap();
        assert_eq!(settled.samples, 3);
        assert_eq!(settled.pid, 42);
        assert_eq!(settled.pids_seen, 1);
        assert!(settled.pid_matches_expected);
        assert!(settled.core_start_clock_verified);
        assert!(!settled.drain_deadline_hit);
        assert!((settled.duration_s - 0.5).abs() < 1e-9);
        assert!((settled.window_start_since_core_start_s.unwrap() - 0.4).abs() < 1e-9);
        assert!((settled.window_end_since_core_start_s.unwrap() - 0.9).abs() < 1e-9);
        assert!((settled.rss_median_mib - 87.0).abs() < 1e-9);
        assert!((settled.rss_min_mib - 86.0).abs() < 1e-9);
        assert!((settled.rss_max_mib - 88.0).abs() < 1e-9);
        assert!((settled.rss_anon_median_mib - 49.0).abs() < 1e-9);
        assert!((settled.rss_file_median_mib - 38.0).abs() < 1e-9);
        assert!((settled.hwm_start_mib - 90.0).abs() < 1e-9);
        assert!((settled.hwm_end_mib - 91.0).abs() < 1e-9);

        // Deadline hit must never falsely claim quiet >= threshold when quiet_met is false.
        let deadline_cond = format_drain_condition(false, true, true, 5.0, 180.0);
        assert!(deadline_cond.contains("deadline reached") && deadline_cond.contains("quiet_met=false"));

        // Unrestarted PID (same as initial_core_pid when restarted=true) must fail PID verification.
        let bad_pid = summarize_settled(
            &samples,
            1000,
            1500,
            SettleSpec {
                condition: deadline_cond,
                drain_quiet_met: false,
                drain_heartbeat_seen: true,
                drain_deadline_hit: true,
                drain_quiet_samples: 0,
                drain_scrape_failures: 3,
                drain_log_resets: 0,
                restarted: true,
                initial_core_pid: Some(42),
                expected_pid: Some(42),
                launcher_pid: None,
                core_exe_name: Some("picket-core".into()),
                core_started_at_ms: None,
                sample_interval_ms: 250,
                target_duration_s: 0.5,
            },
            None,
        )
        .unwrap();
        assert!(!bad_pid.pid_matches_expected);
        assert!(!bad_pid.core_start_clock_verified);
        assert!(bad_pid.window_start_since_core_start_s.is_none());
        assert!(bad_pid.window_end_since_core_start_s.is_none());
        assert!(bad_pid.drain_deadline_hit);
        assert!(!bad_pid.drain_quiet_met);

        let mut run = RunResult::default();
        run.phases.push(Phase {
            name: "settle".into(),
            resources: procstat::Window {
                procs: BTreeMap::from([(
                    "core".into(),
                    procstat::ProcWindow {
                        rss_peak_mib: 88.0,
                        ..procstat::ProcWindow::default()
                    },
                )]),
                ..procstat::Window::default()
            },
            ..Phase::default()
        });
        assert!(!metrics(&run).contains_key("settle.core.rss_median"));
        assert!(!metrics(&run).contains_key("settle.core.rss_peak"));
        // Unverified drain (missing heartbeat or deadline hit) must suppress ALL graded settle metrics.
        run.settled_core = Some(bad_pid);
        assert!(!metrics(&run).contains_key("settle.core.rss_median"));
        assert!(!metrics(&run).contains_key("settle.core.rss_peak"));
        let mut no_hb = settled.clone();
        no_hb.drain_heartbeat_seen = false;
        run.settled_core = Some(no_hb);
        assert!(!metrics(&run).contains_key("settle.core.rss_median"));
        assert!(!metrics(&run).contains_key("settle.core.rss_peak"));

        run.settled_core = Some(settled);
        let m = metrics(&run);
        assert!((m["settle.core.rss_median"].0 - 87.0).abs() < 1e-9);
        assert!((m["settle.core.rss_peak"].0 - 88.0).abs() < 1e-9);
        assert!((m["settle.core.hwm"].0 - 91.0).abs() < 1e-9);
    }

    #[test]
    fn drain_tracker_rejects_scrape_failures_resets_and_stale_observations() {
        let t0 = Instant::now();
        let mut tr = DrainTracker::new(t0, 5.0, 40.0, 60.0, Some(100.0), Some(50.0), t0);
        // Scrape failures must never count as a heartbeat or allow quiet_met to become true.
        tr.observe(
            t0 + Duration::from_secs(3),
            t0 + Duration::from_secs(3),
            None,
            None,
        );
        assert!(!tr.heartbeat_seen);
        assert_eq!(tr.quiet_ok_samples, 0);
        tr.observe(
            t0 + Duration::from_secs(6),
            t0 + Duration::from_secs(6),
            None,
            None,
        );
        assert!(!tr.heartbeat_seen);
        assert!(!tr.quiet_met());
        assert_eq!(tr.done(t0 + Duration::from_secs(6)), None);

        // Initial log sample must be timestamped at its own scrape completion (t0 + 2s), not t0.
        let mut tr_init = DrainTracker::new(
            t0,
            5.0,
            40.0,
            60.0,
            Some(100.0),
            Some(50.0),
            t0 + Duration::from_secs(2),
        );
        tr_init.observe(
            t0 + Duration::from_secs(6),
            t0 + Duration::from_secs(6),
            Some(50.0),
            Some(125.0),
        );
        assert!(!tr_init.quiet_met(), "6s - 2s = 4s < 5s must not satisfy quiet");
        // Delayed response sent at t0 + 2.25s and received at t0 + 8s must NOT complete quiet.
        tr_init.observe(
            t0 + Duration::from_millis(2250),
            t0 + Duration::from_secs(8),
            Some(50.0),
            Some(125.0),
        );
        assert!(
            !tr_init.quiet_met(),
            "late-received response sent only 0.25s after quiet_start must not complete drain"
        );
        tr_init.observe(
            t0 + Duration::from_secs(7),
            t0 + Duration::from_secs(7),
            Some(50.0),
            None,
        );
        assert!(tr_init.quiet_met(), "7s - 2s = 5s satisfies quiet");

        // Deadline must be enforced BEFORE accepting quiet/heartbeat success.
        assert_eq!(
            tr_init.done(t0 + Duration::from_secs(60)),
            Some((true, true)),
            "deadline breach must not be masked by quiet+heartbeat"
        );

        // Non-finite and negative counter values are rejected as scrape failures.
        let mut tr_bad = DrainTracker::new(t0, 5.0, 40.0, 60.0, Some(f64::NAN), Some(-1.0), t0);
        assert_eq!(tr_bad.quiet_ok_samples, 0);
        assert_eq!(tr_bad.scrape_failures, 2);
        tr_bad.observe(
            t0 + Duration::from_secs(1),
            t0 + Duration::from_secs(1),
            Some(f64::INFINITY),
            Some(-5.0),
        );
        assert!(!tr_bad.quiet_met());
        assert!(!tr_bad.heartbeat_seen);
        assert_eq!(tr_bad.scrape_failures, 4);

        // If baseline was initially missing, first successful query scrape only sets baseline.
        let mut tr2 = DrainTracker::new(t0, 5.0, 40.0, 60.0, None, None, t0);
        tr2.observe(
            t0 + Duration::from_secs(1),
            t0 + Duration::from_secs(1),
            Some(50.0),
            Some(100.0),
        );
        assert!(!tr2.heartbeat_seen);
        assert!(!tr2.quiet_met());
        // Two samples only 1 s apart must NOT become quiet merely because wall time later advances.
        tr2.observe(
            t0 + Duration::from_secs(2),
            t0 + Duration::from_secs(2),
            Some(50.0),
            Some(100.0),
        );
        assert_eq!(tr2.quiet_ok_samples, 2);
        assert!(!tr2.quiet_met());
        assert_eq!(tr2.done(t0 + Duration::from_secs(10)), None);
        // A confirmed observation at >= 5 s after quiet_start confirms quiet; > baseline confirms heartbeat.
        tr2.observe(
            t0 + Duration::from_secs(6),
            t0 + Duration::from_secs(6),
            Some(50.0),
            Some(100.0),
        );
        assert!(tr2.quiet_met());
        assert!(!tr2.heartbeat_seen);
        tr2.observe(
            t0 + Duration::from_secs(7),
            t0 + Duration::from_secs(7),
            Some(50.0),
            Some(125.0),
        );
        assert!(tr2.heartbeat_seen);
        assert_eq!(tr2.done(t0 + Duration::from_secs(7)), Some((true, false)));

        // Counter reset (100 -> 5 -> 9) must reset quiet at every change and record log_resets.
        let mut tr_reset = DrainTracker::new(t0, 5.0, 40.0, 60.0, Some(100.0), Some(100.0), t0);
        tr_reset.observe(
            t0 + Duration::from_secs(2),
            t0 + Duration::from_secs(2),
            Some(5.0),
            Some(20.0),
        );
        assert_eq!(tr_reset.log_resets, 1);
        assert_eq!(tr_reset.quiet_ok_samples, 1);
        assert!(!tr_reset.quiet_met());
        tr_reset.observe(
            t0 + Duration::from_secs(6),
            t0 + Duration::from_secs(6),
            Some(9.0),
            Some(25.0),
        );
        assert_eq!(tr_reset.log_resets, 1);
        assert_eq!(tr_reset.quiet_ok_samples, 1);
        assert!(!tr_reset.quiet_met());
        // Query counter drop rebased q_baseline to 20, so 25 confirms a new heartbeat.
        assert!(tr_reset.heartbeat_seen);
        // Only an unbroken unchanged span from t=6 -> t=11 satisfies quiet.
        tr_reset.observe(
            t0 + Duration::from_secs(11),
            t0 + Duration::from_secs(11),
            Some(9.0),
            None,
        );
        assert!(tr_reset.quiet_met());
    }

    #[test]
    fn aligned_core_start_rejects_out_of_tolerance_estimates() {
        let tol = start_clock_tolerance_ms(100.0);
        assert!((80..=150).contains(&tol), "unexpected tolerance {tol}");
        // Exact child start inside [1000, 1600]: now=1700, age=400 -> 1300.
        assert_eq!(
            aligned_core_start_ms(1000, 1600, 1700, Some(400), tol),
            Some(1300)
        );
        // Small kernel tick quantization overshoot within tolerance clamps cleanly to boundary.
        assert_eq!(
            aligned_core_start_ms(1000, 1600, 1700, Some(740), tol),
            Some(1000)
        );
        assert_eq!(aligned_core_start_ms(1000, 1600, 1700, Some(60), tol), Some(1600));
        // Estimates outside tolerance (stale process or mismatched clock) MUST be rejected!
        assert_eq!(aligned_core_start_ms(1000, 1600, 1700, Some(1200), tol), None);
        assert_eq!(aligned_core_start_ms(1000, 1600, 1700, Some(50_000), tol), None);
        assert_eq!(aligned_core_start_ms(1000, 1600, 2500, Some(100), tol), None);
        // Missing child clock must return None rather than falling back to launcher spawn time.
        assert_eq!(aligned_core_start_ms(1000, 1600, 1700, None, tol), None);
    }

    #[test]
    fn churn_load_stops_promptly_on_future_cancellation() {
        let echo = ObservingEcho::start();
        let socks = load::bind_clients(1, 60).unwrap();
        let rt = test_runtime();
        let started = std::time::Instant::now();
        rt.block_on(async {
            let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
            let churn_fut =
                run_cancellable_load("churn", echo.addr, &socks, test_qgen(), 0.5, 3600.0, async {
                    echo.wait_first_sent_and_second_scheduled(&socks[0]).await;
                    let _ = ready_tx.send(());
                    std::future::pending::<()>().await
                });
            tokio::select! {
                _ = churn_fut => panic!("pending churn should not finish"),
                res = ready_rx => res.unwrap(),
            }
            until(
                "cancelled churn load worker exit",
                Duration::from_secs(2),
                Duration::from_millis(10),
                || async { Arc::strong_count(&socks[0]) == 1 },
            )
            .await
            .unwrap();
        });
        assert!(started.elapsed() < Duration::from_secs(2));
        assert_eq!(echo.count(), 1, "cancelled churn must abort before query 2");
    }

    #[test]
    fn verify_run_binding_rejects_mismatched_provenance() {
        let base_meta = Meta {
            harness: HARNESS.into(),
            harness_rev: Some("3fd66eb".into()),
            generator: feedgen::GENERATOR.into(),
            label: "abcdef0".into(),
            commit: Some("abcdef0222222222222222222222222222222222".into()),
            build: String::new(),
            core: Binary {
                path: "picket-core".into(),
                sha256: "a".repeat(64),
                version: "0.1.0".into(),
                bytes: 1000,
            },
            edge: Binary {
                path: "picket-test-edge".into(),
                sha256: "b".repeat(64),
                version: "0.1.0".into(),
                bytes: 900,
            },
            profile: profile("standard").unwrap(),
            settle_s: 30.0,
            seed: 1,
            mix: json!({"popular": 0.5}),
            inputs: vec![
                InputFile {
                    feed: "bench-hot".into(),
                    format: "adblock".into(),
                    rules: 10,
                    bytes: 100,
                    sha256: "c".repeat(64),
                },
                InputFile {
                    feed: "bench-cold".into(),
                    format: "plain".into(),
                    rules: 20,
                    bytes: 200,
                    sha256: "d".repeat(64),
                },
            ],
            machine: procstat::machine(),
        };
        let ok_run = RunResult {
            repeat: 1,
            meta: Some(base_meta.clone()),
            ..RunResult::default()
        };
        assert!(verify_run_binding(&base_meta, std::slice::from_ref(&ok_run), false).is_ok());

        // Mismatched binary hash fails.
        let mut bad_bin = ok_run.clone();
        bad_bin.meta.as_mut().unwrap().core.sha256 = "f".repeat(64);
        assert!(verify_run_binding(&base_meta, &[bad_bin], false).is_err());

        // Swapped input order fails.
        let mut bad_order = ok_run.clone();
        bad_order.meta.as_mut().unwrap().inputs.reverse();
        assert!(verify_run_binding(&base_meta, &[bad_order], false).is_err());

        // Changed seed fails.
        let mut bad_seed = ok_run.clone();
        bad_seed.meta.as_mut().unwrap().seed = 2;
        assert!(verify_run_binding(&base_meta, &[bad_seed], false).is_err());

        // Changed effective rate_qps fails.
        let mut bad_rate = ok_run.clone();
        bad_rate.meta.as_mut().unwrap().profile.rate_qps += 100.0;
        assert!(verify_run_binding(&base_meta, &[bad_rate], false).is_err());

        // Changed settle_s fails.
        let mut bad_settle = ok_run.clone();
        bad_settle.meta.as_mut().unwrap().settle_s = 10.0;
        assert!(verify_run_binding(&base_meta, &[bad_settle], false).is_err());

        // Mixing unbound legacy repeats with verified repeats fails; wholly legacy is allowed only
        // for read-only summarization.
        let legacy_run = RunResult {
            repeat: 2,
            meta: None,
            ..RunResult::default()
        };
        assert!(verify_run_binding(&base_meta, &[ok_run.clone(), legacy_run.clone()], true).is_err());
        assert!(verify_run_binding(&base_meta, std::slice::from_ref(&legacy_run), false).is_err());
        assert!(verify_run_binding(&base_meta, &[legacy_run], true).is_ok());

        // Changed profile fails.
        let mut bad_prof = ok_run;
        bad_prof.meta.as_mut().unwrap().profile = profile("fanout").unwrap();
        assert!(verify_run_binding(&base_meta, &[bad_prof], false).is_err());
    }

    #[test]
    fn run_cmd_cleans_up_process_group_on_cancellation() {
        use std::os::unix::fs::PermissionsExt;

        let dir = exclusive_runtime_dir().unwrap();
        let script = dir.0.join("slow-setup.sh");
        let pgid_file = dir.0.join("child.pgid");
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\necho \"$$\" > \"{}\"\nsleep 60 &\nwait\n",
                pgid_file.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let rt = test_runtime();
        rt.block_on(async {
            let cmd_fut = run_cmd(&script, &[]);
            tokio::select! {
                _ = cmd_fut => panic!("slow setup command should not finish"),
                _ = async {
                    until(
                        "setup pgid file",
                        Duration::from_secs(3),
                        Duration::from_millis(20),
                        || async { std::fs::metadata(&pgid_file).is_ok_and(|m| m.is_file()) },
                    )
                    .await
                    .unwrap();
                } => {}
            }
            let pgid: u32 = std::fs::read_to_string(&pgid_file)
                .unwrap()
                .trim()
                .parse()
                .unwrap();
            assert!(
                wait_pgid_gone(pgid, Duration::from_secs(2)).await,
                "cancelling run_cmd must clean up its entire process group"
            );
        });
    }

    #[test]
    fn steady_and_saturate_loads_stop_promptly_on_cancellation() {
        let echo = load::Echo::start().unwrap();
        let socks_open = load::bind_clients(1, 70).unwrap();
        let socks_closed = load::bind_clients(2, 80).unwrap();
        let rt = test_runtime();
        let started = std::time::Instant::now();
        rt.block_on(async {
            let open_fut =
                run_open_loop_cancellable("steady", echo.addr, &socks_open, test_qgen(), 0.5, 60.0);
            tokio::select! {
                _ = open_fut => panic!("steady load should not finish early"),
                _ = tokio::time::sleep(Duration::from_millis(100)) => {}
            }
            until(
                "cancelled steady worker exit",
                Duration::from_secs(2),
                Duration::from_millis(10),
                || async { Arc::strong_count(&socks_open[0]) == 1 },
            )
            .await
            .unwrap();

            let closed_fut =
                run_closed_loop_cancellable("saturate", echo.addr, &socks_closed, test_qgen(), 1, 60.0);
            tokio::select! {
                _ = closed_fut => panic!("saturate load should not finish early"),
                _ = tokio::time::sleep(Duration::from_millis(100)) => {}
            }
            until(
                "cancelled saturate workers exit",
                Duration::from_secs(2),
                Duration::from_millis(10),
                || async { socks_closed.iter().all(|s| Arc::strong_count(s) == 1) },
            )
            .await
            .unwrap();
        });
        assert!(started.elapsed() < Duration::from_secs(3));
    }

    #[test]
    fn launcher_process_tree_resolves_samples_stops_and_flushes_recorder() {
        use std::os::unix::fs::PermissionsExt;

        let dir = exclusive_runtime_dir().unwrap();
        let fifo = dir.0.join("trace.fifo");
        let ready = dir.0.join("core.ready");
        let trace_out = dir.0.join("flushed.trace");
        let fake_core = dir.0.join("picket-core");
        let core_body = dir.0.join("core-body.sh");
        let launcher = dir.0.join("launcher.sh");

        // Native executable named `picket-core` (real binary copy of `/bin/sh`) so `/proc/<pid>/exe`
        // genuinely resolves to `picket-core` rather than relying on a `comm` fallback.
        let real_sh = std::fs::canonicalize("/bin/sh").unwrap();
        std::fs::copy(&real_sh, &fake_core).unwrap();
        std::fs::set_permissions(&fake_core, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(
            &core_body,
            format!(
                "exec 3>\"{fifo}\"\n\
                 echo \"started $$\" >&3\n\
                 sp=\"\"\n\
                 trap 'echo \"clean-shutdown $$\" >&3; exec 3>&-; [ -n \"$sp\" ] && kill \"$sp\" 2>/dev/null; exit 0' TERM\n\
                 echo \"$$\" > \"{ready}\"\n\
                 while :; do sleep 60 3>&- & sp=$!; wait \"$sp\"; done\n",
                fifo = fifo.display(),
                ready = ready.display(),
            ),
        )
        .unwrap();

        // Fake heaptrack-like launcher: creates FIFO, spawns background recorder reading FIFO and
        // flushing after EOF, spawns fake picket-core as child, and waits for BOTH child and
        // recorder before exiting. Uses a no-op handler (not SIG_IGN) so exec resets SIGTERM to
        // SIG_DFL in the child while the launcher itself stays alive waiting for the recorder.
        std::fs::write(
            &launcher,
            format!(
                "#!/bin/sh\n\
                 trap ':' TERM\n\
                 mkfifo \"{fifo}\"\n\
                 ( cat \"{fifo}\" > \"{out}.tmp\"; sleep 0.2; echo \"recorder-flushed\" >> \"{out}.tmp\"; mv \"{out}.tmp\" \"{out}\" ) &\n\
                 rec_pid=$!\n\
                 \"{core}\" \"{body}\" &\n\
                 core_pid=$!\n\
                 wait \"$core_pid\"\n\
                 wait \"$rec_pid\"\n",
                fifo = fifo.display(),
                out = trace_out.display(),
                core = fake_core.display(),
                body = core_body.display(),
            ),
        )
        .unwrap();
        std::fs::set_permissions(&launcher, std::fs::Permissions::from_mode(0o755)).unwrap();

        let rt = test_runtime();
        rt.block_on(async {
            let mut child = Command::new(&launcher)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .process_group(0)
                .kill_on_drop(true)
                .spawn()
                .unwrap();
            let launcher_pid = child.id().unwrap();
            let mut resolved = None;
            until(
                "descendant picket-core pid and TERM handler readiness",
                Duration::from_secs(5),
                Duration::from_millis(25),
                || {
                    resolved = procstat::resolve_descendant_pid(launcher_pid, "picket-core");
                    let handler_ready = std::fs::metadata(&ready).is_ok_and(|m| m.is_file());
                    async move { resolved.is_some() && handler_ready }
                },
            )
            .await
            .unwrap();
            let target_pid = resolved.unwrap();
            assert_ne!(
                target_pid, launcher_pid,
                "must resolve child picket-core, not launcher"
            );
            assert!(procstat::read_proc(target_pid).is_some());
            assert!(procstat::proc_start_age_ms(target_pid, procstat::clk_tck()).is_some());

            // Stopping via stop_child_tree must SIGTERM target_pid (not launcher), wait for the
            // recorder to flush, exit 0 cleanly, and leave zero members in the process group.
            let mut guard = ProcessGroupGuard::new(Some(launcher_pid));
            let outcome =
                stop_child_tree(&mut child, Some(target_pid), &mut guard, Duration::from_secs(10)).await;
            assert!(
                outcome.elapsed < Duration::from_secs(5),
                "took {:?}",
                outcome.elapsed
            );
            assert!(outcome.graceful, "expected graceful shutdown: {outcome:?}");
            assert!(!outcome.forced, "unexpected forced shutdown: {outcome:?}");
            assert!(
                !outcome.stranded_cleaned,
                "unexpected stranded cleanup: {outcome:?}"
            );
            assert_eq!(outcome.exit_code, Some(0));
            assert!(!procstat::pgid_alive(launcher_pid), "process group must be empty");

            let flushed = std::fs::read_to_string(&trace_out).expect("recorder trace not flushed");
            assert!(flushed.contains(&format!("started {target_pid}")), "{flushed}");
            assert!(
                flushed.contains(&format!("clean-shutdown {target_pid}")),
                "{flushed}"
            );
            assert!(flushed.contains("recorder-flushed"), "{flushed}");
        });
    }

    #[test]
    fn stop_child_tree_force_cleans_stubborn_and_stranded_process_group() {
        use std::os::unix::fs::PermissionsExt;

        let dir = exclusive_runtime_dir().unwrap();
        let stubborn = dir.0.join("stubborn.sh");
        let early_exit = dir.0.join("early-exit.sh");

        // Case 1: stubborn process tree ignoring SIGTERM must be marked forced and killed cleanly.
        std::fs::write(&stubborn, "#!/bin/sh\ntrap '' TERM\nsleep 60 &\nwait\n").unwrap();
        std::fs::set_permissions(&stubborn, std::fs::Permissions::from_mode(0o755)).unwrap();

        // Case 2: launcher exits 0 immediately after spawning a background sleeper (stranded group).
        std::fs::write(&early_exit, "#!/bin/sh\nsleep 60 &\nexit 0\n").unwrap();
        std::fs::set_permissions(&early_exit, std::fs::Permissions::from_mode(0o755)).unwrap();

        let rt = test_runtime();
        rt.block_on(async {
            let mut c1 = Command::new(&stubborn)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .process_group(0)
                .kill_on_drop(true)
                .spawn()
                .unwrap();
            let pg1 = c1.id().unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
            let mut g1 = ProcessGroupGuard::new(Some(pg1));
            let o1 = stop_child_tree(&mut c1, Some(pg1), &mut g1, Duration::from_millis(300)).await;
            assert!(o1.forced, "stubborn tree must be marked forced: {o1:?}");
            assert!(!o1.graceful, "stubborn tree must not be graceful: {o1:?}");
            assert!(!procstat::pgid_alive(pg1), "stubborn process group must be dead");

            let mut c2 = Command::new(&early_exit)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .process_group(0)
                .kill_on_drop(true)
                .spawn()
                .unwrap();
            let pg2 = c2.id().unwrap();
            tokio::time::sleep(Duration::from_millis(150)).await;
            let mut g2 = ProcessGroupGuard::new(Some(pg2));
            let o2 = stop_child_tree(&mut c2, Some(pg2), &mut g2, Duration::from_secs(2)).await;
            assert!(
                o2.stranded_cleaned,
                "stranded descendant must be detected: {o2:?}"
            );
            assert!(o2.forced, "stranded cleanup must mark forced: {o2:?}");
            assert!(!o2.graceful, "stranded cleanup must not be graceful: {o2:?}");
            assert!(!procstat::pgid_alive(pg2), "stranded process group must be dead");

            // Case 3: dropping an Instance holding a live process tree cleans up the entire group.
            let c3 = Command::new(&stubborn)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .process_group(0)
                .kill_on_drop(true)
                .spawn()
                .unwrap();
            let pg3 = c3.id().unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert!(procstat::pgid_alive(pg3));
            {
                let _inst = Instance {
                    work: dir.0.clone(),
                    core_bin: dir.0.join("missing-core"),
                    edge_bin: dir.0.join("missing-edge"),
                    core_dir: dir.0.join("core"),
                    core: Some(c3),
                    core_guard: ProcessGroupGuard::new(Some(pg3)),
                    core_target_pid: procstat::proc_start_ticks(pg3).map(|t| (pg3, t)),
                    core_started_at_ms: None,
                    api: Core::new(free_ports::<1>().unwrap()[0], free_ports::<1>().unwrap()[0], "test").unwrap(),
                    edges: Vec::new(),
                    controller: None,
                    edge_id: "edge-1".into(),
                    dns: SocketAddr::from(([127, 0, 0, 1], free_ports::<1>().unwrap()[0])),
                    upstream: Upstream::start(60).unwrap(),
                };
            }
            assert!(
                wait_pgid_gone(pg3, Duration::from_secs(2)).await,
                "Instance::drop must clean up the entire core process group"
            );

            // Case 4: cancelling stop_core mid-await must keep ProcessGroupGuard armed and kill group.
            let c4 = Command::new(&stubborn)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .process_group(0)
                .kill_on_drop(true)
                .spawn()
                .unwrap();
            let pg4 = c4.id().unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert!(procstat::pgid_alive(pg4));
            let mut inst4 = Instance {
                work: dir.0.clone(),
                core_bin: dir.0.join("missing-core"),
                edge_bin: dir.0.join("missing-edge"),
                core_dir: dir.0.join("core"),
                core: Some(c4),
                core_guard: ProcessGroupGuard::new(Some(pg4)),
                core_target_pid: procstat::proc_start_ticks(pg4).map(|t| (pg4, t)),
                core_started_at_ms: None,
                api: Core::new(free_ports::<1>().unwrap()[0], free_ports::<1>().unwrap()[0], "test").unwrap(),
                edges: Vec::new(),
                controller: None,
                edge_id: "edge-1".into(),
                dns: SocketAddr::from(([127, 0, 0, 1], free_ports::<1>().unwrap()[0])),
                upstream: Upstream::start(60).unwrap(),
            };
            tokio::select! {
                _ = inst4.stop_core(Duration::from_secs(30)) => panic!("stubborn child should not stop early"),
                _ = tokio::time::sleep(Duration::from_millis(150)) => {}
            }
            assert!(
                wait_pgid_gone(pg4, Duration::from_secs(2)).await,
                "cancelling stop_core mid-await must still clean up the entire process group"
            );
        });
    }

    #[test]
    fn out_dir_lock_and_staged_publish_rollback_preserve_previous_generation() {
        let dir = exclusive_runtime_dir().unwrap();
        let out_dir = dir.0.join("out");
        std::fs::create_dir_all(&out_dir).unwrap();

        // Write a valid summary + repeat fixture so lock contention cannot be masked by JSON errors.
        let valid_meta = Meta {
            harness: HARNESS.into(),
            harness_rev: Some("abcdef0".into()),
            generator: feedgen::GENERATOR.into(),
            label: "test".into(),
            commit: Some("a".repeat(40)),
            build: String::new(),
            core: Binary {
                path: "picket-core".into(),
                sha256: "a".repeat(64),
                version: "0.1.0".into(),
                bytes: 1000,
            },
            edge: Binary {
                path: "picket-test-edge".into(),
                sha256: "b".repeat(64),
                version: "0.1.0".into(),
                bytes: 900,
            },
            profile: profile("standard").unwrap(),
            settle_s: 30.0,
            seed: 1,
            mix: json!({"popular": 0.5}),
            inputs: Vec::new(),
            machine: procstat::machine(),
        };
        let valid_run = RunResult {
            repeat: 1,
            meta: Some(valid_meta.clone()),
            ..RunResult::default()
        };
        let valid_summary = summary_of(valid_meta, std::slice::from_ref(&valid_run));
        let old_run_json = serde_json::to_string(&valid_run).unwrap();
        let old_summary_json = serde_json::to_string_pretty(&valid_summary).unwrap();
        std::fs::write(out_dir.join("run-1.json"), &old_run_json).unwrap();
        std::fs::write(out_dir.join("summary.json"), &old_summary_json).unwrap();

        // Concurrent lock acquisition fails with lock-contention error while lock is held,
        // and summarize_dir succeeds cleanly once the lock is dropped.
        let lock = acquire_out_dir_lock(&out_dir).unwrap();
        assert!(acquire_out_dir_lock(&out_dir).is_err());
        let lock_err = summarize_dir(&out_dir).unwrap_err();
        assert!(
            format!("{lock_err:#}").contains(".run.lock"),
            "expected lock contention error, got: {lock_err:#}"
        );
        drop(lock);
        summarize_dir(&out_dir).unwrap();

        // Exclusive staging allocation never deletes or reuses an existing .staging-* directory,
        // and pending recovery backups block subsequent runs/summarization.
        let existing_stage = create_exclusive_stage_dir(&out_dir).unwrap();
        let existing_backup = existing_stage.join("backup");
        std::fs::create_dir_all(&existing_backup).unwrap();
        std::fs::write(existing_backup.join("run-1.json"), "preserved-backup").unwrap();
        let fresh_stage = create_exclusive_stage_dir(&out_dir).unwrap();
        assert_ne!(fresh_stage, existing_stage);
        assert_eq!(
            std::fs::read_to_string(existing_backup.join("run-1.json")).unwrap(),
            "preserved-backup"
        );
        let backup_err = ensure_no_pending_staging_backups(&out_dir).unwrap_err();
        assert!(format!("{backup_err:#}").contains("recovery backups"));
        assert!(summarize_dir(&out_dir).is_err());
        std::fs::remove_dir_all(&existing_stage).unwrap();
        std::fs::remove_dir_all(&fresh_stage).unwrap();

        let _lock2 = acquire_out_dir_lock(&out_dir).unwrap();
        let stage_dir = create_exclusive_stage_dir(&out_dir).unwrap();
        let prev_summary = std::fs::read_to_string(out_dir.join("summary.json")).unwrap();

        // Mid-commit failure (missing 2nd staged file) rolls back already-renamed run-1.json
        // and keeps stage_guard armed because restoration succeeded.
        std::fs::write(stage_dir.join("run-1.json"), "new-run-1").unwrap();
        let names = vec!["run-1.json".into(), "summary.json".into()];
        let mut guard1 = StageDirGuard::new(stage_dir.clone());
        assert!(publish_staged_generation(&out_dir, &stage_dir, &names, &mut guard1).is_err());
        assert!(guard1.active);
        guard1.disarm();
        assert_eq!(
            std::fs::read_to_string(out_dir.join("run-1.json")).unwrap(),
            old_run_json
        );
        assert_eq!(
            std::fs::read_to_string(out_dir.join("summary.json")).unwrap(),
            prev_summary
        );

        // Destination directory causes pre-flight rejection without altering existing files.
        std::fs::create_dir_all(out_dir.join("run-2.json")).unwrap();
        std::fs::write(stage_dir.join("run-1.json"), "new-run-1").unwrap();
        std::fs::write(stage_dir.join("run-2.json"), "new-run-2").unwrap();
        std::fs::write(stage_dir.join("summary.json"), "new-summary").unwrap();
        let names2 = vec!["run-1.json".into(), "run-2.json".into(), "summary.json".into()];
        let mut guard2 = StageDirGuard::new(stage_dir.clone());
        assert!(publish_staged_generation(&out_dir, &stage_dir, &names2, &mut guard2).is_err());
        assert!(guard2.active);
        guard2.disarm();
        assert_eq!(
            std::fs::read_to_string(out_dir.join("run-1.json")).unwrap(),
            old_run_json
        );
        assert_eq!(
            std::fs::read_to_string(out_dir.join("summary.json")).unwrap(),
            prev_summary
        );

        // Clean generation publish succeeds and replaces all files.
        std::fs::remove_dir(out_dir.join("run-2.json")).unwrap();
        let mut guard3 = StageDirGuard::new(stage_dir.clone());
        publish_staged_generation(&out_dir, &stage_dir, &names2, &mut guard3).unwrap();
        assert!(guard3.active);
        assert_eq!(
            std::fs::read_to_string(out_dir.join("run-1.json")).unwrap(),
            "new-run-1"
        );
        assert_eq!(
            std::fs::read_to_string(out_dir.join("run-2.json")).unwrap(),
            "new-run-2"
        );
        assert_eq!(
            std::fs::read_to_string(out_dir.join("summary.json")).unwrap(),
            "new-summary"
        );
    }
}
