# picket-workload

Repeatable end-to-end measurements of picket-core and picket-edge (#165). It runs a release
build of both on one machine, configures them through core's UI API, feeds them synthetic lists,
puts them through a fixed scenario, and records DNS latency, throughput, CPU, memory and disk
writes per phase, plus how long a feed change takes to become active policy, stage by stage.

It treats the binaries as black boxes and drives only their command lines, core's UI API,
`/metrics` and log, and DNS on the edges' listeners. So one version of the harness can measure
any commit that keeps those interfaces, the pre-rework commit included. It is its own Cargo
workspace and never links picket's crates. CI checks that it builds, lints clean and passes its
unit tests (the `workload` job); running it is by hand.

Micro-benchmarks of the storage layer belong to `tools/storage-bench/` (#149). This harness
measures the whole system.

## Running it

```sh
cd tools/workload
cargo build --release --locked
B=target/release/picket-workload    # or $CARGO_TARGET_DIR/release/picket-workload

# One build, 3 runs, standard profile (about 3–4 minutes per run on 4 CPUs):
$B run --core-bin path/to/picket-core --edge-bin path/to/picket-edge \
       --out results/mybuild --label mybuild [--commit SHA] [--build "how it was built"]

# Two results directories side by side:
$B compare results/base results/new [--out compare.md]

# Rebuild summary.json and summary.md from a directory's run-N.json files:
$B summarize results/mybuild
```

Profiles (`--profile`):

- `standard` (default): the baseline profile.
- `quick`: every phase on smaller inputs in about a minute and a half. A smoke test, not a
  baseline.
- `fanout`: `quick` with three edges on one core (below).
- `tls`: `quick` with a DoT and DoH phase (below).

`--keep-work` keeps each run's data directories and the core and edge logs.

To compare commits, `baseline.sh` exports each commit with `git archive` into a scratch
directory and builds it there with its own target directory, which it deletes once the binaries
are copied out. It then runs the builds alternately in ABBA order (A B, B A, A B, …), so a slow
drift in the machine's load falls on every build alike and neither always runs first. It ends by
writing a comparison of each build against the first:

```sh
tools/workload/baseline.sh --repeat 3 4b93300 HEAD
tools/workload/baseline.sh --bins DIR ...   # reuse DIR/<short>/picket-{core,edge}
```

The script honours `CARGO_BUILD_JOBS` and `RUSTFLAGS` from the environment and records them with
the results.

## What a run does

Each run starts from empty data directories. It runs `picket-core init`, registers the edges
with `edges add`, starts core, configures it, then starts the edges:

- a local UDP upstream that answers every query at once (TTL 300);
- three manual feeds: `bench-hot`, an adblock list in the hot tier; `bench-cold`, a plain list in
  the cold tier; and `bench-allow`, an adblock allow list;
- a block bundle and an allow bundle over them, attached to the default profile;
- one DNS listener on 127.0.0.1 per edge.

The phases (`src/scenario.rs`):

0. **control**: before core starts, the same open-loop generator, at the same rate and from the
   same sockets, against a responder inside the harness that answers at once. Its latency is
   the harness's own floor: what the generator, its receivers and the loopback add with no edge
   in the path (`control.dns.*`, info).
1. **import**: the three feeds' files are saved at once (the large first import). The run times
   each feed's ingest, each bundle's publication, and the moment the edge answers a probe by the
   new policy (`import.effective_s`).
2. **warmup** (not reported), then **steady**: an open-loop query mix at the profile's rate from
   `clients` loopback sources (127.0.0.2, …).
3. **tls** (`tls` profile): DoT and DoH listeners are added to the edge with `tls: {"managed":
   "dns.home.arpa"}`. The edge asks core's LAN CA to sign its certificate and opens them. Then
   the UDP load runs beside `tls_clients` DoT and as many DoH clients, each from its own
   loopback address (127.0.1.x). Each transport carries `tls_rate_qps` queries a second, one at
   a time per connection, and every connection reconnects after `tls_reconnect_every` queries,
   so handshakes and admission are part of the mix. Figures: `tls.{dot,doh}.*` with
   `connect_p50`/`connect_p99` (DoT: TCP connect and handshake; DoH: a new client's first
   exchange) and `connect_errors`, and `tls.dns.*` for the UDP load beside them. The harness
   accepts the LAN CA's certificate without checking its chain (it still checks the handshake's
   signatures): only core's own downloads are restricted to the Mozilla roots.
4. **churn**: the same load while the hot feed changes several times, one change after another,
   each adding and removing `churn_rules` names. Each change is split into stages. From the
   debounce on they are core's own timestamps: the build's request (`built_at` less the build's
   `duration_ms`, which runs from the request), the end of the build's setup and its commit
   (core's log lines `bundle build started` and `bundle built`; core runs with
   `NO_COLOR=1`, `RUST_LOG=info`), the commit's start (`built_at`) and the edge's delivery object
   (`manifest_published_at` in `GET edges/{id}/status`, or `config_published_at` on older builds). Ingest and the edge's answer are polled,
   every 50 and 20 ms. Version 4 reads each unanswered edge's publication identity and time
   before its DNS probes, retaining the first observation after the build. It attributes that
   observation only when core logged exactly one delivery publication between commit and that
   edge's answer, before the observation; legacy config ids must also match. A replacement
   after an earlier edge answered cannot retime that edge. Missing, ambiguous or out-of-order
   evidence leaves `config` and `apply` unavailable, never negative. Each change retains the
   observations, publication log events and any unavailable reason in `edge_delivery`.

   | stage | from → to |
   |---|---|
   | `save` | the save request (upload and parse into staging) |
   | `ingest` | save answered → the feed's run stored and the feed idle |
   | `debounce` | run stored → the bundle's build requested: the feed→bundle debounce (10 s by design) |
   | `lane_wait` | requested → the build set up: the heavy-lane wait and the build's first step (reading the definition, the feeds' runs and the previous head) |
   | `build` | set up → its commit began |
   | `commit` | commit began → committed: the write transaction and what runs right after it |
   | `config` | committed → the edge's delivery object published: the publisher's 300 ms debounce (by design), the render and its store |
   | `apply` | delivery object published → the edge answers by it: its fetch, verify and activation |
   | `total` | save started → the (last) edge answers by it |

   DNS latency is also reported for each activation window (the commit to one second after the
   last edge applied the change): `churn.activation.dns.*`.
5. **restart**: the same load while core stops and starts again. The edge keeps answering and
   spools its logs. The run times core's stop, its start up to `/healthz`, and the edge's return
   online. (Not in `fanout` and `tls`.)
6. **saturate**: closed-loop load with `saturate_concurrency` queries always outstanding. Its
   `answered_qps` is the throughput ceiling of the whole machine (see below).
7. **drain**: no load. It waits until core has ingested no new log record for `drain_quiet_s`
   and has received the edge's first heartbeat after the load. The edge's own counts, such as
   records dropped from its 10,000-record buffer, reach core only in heartbeats (every 30 s).

**Fan-out** (`fanout` profile): three edges, `edge`, `edge-2` and `edge-3`, each registered with
its own key and data directory and serving its own listener. The loads go to `edge`; every
change is probed on all three. Per change the run records each edge's `config` and `apply` and
when it answered, and core's CPU from the commit to the last edge answering. Figures:
`churn.change.apply_last` (the slowest edge's apply), `config_last`, `apply_spread` (first edge
answering → last), `fanout_core_cpu` (core's CPU over that span, between the 250 ms samples that
bracket it) and `fanout_core_excess` (the part above core's steady-phase rate over the same span:
what the extra edges cost it), plus each edge's resources (`<phase>.edge-2.*`).

The load generators run on plain threads, not on the async runtime the harness's API polling
uses: the sender sleeps to each query's scheduled time and each client socket has a blocking
receiver thread, so a reply is stamped as soon as `recv` returns it. The local upstream and the
control's responder answer on threads of their own too. A sampler on its own thread
reads `/proc` every 250 ms. For core, the edges and the harness it records CPU time, RSS, the
kernel's high-water mark and storage I/O, summed per pid so core's restart doesn't reset them.
For the whole machine it records busy time, from which it derives *foreign CPU*: what other
processes used. The figures are reported per phase, and each run also keeps a one-second
timeline. The DoT and DoH clients do run on the async runtime (their `send_lag_p99` shows how
late they were).

### Figures

Every figure is one number per run, named `phase.thing`:

- `<phase>.dns.{p50,p90,p99,p999,max}` (µs), `answered_qps`, `timeouts`, `refused`,
  `unexpected`, and `send_lag_p99`, the harness's own lateness against its schedule. Latency is
  measured from the moment a query reaches the socket, not from its scheduled time, so harness
  lag isn't counted as edge latency. A query unanswered after 2 s is a timeout and counts in the
  percentiles as 2 s: an edge that drops queries gets slower percentiles, not better ones.
- `control.dns.*` (info): the harness's floor, for reading the others.
- `<phase>.{core,edge,edge-2,…}.{cpu_mean,cpu_peak_1s,rss_peak,write}`.
- `<phase>.foreign_cpu` (info): cores other processes used.
- `run.{core,edge}.hwm` is the kernel's high-water mark at the end of the run. Core restarts in
  the restart phase, so its `hwm` covers only the time after that. The phases' `rss_peak` covers
  the whole run. `run.core.write` and the restart phase's figures sum both core processes.
- `import.*`, `churn.change.*` (the median over a run's changes), `restart.*`, `tls.*`.
- `drain.secs`, `drain.edge_logs_dropped`, `drain.logged_ratio` (log records core stored ÷
  queries answered).
- `end.core_data`, `end.edge_data`: data directory sizes at the end.

`run-N.json` holds everything behind them: per-kind latency (hot block, cold block, exception,
popular, miss), outcome counts, unexpected answers, every change's stages per edge, selected
`/metrics` series, data directory sizes per file, the timeline and any errors.

## Identity and reproducibility

A summary records everything needed to rerun it or to tell two runs apart:

- **Build**: each binary's file name, SHA-256, size and `--version`; the commit, and the build
  command with toolchain and `RUSTFLAGS` when given. Where the binary was built isn't recorded:
  the hash identifies it.
- **Harness**: its version (`HARNESS`, bumped whenever a scenario or a figure changes; now
  `picket-workload/5`) and its commit.
- **Inputs**: the generator version, the seed, and each feed's rule count, size and SHA-256. The
  inputs are deterministic (splitmix64 from the seed), so the same seed and generator version give
  identical bytes. A changed generator shows up as different hashes, never as a performance
  change.
- **Configuration**: the whole profile (list sizes, rates, clients, durations, concurrency,
  edges, the TLS mix) and the query mix.
- **Machine**: CPU model and count, memory, kernel, cgroup `cpu.max` and `memory.max`, and the
  load average at each phase's start and end.

`compare` warns when the two summaries used different harness versions, profiles or inputs.

Version 3 configures bundles with the `purpose` or historical `action` field and profiles with
`upstream_group` or historical `upstream`, selected from entities read from the measured binary.
This keeps both the current binaries and `78649da` on the same local upstream with the intended
allow/block bundles. It also uses the supported 100,000 q/s client admission cap; REFUSED
answers remain a reported outcome if that cap ever binds. The load profiles, inputs and metric
names are unchanged. The `config`/`apply` boundary follows manifest publication on current builds
and config publication on older ones: both carry the target bundle heads, but a current
bundle-head-only update can leave the config unchanged. Existing version-2 baselines remain
historical records. Version 4 adds publication attribution before each edge's answer and
records its evidence; a latest-status read after all edges answered could select a replacement
publication. Use fresh version-4 runs on both sides for comparisons across these changes.

## Noise and regressions

A summary keeps each figure's median, minimum, maximum and spread (`(max − min) / median`) over
the runs. `compare` calls a difference a regression or an improvement only when all of these
hold:

- each side has at least 3 runs of the figure (with fewer it says "too few runs");
- the medians differ by more than the noise band, which is the larger of 5% and the two spreads
  (from a base of zero there is no relative band: a non-zero value counts when the ranges
  separate, so a timeout or an unexpected answer where there were none is a regression);
- the two ranges don't overlap.

Anything else is "within noise". One disturbed run among three widens the spread rather than
moving the median, so contention makes the comparison more cautious (fewer calls) and never
creates a regression that isn't there.

What that rule can see is limited, and the reports say so:

- Each summary's table has a **detectable** column: the smallest change the rule could call
  against a build as noisy as this one (its band, at least its spread). A figure whose spread
  is 60% can't show a 20% regression, whatever the medians say.
- Two sets of runs of one build separate completely by chance with probability 2 / C(a+b, a):
  10% per figure for 3 runs against 3, under 1% for 5 against 5. `compare` prints the rate and
  what it implies over all the figures compared. The band filters most of these splits, but a
  lone call at 3 runs is a candidate to rerun with `--repeat 5`, not a finding.
- Latency figures matter more than resource figures, and the tail (p99.9, max) is the least
  stable.

A phase is flagged **contended** when other processes averaged more than 0.25 cores during it.
`summary.md` and `compare` list such phases. Treat their figures as upper bounds.

## Boundaries: what this does not measure

These choices keep runs self-contained and short. Each one leaves something out:

- **Upstream delay.** The local upstream answers at once, so a `miss` measures the edge's
  forwarding cost, not an internet round trip.
- **Network.** Everything uses loopback.
- **Admission limits.** The edges' `limits.client_qps` is raised to 100,000 so saturate
  measures answers rather than REFUSED replies. The steady mix (about 31 q/s per client in the
  standard profile) stays far below the default limit of 100. The TLS listeners keep their
  default `max_connections` (512), far above the 16 connections of the `tls` profile.
- **Debounces.** The 10 s feed→bundle debounce and the publisher's 300 ms debounce are policy,
  not cost. They are stages of their own (`debounce`, inside `config`) and part of `total`.
- **Alerts.** Both block feeds are in category `privacy`. A `security` feed's blocks raise
  alerts, and at these rates alerts would be most of core's work.
- **Clock.** Both processes run with `PICKET_CLOCK_SYNCED=1`, because the machine may run no
  time service.

Skipped here, each for a reason outside this harness:

- **ARM runners**: needs arm64 hardware; this machine and CI's x86_64 job have none to run a
  baseline on.
- **The download stage**: core downloads feeds only over HTTPS with the Mozilla roots, so a
  local feed server would need a publicly trusted certificate; the `save` stage stands in for
  download and parse.
- **The firewall path**: the profile's `firewall.add_entries` is off and no helper runs; the
  helper and its reply-side costs are #156's.
- **Learned scheduling against polling**: depends on the feed-scheduling stream's learner
  being in place to compare against.
- **Browser-list pruning**: depends on the browser-list stream's pruning work landing first.

## Machine limits

The committed runs used one Codex Cloud machine with Linux 6.18.57, four effective x86_64 CPUs
(Intel Xeon Platinum 8573C) and 18,007 MiB RAM. Its cgroup v2 limits were
`cpu.max = 400000 100000` and `memory.max = 17179869184` (16 GiB).

- Core, the edge and the load generator shared the same 4 CPUs. Saturation
  throughput measures their combined ceiling on this machine. The harness CPU is in `run-N.json`
  under `harness`.
- Control measures the generator's latency floor. Use its p99 alongside steady p99 from the same
  run. Scheduling and CPU contention affect the tail first.
- The standard profile uses a 1,000 q/s open loop, 150k hot rules, 300k cold names and 15 seconds of
  saturation. Compare absolute times and saturation figures within a machine.
- Under saturation the edge's 10,000-record log buffer can fill. `drain.edge_logs_dropped` and
  `drain.logged_ratio` record the resulting drops and logged fraction.

## Committed baselines

- [`4b93300` results](results/4b93300/) for the commit before the rework.
- [`8559ef0` results](results/8559ef0/) for the rework's base.
- [`78649da` results](results/78649da/) for the commit named in issue #203.

Each directory contains five standard-profile repeats with zero contended phases, measured on
the same machine. The harness was `picket-workload/2` at `005bad1`. Every build
used rustc 1.100.0 with an empty `RUSTFLAGS`. The harness signed in using the UI API supported
by each build and sent feeds through that build's manual file endpoint.

The phase-boundary one-minute load averages across the retained runs ranged from 0.64 to 5.88.
The highest phase-average foreign CPU rounded to 0.250 cores and met the 0.25-core limit.

The initial batch ran `4b93300 → 8559ef0 → 78649da` in odd rounds and reversed the order in even
rounds. Flagged repeats were rerun on the same machine with the same binaries and inputs.
The accepted repeats started in the following order.

```text
8559ef0  4b93300  8559ef0  8559ef0  4b93300
4b93300  8559ef0  78649da  78649da  4b93300
78649da  78649da  4b93300  78649da  8559ef0
```

- Every judged metric for `4b93300` → `8559ef0` stayed within noise.
  [Comparison](results/compare-4b93300-8559ef0.md)
- `8559ef0` → `78649da` had 10 regressions and 14 improvements beyond noise.
  [Comparison](results/compare-8559ef0-78649da.md)
- In the move from `8559ef0` to `78649da`, effective import took 53.2 → 259 s,
  incremental build took 296 → 3,140 ms, and ingest took 3,091 → 1,292 ms.
  Core wrote 3,595 → 2,102 MiB and ended at 454 → 179 MiB on disk.
  [Runner comparison](results/compare-codex-cloud-github-actions.md)

To refresh the baselines, run `baseline.sh --repeat 5 4b93300 8559ef0 78649da` on a quiet
machine and rerun any contended repeats. Use `picket-workload compare` for each adjacent pair.

### Bundle publication after the feed-store rework (#210)

Five quiet standard runs per build on a four-CPU AMD EPYC 9V45 runner measured effective
import at 130.2 s on `78649da` and 31.6 s on `90a9a83`. Median churn build time fell from
1,437 ms to 355 ms. Core wrote 137 and 136 MiB respectively during import.
[Comparison](results/publication-210/compare-78649da-90a9a83.md) ·
[Baseline runs](results/publication-210/78649da/) · [Fixed runs](results/publication-210/90a9a83/)

### Provisional rework checkpoint and deferred campaign (#272)

The recorded five standard and three fanout repeats per build at `78649da` and `8f60b8a9`
used harness version 3. They are retained as a **provisional checkpoint**, with a known
publication-attribution flaw: reading latest delivery status after all edges answered can
associate an earlier answer with a later publication. The config/apply timings and derived
comparisons are not accepted harness-v4 baseline evidence. The checkpoint reports and raw
JSON retain their actual v3 identity; their numerical conclusions remain provisional.

Harness `picket-workload/4` fixes that attribution, records evidence, rejects ambiguous or
negative intervals, and leaves aggregate slowest-edge timing unavailable if an edge lacks
attribution. It passed 27 unit tests, Clippy with warnings denied, a release build, baseline
and current quick smokes, and a current three-edge fanout smoke with attribution/DNS audits.

At the user's direction, the v4 workload campaign was stopped and deferred until the P1
incremental-build fix #275 merges,
because that fix will change build and churn times. **#272 remains open** for fresh standard
(5 per build) and fanout (3 per build) runs with harness v4 after that fix lands. PR #274
contains the harness changes, limited storage campaign and provisional v3 checkpoint; it
does not complete that deferred workload campaign.

[Provisional reports and limitations](results/8f60b8a/README.md) ·
[Provisional standard comparison](results/8f60b8a/compare-78649da-8f60b8a.md) ·
[Provisional fanout comparison](results/8f60b8a/fanout/compare-78649da-8f60b8a.md)

### Post-restart core memory (#158)

A one-off hosted campaign ran five standard and three fanout repeats per build, in ABBA
order, on one GitHub-hosted `ubuntu-26.04` runner (4 × AMD EPYC 7763, 16 GiB, no cgroup
limits), with a 30 s settled window after drain. From `e56249f` to `a31d8d9` the restarted
core's `VmHWM` rose from 93.0 [92.6–94.6] to 118.2 [116.8–120.6] MiB (+27%), and its settled
RSS rose by the same amount. RSS stays at the high-water mark through the window, so the
increase persists. Of the +25.2 MiB of settled RSS, +21.0 MiB is anonymous (`anon_rw` +12.8,
heap +9.9) and +3.6 MiB is `picket-core` text. The fanout profile, which doesn't restart core,
rose by 7.3 MiB. Heaptrack shows the restarted core's heap steady at about 51 MiB through the
window, but its allocation sites are hashed and only `a31d8d9` was profiled, so it doesn't
name the code that holds the extra memory.
[Report](results/core-memory-158/report.md) ·
[Standard comparison](results/core-memory-158/standard/compare-e56249f-a31d8d9.md) ·
[Fanout comparison](results/core-memory-158/fanout/compare-e56249f-a31d8d9.md)

The campaign's harness (`measure-core-memory-158.yml`, `measure-core-memory-158.sh`,
`summarize-core-memory-158.py` and its tests) and its raw per-run, summary and Heaptrack output
were removed once the investigation finished. They remain in git history at
`74b420c6b8c44ae9017258711388487a8d8868bc` (#360).

## Budgets

The budgets come from the five quiet `8559ef0` repeats. A build meets a budget when its median
over five standard-profile repeats on the same machine stays within it.

- Lower-is-better budgets multiply the base's worst run by one plus its noise band and round
  up to two significant figures.
- Higher-is-better budgets multiply the base's worst run by one minus its noise band and round
  down to two significant figures.
- The band is the larger of 5% and the base's relative spread. A zero base gives a zero budget.
- Timer budgets keep the policy limits for the 10 s feed-to-bundle debounce and 300 ms publisher
  debounce.

All budgets are firm. The table gives the base median and observed range.

| figure | 8559ef0 median [range] | budget | status |
|---|---:|---:|---|
| `steady.dns.{timeouts,unexpected,refused}` | 0 | 0 | firm |
| `churn.dns.timeouts`, `restart.dns.timeouts` | 0 | 0 | firm |
| `churn.change.failed` | 0 | 0 | firm |
| `steady.dns.p50` | 241 µs [215–266] | ≤ 330 µs | firm |
| `steady.dns.p99` | 4.14 ms [3.41–6.24] | ≤ 11 ms | firm |
| `churn.activation.dns.p99` | 3.8 ms [3.36–5.44] | ≤ 8.5 ms | firm |
| `restart.dns.p99` | 4.92 ms [3.71–76.8] | ≤ 1,300 ms | firm |
| `saturate.dns.answered_qps` | 23,483 q/s [19,881–24,483] | ≥ 15,000 q/s | firm |
| `saturate.dns.p99` | 11.9 ms [11.2–14.7] | ≤ 19 ms | firm |
| `churn.change.total` | 14.2 s [13.8–14.5] | ≤ 16 s | firm |
| `churn.change.ingest` | 3,091 ms [2,806–3,225] | ≤ 3,700 ms | firm |
| `churn.change.build` | 296 ms [254–512] | ≤ 960 ms | firm |
| `churn.change.commit` | 110 ms [108–116] | ≤ 130 ms | firm |
| `churn.change.apply` | 264 ms [205–314] | ≤ 450 ms | firm |
| `churn.change.debounce` | 9,972 ms [9,950–9,976] | ≤ 11,000 ms | firm (policy, 10 s) |
| `churn.change.config` | 304 ms [303–305] | ≤ 330 ms | firm (policy, 300 ms) |
| `import.effective_s` | 53.2 s [51.8–54.5] | ≤ 58 s | firm |
| `restart.core_start` | 140 ms [96.3–186] | ≤ 310 ms | firm |
| `restart.edge_online` | 176 ms [131–242] | ≤ 400 ms | firm |
| `steady.core.cpu_mean` | 0.288 cores [0.267–0.342] | ≤ 0.44 cores | firm |
| `steady.edge.cpu_mean` | 0.193 cores [0.181–0.217] | ≤ 0.26 cores | firm |
| `churn.core.cpu_peak_1s` | 1.3 cores [1.26–1.6] | ≤ 2.1 cores | firm |
| `churn.core.rss_peak` | 186 MiB [184–201] | ≤ 220 MiB | firm |
| `run.edge.hwm` | 131 MiB [123–141] | ≤ 170 MiB | firm |
| `run.core.write` | 3,595 MiB [3,553–3,632] | ≤ 3,900 MiB | firm |
| `end.core_data` | 454 MiB [454–456] | ≤ 480 MiB | firm |

The restart p99 budget reflects one high base reading (76.8 ms) and a 1,484% spread.

No budgets are set for these measures.

- The tails past p99 (`p999`, `max`). Several base spreads exceed 100%.
- `lane_wait` had a 1.35 ms base median and a 156% spread.
- `save` mostly reflects the harness's HTTP round trip.
- The `fanout` and `tls` profiles each have one smoke run. They need three runs per
  build before a budget means anything.
