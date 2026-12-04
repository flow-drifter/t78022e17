> **Provisional harness-v3 checkpoint — known delivery-attribution flaw.** V3 reads latest delivery status after all edges answer and can attribute an earlier answer to a later publication. Its config/apply timings and derived comparisons are not accepted v4 baseline evidence. These raw results and historical interpretations are retained unchanged in substance. The standard (5 per build) and fanout (3 per build) campaign with harness v4 is deferred under #272 until the P1 incremental-build fix #275 merges.

# Three-edge fanout refresh

Three ABBA repeats per build at `78649da` and `8f60b8a9`, with the same final
`picket-workload/3` harness as [standard](../README.md). All six runs have zero
failed changes, DNS timeouts, refusals and unexpected edge answers. Every change has
three config-publication, apply and effective-time entries.

[Full comparison](compare-78649da-8f60b8a.md) · [Baseline](78649da/summary.md) ·
[Target](8f60b8a/summary.md)

The heuristic calls 26 improvements and 11 regressions across 142 judged metrics. With
only three runs per side, complete range separation occurs by chance 10% of the time per
metric before the spread filter. The many correlated RSS entries and tiny background CPU
entries are not independent findings. These are candidates, with the qualifications below.

| metric | unit | base median [range] | target median [range] | change | band | verdict |
|---|---|---:|---:|---:|---:|---|
| import.effective_s | s | 46.5 [45.6–46.9] | 15.4 [15.2–15.4] | -66.8% | ±5% | improvement |
| churn.change.build | ms | 609 [606–665] | 111 [111–112] | -81.7% | ±10% | improvement |
| churn.change.apply_last | ms | 184 [176–195] | 174 [171–178] | -5.1% | ±10% | within noise |
| churn.change.apply_spread | ms | 47.2 [22.1–93.3] | 47.5 [24.6–89.2] | +0.6% | ±151% | within noise |
| churn.change.fanout_core_cpu | ms | 430 [420–520] | 340 [310–420] | -20.9% | ±32% | within noise |
| churn.change.fanout_core_excess | ms | 369 [342–452] | 270 [201–348] | -26.9% | ±54% | within noise |
| churn.activation.dns.p99 | µs | 3573 [2927–3598] | 3976 [2492–4284] | +11.3% | ±45% | within noise |
| churn.dns.p99 | µs | 3573 [3372–4619] | 4251 [4212–6936] | +19.0% | ±64% | within noise |
| churn.edge.rss_peak | MiB | 40.5 [40.1–45.7] | 42.3 [42.1–43.0] | +4.4% | ±14% | within noise |
| churn.edge-2.rss_peak | MiB | 26.6 [25.9–27.4] | 24.6 [24.6–24.7] | -7.4% | ±6% | improvement |
| run.core.hwm | MiB | 83.6 [83.1–83.8] | 90.7 [90.6–90.9] | +8.5% | ±5% | **regression** |
| end.edge_data | MiB | 1.40 [1.40–1.40] | 0.58 [0.58–0.58] | -58.4% | ±5% | improvement |
| saturate.dns.answered_qps | q/s | 21312 [20958–21790] | 21926 [21161–22770] | +2.9% | ±7% | within noise |

The last edge's apply, apply spread, core CPU/excess across publication, DNS p99 and
saturation throughput are all within noise. The loaded edge's churn RSS is also within
noise (40.5 → 42.3 MiB), unlike standard. Fanout uses 20k hot rules: the exact overlay
still fits the 4 MiB budget, so the standard profile's large-overlay-to-base compaction
does not apply. In the retained target imports the hot base is 91 bytes and the hot overlay
is 809,137 bytes.

## Every fanout call

### Build and ingest (10 calls)

`churn.change.build`, `churn.change.ingest`, `churn.change.lane_wait`, `churn.change.total`, `churn.core.cpu_peak_1s`, `import.core.cpu_mean`, `import.core.cpu_peak_1s`, `import.effective_s`, `import.published_s.bench-allow`, `import.published_s.bench-block`.

The same ordered-seek/private-database-batching work described in the standard report
reduces build/setup/publication time and core's brief CPU peaks. The shorter import changes
the denominator for mean CPU and leaves the fixed ten-second debounce a larger fraction of
the phase. The ingest call is 225 → 179 ms, approximately one 50 ms poll interval; it
should not be read as a precisely measured 20% improvement in the storage operation itself.
The unchanged debounce dominates total change latency (11.442 → 10.809 s).

### Core writes (2 calls)

`churn.core.write`, `import.core.write`.

These are whole-phase writes, including concurrent DNS logging and the benchmark's build
activity. Churn is shorter, and import publishes smaller artifacts. The data do not isolate
per-query I/O efficiency or the exact split between compiler and logging writes.

### Idle-edge RSS after churn (8 calls)

`churn.edge-2.rss_peak`, `churn.edge-3.rss_peak`, `drain.edge-2.rss_peak`, `drain.edge-3.rss_peak`, `run.edge-2.hwm`, `run.edge-3.hwm`, `saturate.edge-2.rss_peak`, `saturate.edge-3.rss_peak`.

Edges 2 and 3 receive probes and updates, but no generated DNS load. Their repeated
churn/saturation/drain peaks and run high-water marks describe the same two idle processes,
not eight independent memory improvements. Smaller cold pages and binary delta replay
change their retained/temporary allocations. The individual contribution of each allocation
was not isolated. The loaded edge's RSS does not show the same beyond-noise saving.

### Idle-edge churn CPU (2 calls)

`churn.edge-3.cpu_mean`, `churn.edge-3.cpu_peak_1s`.

Edge 3 uses 100 → 70 ms median total CPU during churn; its average changes from
0.002222 to 0.001618 cores. This is small activation/background work on an idle edge,
measured in 10 ms CPU ticks. Binary delta replay supplies a plausible contributor, but no
CPU profile isolated it. The peak call, 0.03 → 0.02 cores, is mathematically at its
one-third spread boundary; floating-point rounding puts it just over the strict comparison.
It is not a resolved one-third CPU efficiency finding.

### Edge writes and disk (4 calls)

`end.edge_data`, `run.edge-2.write`, `run.edge-3.write`, `run.edge.write`.

The target's page/delta representation is smaller. Total writes for each of the three
edges fall by about half, and the first edge's ending files shrink 1.40 → 0.58 MiB.
Per-phase import writes alone are noisy: the 250 ms sampling interval and phase
boundaries can shift short writes between phases; the whole-run totals provide the stronger evidence. Kernel writes include
persistence work as well as downloaded bytes.

### Core RSS (4 calls)

`churn.core.rss_peak`, `drain.core.rss_peak`, `run.core.hwm`, `saturate.core.rss_peak`.

Four calls describe a roughly 7 MiB higher core RSS floor during churn, saturation and
drain, and in the same process's high-water mark. Fanout does not restart core. This
corroborates the standard post-restart RSS increase on a smaller workload. Anonymous-RSS
peak medians in drain are 48.30 → 50.60 MiB while total peaks are 83.62 → 90.71 MiB;
the increase is not entirely anonymous memory. The larger executable/readonly footprint
is consistent with part of it, but per-mapping and allocation attribution was not collected.
This finding is reported on #165, with no product fix in this measurement PR.

### Import mean edge CPU (3 calls)

`import.edge-2.cpu_mean`, `import.edge-3.cpu_mean`, `import.edge.cpu_mean`.

Average cores increase on all three edges, but total CPU used by each import decreases:
edge 1: 100 → 50 ms, edge 2: 70 → 50 ms, edge 3: 80 → 50 ms (medians). The
phase shrinks from about 46.5 to 15.4 seconds. The heuristic's lower-is-better mean-CPU
label thus calls a denominator/rate change, not more CPU work per import. Unrounded means
are 0.002151 → 0.003333, 0.001505 → 0.003278 and 0.001720 → 0.003333 cores.

### Early idle-edge RSS (2 calls)

`import.edge-2.rss_peak`, `steady.edge-2.rss_peak`.

Edge 2 import RSS rises 20.9 → 22.6 MiB and steady RSS 21.7 → 23.0 MiB. Exact
overlays retain key bytes on this small profile rather than triggering compaction. That
adds resident overlay storage, but it does not by itself isolate every byte of this small
RSS change. Later idle-edge RSS is lower as described above. Treat these three-run calls
as early-phase candidates, not a general edge-memory regression.

### Idle-edge steady CPU (2 calls)

`steady.edge-3.cpu_mean`, `steady.edge-3.cpu_peak_1s`.

Idle edge 3 uses 0/10 ms total CPU in baseline steady phases and 20 ms in each target
steady phase. Its median average rises from 0 to 0.002051 cores and its busiest sampled
second from 0 to about 0.02 cores. These are one or two background CPU ticks on an edge
with no generated queries. The zero-base rule calls them regressions; neither a query-path
cost nor a particular background task was isolated.

## Contention and identity

The baseline has one contended window (run 3 churn, 0.60 foreign cores); the target has
three (run 1 steady/churn and run 2 churn, 0.43/0.51/0.69 cores). Their latency tails
are upper bounds. Machine, toolchain, input and build identity are retained in each
`meta-N.json`; the main report gives the common environment and reproduction commands.
The scenario exercises successful normal activations, not a forced degraded plan or revert.
