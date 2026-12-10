# Workload baselines

End-to-end comparisons of core and edge builds made with
[`tools/workload`](../../tools/workload/README.md), whose README defines the figures, the noise rule
and the budgets taken from the `8559ef0` runs. The memory campaign for #158 has
[its own report](core-memory-158.md).

**Raw data.** Every run, summary and full comparison is in git history at
`15fde24e4ca3fa240399a6d4ca4b426e0e4cbd16`, under `tools/workload/results/`.

Values are medians. Compare the percentages across machines, not the absolute figures. The measured
commits predate this repository, so a new comparison must build both of its sides.

| comparison | harness | runs a side | outcome |
|---|---|---:|---|
| `4b93300` → `8559ef0` | v2 | 5, on two machines | All 111 judged metrics within noise on both. |
| `8559ef0` → `78649da` | v2 | 5, on two machines | Feed-store rework: 10 regressions and 14 improvements on Codex Cloud. Import and incremental build much slower; ingest, memory and disk better. |
| `78649da` → `90a9a83` | v2 | 5 | Publication fix: 8 improvements and 1 regression. Import 76% shorter. |
| `78649da` → `8f60b8a` | v3 | 5 `standard`, 3 `fanout` | Activation rework. **Provisional**, see below. |

## Before the rework: `4b93300` → `8559ef0` → `78649da`

Both machines ran the `standard` profile with harness `005bad1` and the same inputs, rustc 1.100.0
and no `RUSTFLAGS`. No retained run had a contended phase.

| Runner | CPU | RAM | Kernel | One-minute load range | Maximum phase-average foreign CPU |
|---|---|---:|---|---:|---:|
| Codex Cloud | 4 effective x86_64 CPUs, Intel Xeon Platinum 8573C | 18,007 MiB, 16 GiB cgroup limit | 6.18.57 | 0.64–5.88 | 0.250 cores (rounded) |
| GitHub Actions | 4 x86_64 CPUs, Intel Xeon 6975P-C | 15,701 MiB | 7.0.0-1018-aws | 0.48–5.03 | 0.173 cores |

The machines agreed on 106 of 111 verdicts for `8559ef0` → `78649da`; the other five were a call on
one machine and within noise on the other.

| Metric | Codex Cloud | GitHub Actions |
|---|---:|---:|
| `import.effective_s` | 53.2 → 259 s (+386.3%) | 38.4 → 167 s (+334.3%) |
| `churn.change.build` | 296 → 3,140 ms (+961.3%) | 166 → 1,857 ms (+1022.0%) |
| `churn.change.ingest` | 3,091 → 1,292 ms (-58.2%) | 1,857 → 808 ms (-56.5%) |
| `churn.change.commit` | 110 → 13.4 ms (-87.8%) | 52.3 → 7.97 ms (-84.8%) |
| `churn.change.total` | 14,214 → 16,028 ms (+12.8%) | 12,537 → 13,836 ms (+10.4%) |
| `churn.core.rss_peak` | 186 → 136 MiB (-26.8%) | 191 → 142 MiB (-25.8%) |
| `run.core.write` | 3,595 → 2,102 MiB (-41.5%) | 4,334 → 2,603 MiB (-39.9%) |
| `end.core_data` | 454 → 179 MiB (-60.6%) | 492 → 205 MiB (-58.3%) |
| `steady.core.cpu_mean` | 0.288 → 0.339 cores (+17.7%) | 0.169 → 0.218 cores (+28.7%) |
| `steady.dns.p99` | 4,136 → 4,039 µs (-2.3%) | 327 → 321 µs (-1.8%) |
| `saturate.dns.answered_qps` | 23,483 → 22,251 q/s (-5.2%) | 47,897 → 46,516 q/s (-2.9%) |

Steady DNS p99 and saturation throughput stayed within noise on both. `78649da` broke these budgets,
each worked out from its own machine's `8559ef0` runs:

| Runner | Metric | Base median (spread) | Rework median (spread) | Limit |
|---|---|---:|---:|---:|
| Codex Cloud | `churn.change.total` | 14.214 s (5.4%) | 16.028 s (5.2%) | ≤ 16 s |
| Codex Cloud | `churn.change.build` | 296 ms (87.4%) | 3,140 ms (22.1%) | ≤ 960 ms |
| Codex Cloud | `import.effective_s` | 53.2 s (5.0%) | 259 s (9.6%) | ≤ 58 s |
| GitHub Actions | `churn.change.build` | 166 ms (2.3%) | 1,857 ms (5.3%) | ≤ 180 ms |
| GitHub Actions | `import.effective_s` | 38.4 s (2.0%) | 167 s (1.1%) | ≤ 41 s |
| GitHub Actions | `steady.core.cpu_mean` | 0.169 cores (2.6%) | 0.218 cores (5.5%) | ≤ 0.18 cores |

## Bundle publication: `78649da` → `90a9a83`

Five quiet `standard` runs a build on a four-CPU AMD EPYC 9V45 runner. Ordered feed seeks and batched
work on the private build database replaced repeated seeks and small transactions.

| metric | `78649da` median [range] | `90a9a83` median [range] | change |
|---|---:|---:|---:|
| `import.effective_s` | 130 s [130–139] | 31.6 s [31.2–33.0] | -75.7% |
| `churn.change.build` | 1,437 ms [1,400–1,596] | 355 ms [312–391] | -75.3% |
| `churn.change.total` | 13,506 ms [13,475–13,659] | 12,032 ms [11,945–12,145] | -10.9% |
| `churn.core.cpu_mean` | 0.42 cores [0.40–0.44] | 0.36 cores [0.34–0.37] | -15.2% |
| `churn.core.write` | 547 MiB [539–555] | 501 MiB [497–507] | -8.4% |

The one regression is the edge's mean CPU during the import, 0.00 → 0.01 cores, over a phase a
quarter as long.

## Activation rework: `78649da` → `8f60b8a` (provisional)

**Don't use the `config` and `apply` timings, or anything derived from them, as a baseline.** Harness
v3 read the latest delivery status after every edge had answered, so it could credit an earlier
answer to a later publication. Version 4 fixed that. The v4 rerun was dropped when #27 closed,
because later changes to core meant it could no longer isolate the rework.

Product commit `8f60b8a9`, ABBA order, Intel Xeon Platinum 8573C with a four-core quota and a 16 GiB
limit, Linux 6.18.64.

### `standard`, five runs a build

19 improvements and 3 regressions across 111 judged metrics. The three regressions are one finding:
about 6 MiB more memory in core after its restart. #158 looked into core's memory after a restart.

| metric | unit | 78649da median [range] | 8f60b8a median [range] | change | noise band | verdict |
|---|---|---:|---:|---:|---:|---|
| import.effective_s | s | 257 [253–262] | 44.6 [43.9–46.1] | -82.6% | ±5% | improvement |
| churn.change.build | ms | 3111 [2932–3720] | 663 [583–808] | -78.7% | ±34% | improvement |
| churn.change.apply | ms | 255 [240–297] | 163 [159–176] | -36.0% | ±22% | improvement |
| churn.change.total | ms | 16129 [15886–16524] | 12759 [12620–12974] | -20.9% | ±5% | improvement |
| churn.activation.dns.p99 | µs | 4222 [4011–12340] | 4088 [3129–6386] | -3.2% | ±197% | within noise |
| churn.dns.p99 | µs | 5580 [4278–39870] | 4989 [4545–8216] | -10.6% | ±638% | within noise |
| steady.dns.p99 | µs | 4933 [4170–31165] | 5452 [3949–18280] | +10.5% | ±547% | within noise |
| churn.edge.rss_peak | MiB | 97.3 [92.0–108] | 64.3 [60.9–67.0] | -33.9% | ±17% | improvement |
| run.edge.hwm | MiB | 131 [115–148] | 98.9 [94.2–109] | -24.6% | ±26% | within noise |
| saturate.dns.answered_qps | q/s | 21173 [19673–22084] | 20029 [18247–20843] | -5.4% | ±13% | within noise |
| run.core.hwm | MiB | 82.0 [81.8–82.9] | 88.1 [85.4–90.8] | +7.4% | ±6% | **regression** |
| end.core_data | MiB | 176 [172–178] | 161 [155–168] | -8.4% | ±8% | improvement |
| end.edge_data | MiB | 12.7 [12.7–12.7] | 4.71 [4.71–4.71] | -63.0% | ±5% | improvement |

### `fanout`, three runs a build

26 improvements and 11 regressions across 142 judged metrics. With three runs a side, 10% of metrics
separate by chance before the spread filter, so a lone call is only a candidate.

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
