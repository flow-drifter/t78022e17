> **Provisional harness-v3 checkpoint — known delivery-attribution flaw.** V3 reads latest delivery status after all edges answer and can attribute an earlier answer to a later publication. Its config/apply timings and derived comparisons are not accepted v4 baseline evidence. These raw results and historical interpretations are retained unchanged in substance. The standard (5 per build) and fanout (3 per build) campaign with harness v4 is deferred under #272 until the P1 incremental-build fix #275 merges.

# Workload baseline: 78649da

- harness: picket-workload/3 (rev da563269), inputs picket-workload-feedgen/1 seed 1, profile `fanout`, 3 run(s)
- build: commit 78649da7a97e74add12aecbd1756d6248168e981; cargo build --release --locked; rustc 1.100.0 (0ef1bc386 2026-11-09); RUSTFLAGS=-C link-arg=-fuse-ld=lld
- picket-core: `picket-core 0.1.0` sha256 26ed0d4d81a3b931
- picket-edge: `picket-edge 0.1.0` sha256 0db45432aaf67aa7
- machine: 4 × INTEL(R) XEON(R) PLATINUM 8573C (x86_64), 18007 MiB RAM, kernel 6.18.64, cgroup cpu.max 400000 100000, memory.max 17179869184
- inputs:
  - bench-hot (adblock, 20000 rules, 357356 bytes) sha256 1086c937c9ea75194701978548e05dfa0eb7831a806c93af488d456d0409e2b3
  - bench-cold (plain, 40000 rules, 608369 bytes) sha256 34c7be4fc3f4d2e9d8933d0d6f59492b24ecfdd5d8cec85469fd6131e814c9ed
  - bench-allow (adblock, 500 rules, 10025 bytes) sha256 3730959f61d4eaf46f54291153f3b83ce2395b5e38c55f1e45264b82098b9fe8
- load average (1 min) at each phase's start → end:
  - run-1: control 2.59→2.38 (foreign 0.05); import 2.38→1.70 (foreign 0.04); steady 1.57→1.33 (foreign 0.01); churn 1.33→0.83 (foreign 0.04); saturate 0.83→1.49 (foreign 0.06); drain 1.49→1.45 (foreign 0.05)
  - run-2: control 1.68→1.55 (foreign 0.03); import 1.55→1.17 (foreign 0.03); steady 1.08→0.91 (foreign 0.00); churn 0.91→0.69 (foreign 0.03); saturate 0.69→1.68 (foreign 0.04); drain 1.68→1.57 (foreign 0.04)
  - run-3: control 1.57→1.45 (foreign 0.13); import 1.57→1.18 (foreign 0.04); steady 1.09→0.92 (foreign 0.00); churn 0.92→1.24 (foreign 0.60); saturate 1.24→2.34 (foreign 0.03); drain 2.34→2.13 (foreign 0.06)

**Contended:** 1 phase window(s) ran with other processes using more than 0.25 cores on average: run-3/churn (0.60 cores). Treat their figures as upper bounds and prefer a rerun on a quiet machine.

| metric | unit | median | min | max | spread | detectable |
|---|---|---:|---:|---:|---:|---:|
| churn.activation.dns.p99 | µs | 3573 | 2927 | 3598 | 19% | ±19% |
| churn.change.apply | ms | 174 | 87.5 | 194 | 61% | ±61% |
| churn.change.apply_last | ms | 184 | 176 | 195 | 10% | ±10% |
| churn.change.apply_spread | ms | 47.2 | 22.1 | 93.3 | 151% | ±151% |
| churn.change.build | ms | 609 | 606 | 665 | 10% | ±10% |
| churn.change.commit | ms | 9.97 | 9.82 | 11.2 | 13% | ±13% |
| churn.change.config | ms | 305 | 304 | 305 | 0% | ±5% |
| churn.change.config_last | ms | 305 | 304 | 305 | 0% | ±5% |
| churn.change.debounce | ms | 9957 | 9946 | 9964 | 0% | ±5% |
| churn.change.failed | changes | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| churn.change.fanout_core_cpu | ms | 430 | 420 | 520 | 23% | ±23% |
| churn.change.fanout_core_excess | ms | 369 | 342 | 452 | 30% | ±30% |
| churn.change.ingest | ms | 225 | 222 | 229 | 3% | ±5% |
| churn.change.lane_wait | ms | 109 | 103 | 122 | 17% | ±17% |
| churn.change.save | ms | 40.5 | 37.5 | 42.9 | 13% | ±13% |
| churn.change.total | ms | 11442 | 11429 | 11616 | 2% | ±5% |
| churn.core.cpu_mean | cores | 0.28 | 0.26 | 0.29 | 12% | ±12% |
| churn.core.cpu_peak_1s | cores | 1.06 | 1.00 | 1.17 | 16% | ±16% |
| churn.core.rss_peak | MiB | 81.0 | 80.6 | 81.4 | 1% | ±5% |
| churn.core.write | MiB | 130 | 130 | 132 | 2% | ±5% |
| churn.dns.answered_qps | q/s | 500 | 500 | 500 | 0% | ±5% |
| churn.dns.max | µs | 41746 | 14569 | 112507 | 235% | ±235% |
| churn.dns.p50 | µs | 301 | 287 | 303 | 5% | ±5% |
| churn.dns.p90 | µs | 749 | 690 | 986 | 40% | ±40% |
| churn.dns.p99 | µs | 3573 | 3372 | 4619 | 35% | ±35% |
| churn.dns.p999 | µs | 14760 | 7420 | 15993 | 58% | ±58% |
| churn.dns.refused | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| churn.dns.send_lag_p99 | µs | 795 | 636 | 2135 | 189% | ±189% |
| churn.dns.timeouts | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| churn.dns.unexpected | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| churn.edge-2.cpu_mean | cores | 0.00 | 0.00 | 0.00 | 9% | ±9% |
| churn.edge-2.cpu_peak_1s | cores | 0.04 | 0.03 | 0.04 | 25% | ±25% |
| churn.edge-2.rss_peak | MiB | 26.6 | 25.9 | 27.4 | 6% | ±6% |
| churn.edge-2.write | MiB | 0.15 | 0.12 | 0.16 | 23% | ±23% |
| churn.edge-3.cpu_mean | cores | 0.00 | 0.00 | 0.00 | 19% | ±19% |
| churn.edge-3.cpu_peak_1s | cores | 0.03 | 0.03 | 0.04 | 33% | ±33% |
| churn.edge-3.rss_peak | MiB | 26.3 | 25.1 | 26.4 | 5% | ±5% |
| churn.edge-3.write | MiB | 0.15 | 0.12 | 0.16 | 29% | ±29% |
| churn.edge.cpu_mean | cores | 0.13 | 0.12 | 0.14 | 15% | ±15% |
| churn.edge.cpu_peak_1s | cores | 0.18 | 0.18 | 0.26 | 44% | ±44% |
| churn.edge.rss_peak | MiB | 40.5 | 40.1 | 45.7 | 14% | ±14% |
| churn.edge.write | MiB | 0.15 | 0.12 | 0.16 | 26% | ±26% |
| churn.foreign_cpu | cores | 0.04 | 0.03 | 0.60 | 1527% | ±1527% |
| control.dns.p50 | µs | 77.0 | 70.0 | 78.0 | 10% | ±10% |
| control.dns.p99 | µs | 2027 | 1556 | 2465 | 45% | ±45% |
| control.dns.p999 | µs | 10174 | 8940 | 22264 | 131% | ±131% |
| control.dns.send_lag_p99 | µs | 1129 | 791 | 1396 | 54% | ±54% |
| control.dns.timeouts | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| drain.core.cpu_mean | cores | 1.04 | 1.03 | 1.07 | 4% | ±5% |
| drain.core.cpu_peak_1s | cores | 1.57 | 1.50 | 1.67 | 11% | ±11% |
| drain.core.rss_peak | MiB | 83.6 | 83.1 | 83.8 | 1% | ±5% |
| drain.core.write | MiB | 107 | 105 | 118 | 13% | ±13% |
| drain.edge-2.cpu_mean | cores | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| drain.edge-2.cpu_peak_1s | cores | 0.00 | 0.00 | 0.01 | 0% | > 0.01 |
| drain.edge-2.rss_peak | MiB | 26.6 | 25.9 | 27.4 | 6% | ±6% |
| drain.edge-2.write | MiB | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| drain.edge-3.cpu_mean | cores | 0.00 | 0.00 | 0.00 | 114% | ±114% |
| drain.edge-3.cpu_peak_1s | cores | 0.01 | 0.00 | 0.01 | 134% | ±134% |
| drain.edge-3.rss_peak | MiB | 26.3 | 25.1 | 26.4 | 5% | ±5% |
| drain.edge-3.write | MiB | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| drain.edge.cpu_mean | cores | 0.01 | 0.01 | 0.01 | 9% | ±9% |
| drain.edge.cpu_peak_1s | cores | 0.05 | 0.04 | 0.08 | 75% | ±75% |
| drain.edge.rss_peak | MiB | 67.6 | 66.5 | 71.0 | 7% | ±7% |
| drain.edge.write | MiB | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| drain.edge_logs_dropped | records | 70394 | 62302 | 72913 | 15% | ±15% |
| drain.foreign_cpu | cores | 0.05 | 0.04 | 0.06 | 30% | ±30% |
| drain.logged_ratio | ratio | 0.48 | 0.47 | 0.53 | 13% | ±13% |
| drain.secs | s | 1.06 | 0.82 | 1.08 | 25% | ±25% |
| end.core_data | MiB | 62.3 | 62.0 | 65.9 | 6% | ±6% |
| end.edge_data | MiB | 1.40 | 1.40 | 1.40 | 0% | ±5% |
| import.core.cpu_mean | cores | 0.80 | 0.80 | 0.81 | 1% | ±5% |
| import.core.cpu_peak_1s | cores | 1.16 | 1.13 | 1.18 | 4% | ±5% |
| import.core.rss_peak | MiB | 70.8 | 70.8 | 70.8 | 0% | ±5% |
| import.core.write | MiB | 20.0 | 19.1 | 21.2 | 10% | ±10% |
| import.edge-2.cpu_mean | cores | 0.00 | 0.00 | 0.00 | 55% | ±55% |
| import.edge-2.cpu_peak_1s | cores | 0.02 | 0.02 | 0.07 | 233% | ±233% |
| import.edge-2.rss_peak | MiB | 20.9 | 20.8 | 21.3 | 3% | ±5% |
| import.edge-2.write | MiB | 1.41 | 1.36 | 1.49 | 9% | ±9% |
| import.edge-3.cpu_mean | cores | 0.00 | 0.00 | 0.00 | 28% | ±28% |
| import.edge-3.cpu_peak_1s | cores | 0.04 | 0.03 | 0.05 | 58% | ±58% |
| import.edge-3.rss_peak | MiB | 22.7 | 20.8 | 23.0 | 10% | ±10% |
| import.edge-3.write | MiB | 1.41 | 1.37 | 1.48 | 8% | ±8% |
| import.edge.cpu_mean | cores | 0.00 | 0.00 | 0.00 | 28% | ±28% |
| import.edge.cpu_peak_1s | cores | 0.05 | 0.03 | 0.07 | 73% | ±73% |
| import.edge.rss_peak | MiB | 21.8 | 20.5 | 23.6 | 14% | ±14% |
| import.edge.write | MiB | 1.43 | 1.37 | 1.48 | 8% | ±8% |
| import.effective_s | s | 46.5 | 45.6 | 46.9 | 3% | ±5% |
| import.foreign_cpu | cores | 0.04 | 0.03 | 0.04 | 26% | ±26% |
| import.ingested_s.bench-allow | s | 0.67 | 0.64 | 0.68 | 5% | ±5% |
| import.ingested_s.bench-cold | s | 0.67 | 0.65 | 0.68 | 6% | ±6% |
| import.ingested_s.bench-hot | s | 0.35 | 0.33 | 0.37 | 10% | ±10% |
| import.published_s.bench-allow | s | 45.9 | 45.0 | 46.3 | 3% | ±5% |
| import.published_s.bench-block | s | 45.7 | 44.8 | 46.0 | 3% | ±5% |
| run.core.hwm | MiB | 83.6 | 83.1 | 83.8 | 1% | ±5% |
| run.core.write | MiB | 427 | 422 | 462 | 9% | ±9% |
| run.edge-2.hwm | MiB | 26.6 | 25.9 | 27.4 | 6% | ±6% |
| run.edge-2.write | MiB | 1.75 | 1.73 | 1.76 | 2% | ±5% |
| run.edge-3.hwm | MiB | 26.3 | 25.1 | 26.4 | 5% | ±5% |
| run.edge-3.write | MiB | 1.75 | 1.73 | 1.76 | 2% | ±5% |
| run.edge.hwm | MiB | 67.6 | 66.2 | 70.5 | 6% | ±6% |
| run.edge.write | MiB | 1.73 | 1.72 | 1.77 | 3% | ±5% |
| saturate.core.cpu_mean | cores | 1.15 | 1.11 | 1.23 | 10% | ±10% |
| saturate.core.cpu_peak_1s | cores | 1.27 | 1.22 | 1.30 | 6% | ±6% |
| saturate.core.rss_peak | MiB | 83.0 | 83.0 | 83.1 | 0% | ±5% |
| saturate.core.write | MiB | 128 | 128 | 165 | 29% | ±29% |
| saturate.dns.answered_qps | q/s | 21312 | 20958 | 21790 | 4% | ±5% |
| saturate.dns.max | µs | 26911 | 26077 | 81589 | 206% | ±206% |
| saturate.dns.p50 | µs | 1099 | 1063 | 1107 | 4% | ±5% |
| saturate.dns.p90 | µs | 2865 | 2770 | 2911 | 5% | ±5% |
| saturate.dns.p99 | µs | 7267 | 6916 | 7360 | 6% | ±6% |
| saturate.dns.p999 | µs | 15934 | 15340 | 16046 | 4% | ±5% |
| saturate.dns.refused | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| saturate.dns.send_lag_p99 | µs | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| saturate.dns.timeouts | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| saturate.dns.unexpected | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| saturate.edge-2.cpu_mean | cores | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| saturate.edge-2.cpu_peak_1s | cores | 0.00 | 0.00 | 0.01 | 0% | > 0.01 |
| saturate.edge-2.rss_peak | MiB | 26.6 | 25.9 | 27.4 | 6% | ±6% |
| saturate.edge-2.write | MiB | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| saturate.edge-3.cpu_mean | cores | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| saturate.edge-3.cpu_peak_1s | cores | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| saturate.edge-3.rss_peak | MiB | 26.3 | 25.1 | 26.4 | 5% | ±5% |
| saturate.edge-3.write | MiB | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| saturate.edge.cpu_mean | cores | 2.43 | 2.36 | 2.47 | 5% | ±5% |
| saturate.edge.cpu_peak_1s | cores | 2.57 | 2.48 | 2.58 | 4% | ±5% |
| saturate.edge.rss_peak | MiB | 66.4 | 65.4 | 70.7 | 8% | ±8% |
| saturate.edge.write | MiB | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| saturate.foreign_cpu | cores | 0.04 | 0.03 | 0.06 | 80% | ±80% |
| steady.core.cpu_mean | cores | 0.09 | 0.08 | 0.10 | 26% | ±26% |
| steady.core.cpu_peak_1s | cores | 0.16 | 0.11 | 0.17 | 37% | ±37% |
| steady.core.rss_peak | MiB | 70.8 | 70.8 | 73.7 | 4% | ±5% |
| steady.core.write | MiB | 15.1 | 14.6 | 15.4 | 5% | ±5% |
| steady.dns.answered_qps | q/s | 500 | 500 | 500 | 0% | ±5% |
| steady.dns.cold_block.p50 | µs | 223 | 215 | 311 | 43% | ±43% |
| steady.dns.cold_block.p99 | µs | 3413 | 3266 | 8421 | 151% | ±151% |
| steady.dns.exception.p50 | µs | 229 | 222 | 321 | 43% | ±43% |
| steady.dns.exception.p99 | µs | 8762 | 4715 | 19440 | 168% | ±168% |
| steady.dns.hot_block.p50 | µs | 125 | 110 | 126 | 13% | ±13% |
| steady.dns.hot_block.p99 | µs | 3242 | 2414 | 6906 | 139% | ±139% |
| steady.dns.max | µs | 43571 | 38973 | 79512 | 93% | ±93% |
| steady.dns.miss.p50 | µs | 397 | 340 | 518 | 45% | ±45% |
| steady.dns.miss.p99 | µs | 6030 | 5213 | 8850 | 60% | ±60% |
| steady.dns.p50 | µs | 283 | 263 | 382 | 42% | ±42% |
| steady.dns.p90 | µs | 696 | 516 | 1019 | 72% | ±72% |
| steady.dns.p99 | µs | 6361 | 3725 | 7432 | 58% | ±58% |
| steady.dns.p999 | µs | 28912 | 28249 | 48008 | 68% | ±68% |
| steady.dns.popular.p50 | µs | 284 | 265 | 378 | 40% | ±40% |
| steady.dns.popular.p99 | µs | 5608 | 3764 | 9771 | 107% | ±107% |
| steady.dns.refused | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| steady.dns.send_lag_p99 | µs | 1198 | 1026 | 1370 | 29% | ±29% |
| steady.dns.timeouts | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| steady.dns.unexpected | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| steady.edge-2.cpu_mean | cores | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| steady.edge-2.cpu_peak_1s | cores | 0.00 | 0.00 | 0.01 | 0% | > 0.01 |
| steady.edge-2.rss_peak | MiB | 21.7 | 21.5 | 22.2 | 3% | ±5% |
| steady.edge-2.write | MiB | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| steady.edge-3.cpu_mean | cores | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| steady.edge-3.cpu_peak_1s | cores | 0.00 | 0.00 | 0.01 | 0% | > 0.01 |
| steady.edge-3.rss_peak | MiB | 22.0 | 21.9 | 22.1 | 0% | ±5% |
| steady.edge-3.write | MiB | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| steady.edge.cpu_mean | cores | 0.10 | 0.08 | 0.14 | 62% | ±62% |
| steady.edge.cpu_peak_1s | cores | 0.19 | 0.12 | 0.32 | 105% | ±105% |
| steady.edge.rss_peak | MiB | 28.2 | 27.0 | 28.3 | 5% | ±5% |
| steady.edge.write | MiB | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| steady.foreign_cpu | cores | 0.00 | 0.00 | 0.01 | 0% | > 0.01 |
