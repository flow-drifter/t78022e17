> **Provisional harness-v3 checkpoint — known delivery-attribution flaw.** V3 reads latest delivery status after all edges answer and can attribute an earlier answer to a later publication. Its config/apply timings and derived comparisons are not accepted v4 baseline evidence. These raw results and historical interpretations are retained unchanged in substance. The standard (5 per build) and fanout (3 per build) campaign with harness v4 is deferred under #272 until the P1 incremental-build fix #275 merges.

# Workload baseline: 8f60b8a

- harness: picket-workload/3 (rev da563269), inputs picket-workload-feedgen/1 seed 1, profile `fanout`, 3 run(s)
- build: commit 8f60b8a9aeb16be06735918c0729054adb9d48d7; cargo build --release --locked; rustc 1.100.0 (0ef1bc386 2026-11-09); RUSTFLAGS=-C link-arg=-fuse-ld=lld
- picket-core: `picket-core 0.1.0` sha256 82d8b4b0a1cd3d86
- picket-edge: `picket-edge 0.1.0` sha256 e075b09ec92e0218
- machine: 4 × INTEL(R) XEON(R) PLATINUM 8573C (x86_64), 18007 MiB RAM, kernel 6.18.64, cgroup cpu.max 400000 100000, memory.max 17179869184
- inputs:
  - bench-hot (adblock, 20000 rules, 357356 bytes) sha256 1086c937c9ea75194701978548e05dfa0eb7831a806c93af488d456d0409e2b3
  - bench-cold (plain, 40000 rules, 608369 bytes) sha256 34c7be4fc3f4d2e9d8933d0d6f59492b24ecfdd5d8cec85469fd6131e814c9ed
  - bench-allow (adblock, 500 rules, 10025 bytes) sha256 3730959f61d4eaf46f54291153f3b83ce2395b5e38c55f1e45264b82098b9fe8
- load average (1 min) at each phase's start → end:
  - run-1: control 1.41→1.30 (foreign 0.01); import 1.30→1.09 (foreign 0.05); steady 1.00→1.07 (foreign 0.43); churn 1.07→1.29 (foreign 0.51); saturate 1.29→1.43 (foreign 0.00); drain 1.43→1.36 (foreign 0.05)
  - run-2: control 1.36→1.25 (foreign 0.04); import 1.15→0.98 (foreign 0.06); steady 0.90→0.76 (foreign 0.05); churn 0.76→1.08 (foreign 0.69); saturate 1.08→1.88 (foreign 0.02); drain 1.88→1.74 (foreign 0.06)
  - run-3: control 2.13→1.96 (foreign 0.23); import 1.81→1.49 (foreign 0.05); steady 1.49→1.33 (foreign 0.07); churn 1.33→0.80 (foreign 0.24); saturate 0.80→1.14 (foreign 0.04); drain 1.14→1.11 (foreign 0.07)

**Contended:** 3 phase window(s) ran with other processes using more than 0.25 cores on average: run-1/steady (0.43 cores), run-1/churn (0.51 cores), run-2/churn (0.69 cores). Treat their figures as upper bounds and prefer a rerun on a quiet machine.

| metric | unit | median | min | max | spread | detectable |
|---|---|---:|---:|---:|---:|---:|
| churn.activation.dns.p99 | µs | 3976 | 2492 | 4284 | 45% | ±45% |
| churn.change.apply | ms | 161 | 154 | 174 | 12% | ±12% |
| churn.change.apply_last | ms | 174 | 171 | 178 | 4% | ±5% |
| churn.change.apply_spread | ms | 47.5 | 24.6 | 89.2 | 136% | ±136% |
| churn.change.build | ms | 111 | 111 | 112 | 1% | ±5% |
| churn.change.commit | ms | 10.2 | 10.2 | 11.7 | 15% | ±15% |
| churn.change.config | ms | 305 | 305 | 306 | 0% | ±5% |
| churn.change.config_last | ms | 305 | 305 | 306 | 0% | ±5% |
| churn.change.debounce | ms | 9982 | 9977 | 9985 | 0% | ±5% |
| churn.change.failed | changes | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| churn.change.fanout_core_cpu | ms | 340 | 310 | 420 | 32% | ±32% |
| churn.change.fanout_core_excess | ms | 270 | 201 | 348 | 54% | ±54% |
| churn.change.ingest | ms | 179 | 179 | 179 | 0% | ±5% |
| churn.change.lane_wait | ms | 0.88 | 0.70 | 1.11 | 45% | ±45% |
| churn.change.save | ms | 39.5 | 38.2 | 43.4 | 13% | ±13% |
| churn.change.total | ms | 10809 | 10803 | 10810 | 0% | ±5% |
| churn.core.cpu_mean | cores | 0.27 | 0.26 | 0.27 | 3% | ±5% |
| churn.core.cpu_peak_1s | cores | 0.53 | 0.52 | 0.58 | 11% | ±11% |
| churn.core.rss_peak | MiB | 88.4 | 86.8 | 88.8 | 2% | ±5% |
| churn.core.write | MiB | 124 | 123 | 125 | 1% | ±5% |
| churn.dns.answered_qps | q/s | 500 | 500 | 500 | 0% | ±5% |
| churn.dns.max | µs | 56240 | 33173 | 106528 | 130% | ±130% |
| churn.dns.p50 | µs | 300 | 284 | 303 | 6% | ±6% |
| churn.dns.p90 | µs | 747 | 734 | 853 | 16% | ±16% |
| churn.dns.p99 | µs | 4251 | 4212 | 6936 | 64% | ±64% |
| churn.dns.p999 | µs | 21432 | 14102 | 56963 | 200% | ±200% |
| churn.dns.refused | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| churn.dns.send_lag_p99 | µs | 1010 | 990 | 4725 | 370% | ±370% |
| churn.dns.timeouts | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| churn.dns.unexpected | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| churn.edge-2.cpu_mean | cores | 0.00 | 0.00 | 0.00 | 22% | ±22% |
| churn.edge-2.cpu_peak_1s | cores | 0.03 | 0.02 | 0.03 | 33% | ±33% |
| churn.edge-2.rss_peak | MiB | 24.6 | 24.6 | 24.7 | 0% | ±5% |
| churn.edge-2.write | MiB | 0.09 | 0.05 | 0.10 | 59% | ±59% |
| churn.edge-3.cpu_mean | cores | 0.00 | 0.00 | 0.00 | 14% | ±14% |
| churn.edge-3.cpu_peak_1s | cores | 0.02 | 0.02 | 0.03 | 33% | ±33% |
| churn.edge-3.rss_peak | MiB | 24.1 | 23.9 | 24.3 | 2% | ±5% |
| churn.edge-3.write | MiB | 0.09 | 0.05 | 0.10 | 50% | ±50% |
| churn.edge.cpu_mean | cores | 0.13 | 0.13 | 0.14 | 8% | ±8% |
| churn.edge.cpu_peak_1s | cores | 0.24 | 0.24 | 0.62 | 155% | ±155% |
| churn.edge.rss_peak | MiB | 42.3 | 42.1 | 43.0 | 2% | ±5% |
| churn.edge.write | MiB | 0.08 | 0.05 | 0.09 | 55% | ±55% |
| churn.foreign_cpu | cores | 0.51 | 0.24 | 0.69 | 88% | ±88% |
| control.dns.p50 | µs | 76.0 | 76.0 | 78.0 | 3% | ±5% |
| control.dns.p99 | µs | 739 | 715 | 1271 | 75% | ±75% |
| control.dns.p999 | µs | 4116 | 2253 | 6403 | 101% | ±101% |
| control.dns.send_lag_p99 | µs | 387 | 352 | 599 | 64% | ±64% |
| control.dns.timeouts | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| drain.core.cpu_mean | cores | 1.02 | 1.02 | 1.02 | 1% | ±5% |
| drain.core.cpu_peak_1s | cores | 1.60 | 1.56 | 1.64 | 5% | ±5% |
| drain.core.rss_peak | MiB | 90.7 | 90.6 | 90.9 | 0% | ±5% |
| drain.core.write | MiB | 119 | 112 | 125 | 11% | ±11% |
| drain.edge-2.cpu_mean | cores | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| drain.edge-2.cpu_peak_1s | cores | 0.00 | 0.00 | 0.01 | 0% | > 0.01 |
| drain.edge-2.rss_peak | MiB | 24.6 | 24.6 | 24.7 | 0% | ±5% |
| drain.edge-2.write | MiB | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| drain.edge-3.cpu_mean | cores | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| drain.edge-3.cpu_peak_1s | cores | 0.00 | 0.00 | 0.02 | 0% | > 0.02 |
| drain.edge-3.rss_peak | MiB | 24.1 | 23.9 | 24.3 | 2% | ±5% |
| drain.edge-3.write | MiB | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| drain.edge.cpu_mean | cores | 0.00 | 0.00 | 0.01 | 49% | ±49% |
| drain.edge.cpu_peak_1s | cores | 0.06 | 0.06 | 0.08 | 33% | ±33% |
| drain.edge.rss_peak | MiB | 66.0 | 63.7 | 69.6 | 9% | ±9% |
| drain.edge.write | MiB | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| drain.edge_logs_dropped | records | 68141 | 65523 | 76676 | 16% | ±16% |
| drain.foreign_cpu | cores | 0.06 | 0.05 | 0.07 | 38% | ±38% |
| drain.logged_ratio | ratio | 0.50 | 0.46 | 0.51 | 10% | ±10% |
| drain.secs | s | 1.07 | 0.80 | 1.07 | 26% | ±26% |
| end.core_data | MiB | 64.2 | 61.6 | 64.6 | 5% | ±5% |
| end.edge_data | MiB | 0.58 | 0.58 | 0.58 | 0% | ±5% |
| import.core.cpu_mean | cores | 0.36 | 0.35 | 0.36 | 4% | ±5% |
| import.core.cpu_peak_1s | cores | 1.06 | 1.06 | 1.06 | 0% | ±5% |
| import.core.rss_peak | MiB | 73.2 | 72.5 | 75.0 | 3% | ±5% |
| import.core.write | MiB | 17.3 | 16.4 | 18.1 | 10% | ±10% |
| import.edge-2.cpu_mean | cores | 0.00 | 0.00 | 0.00 | 41% | ±41% |
| import.edge-2.cpu_peak_1s | cores | 0.04 | 0.02 | 0.05 | 83% | ±83% |
| import.edge-2.rss_peak | MiB | 22.6 | 21.9 | 22.6 | 3% | ±5% |
| import.edge-2.write | MiB | 0.57 | 0.03 | 0.60 | 99% | ±99% |
| import.edge-3.cpu_mean | cores | 0.00 | 0.00 | 0.00 | 41% | ±41% |
| import.edge-3.cpu_peak_1s | cores | 0.04 | 0.02 | 0.04 | 50% | ±50% |
| import.edge-3.rss_peak | MiB | 22.6 | 21.6 | 23.0 | 6% | ±6% |
| import.edge-3.write | MiB | 0.58 | 0.04 | 0.60 | 96% | ±96% |
| import.edge.cpu_mean | cores | 0.00 | 0.00 | 0.00 | 22% | ±22% |
| import.edge.cpu_peak_1s | cores | 0.04 | 0.02 | 0.05 | 83% | ±83% |
| import.edge.rss_peak | MiB | 22.4 | 21.2 | 22.8 | 7% | ±7% |
| import.edge.write | MiB | 0.58 | 0.04 | 0.60 | 97% | ±97% |
| import.effective_s | s | 15.4 | 15.2 | 15.4 | 1% | ±5% |
| import.foreign_cpu | cores | 0.05 | 0.05 | 0.06 | 24% | ±24% |
| import.ingested_s.bench-allow | s | 0.66 | 0.64 | 0.66 | 2% | ±5% |
| import.ingested_s.bench-cold | s | 0.66 | 0.64 | 0.66 | 3% | ±5% |
| import.ingested_s.bench-hot | s | 0.33 | 0.24 | 0.34 | 31% | ±31% |
| import.published_s.bench-allow | s | 14.7 | 14.5 | 14.7 | 2% | ±5% |
| import.published_s.bench-block | s | 14.5 | 14.3 | 14.6 | 2% | ±5% |
| run.core.hwm | MiB | 90.7 | 90.6 | 90.9 | 0% | ±5% |
| run.core.write | MiB | 459 | 435 | 465 | 6% | ±6% |
| run.edge-2.hwm | MiB | 24.6 | 24.6 | 24.7 | 1% | ±5% |
| run.edge-2.write | MiB | 0.81 | 0.77 | 0.85 | 10% | ±10% |
| run.edge-3.hwm | MiB | 24.1 | 24.1 | 24.4 | 1% | ±5% |
| run.edge-3.write | MiB | 0.82 | 0.78 | 0.83 | 6% | ±6% |
| run.edge.hwm | MiB | 65.5 | 63.8 | 69.9 | 9% | ±9% |
| run.edge.write | MiB | 0.80 | 0.77 | 0.83 | 8% | ±8% |
| saturate.core.cpu_mean | cores | 1.18 | 1.14 | 1.26 | 10% | ±10% |
| saturate.core.cpu_peak_1s | cores | 1.28 | 1.27 | 1.32 | 4% | ±5% |
| saturate.core.rss_peak | MiB | 90.3 | 90.0 | 90.9 | 1% | ±5% |
| saturate.core.write | MiB | 149 | 130 | 155 | 17% | ±17% |
| saturate.dns.answered_qps | q/s | 21926 | 21161 | 22770 | 7% | ±7% |
| saturate.dns.max | µs | 24956 | 20824 | 28034 | 29% | ±29% |
| saturate.dns.p50 | µs | 1021 | 968 | 1037 | 7% | ±7% |
| saturate.dns.p90 | µs | 2945 | 2821 | 3127 | 10% | ±10% |
| saturate.dns.p99 | µs | 7560 | 7218 | 7665 | 6% | ±6% |
| saturate.dns.p999 | µs | 14286 | 14226 | 14399 | 1% | ±5% |
| saturate.dns.refused | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| saturate.dns.send_lag_p99 | µs | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| saturate.dns.timeouts | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| saturate.dns.unexpected | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| saturate.edge-2.cpu_mean | cores | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| saturate.edge-2.cpu_peak_1s | cores | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| saturate.edge-2.rss_peak | MiB | 24.6 | 24.6 | 24.7 | 0% | ±5% |
| saturate.edge-2.write | MiB | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| saturate.edge-3.cpu_mean | cores | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| saturate.edge-3.cpu_peak_1s | cores | 0.00 | 0.00 | 0.01 | 0% | > 0.01 |
| saturate.edge-3.rss_peak | MiB | 24.1 | 23.9 | 24.3 | 2% | ±5% |
| saturate.edge-3.write | MiB | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| saturate.edge.cpu_mean | cores | 2.37 | 2.31 | 2.47 | 7% | ±7% |
| saturate.edge.cpu_peak_1s | cores | 2.48 | 2.40 | 2.66 | 10% | ±10% |
| saturate.edge.rss_peak | MiB | 66.0 | 63.0 | 69.7 | 10% | ±10% |
| saturate.edge.write | MiB | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| saturate.foreign_cpu | cores | 0.02 | 0.00 | 0.04 | 210% | ±210% |
| steady.core.cpu_mean | cores | 0.10 | 0.09 | 0.15 | 54% | ±54% |
| steady.core.cpu_peak_1s | cores | 0.21 | 0.15 | 0.37 | 103% | ±103% |
| steady.core.rss_peak | MiB | 75.8 | 72.8 | 76.4 | 5% | ±5% |
| steady.core.write | MiB | 14.6 | 14.4 | 14.6 | 2% | ±5% |
| steady.dns.answered_qps | q/s | 500 | 500 | 500 | 0% | ±5% |
| steady.dns.cold_block.p50 | µs | 230 | 219 | 322 | 45% | ±45% |
| steady.dns.cold_block.p99 | µs | 3813 | 1251 | 30815 | 775% | ±775% |
| steady.dns.exception.p50 | µs | 272 | 266 | 339 | 27% | ±27% |
| steady.dns.exception.p99 | µs | 14243 | 2507 | 25687 | 163% | ±163% |
| steady.dns.hot_block.p50 | µs | 113 | 106 | 170 | 57% | ±57% |
| steady.dns.hot_block.p99 | µs | 4203 | 1991 | 4372 | 57% | ±57% |
| steady.dns.max | µs | 19313 | 14243 | 70020 | 289% | ±289% |
| steady.dns.miss.p50 | µs | 433 | 405 | 495 | 21% | ±21% |
| steady.dns.miss.p99 | µs | 6665 | 4500 | 18609 | 212% | ±212% |
| steady.dns.p50 | µs | 297 | 292 | 376 | 28% | ±28% |
| steady.dns.p90 | µs | 827 | 616 | 1291 | 82% | ±82% |
| steady.dns.p99 | µs | 5434 | 4124 | 18297 | 261% | ±261% |
| steady.dns.p999 | µs | 14545 | 8705 | 63879 | 379% | ±379% |
| steady.dns.popular.p50 | µs | 294 | 292 | 381 | 30% | ±30% |
| steady.dns.popular.p99 | µs | 5531 | 4216 | 18297 | 255% | ±255% |
| steady.dns.refused | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| steady.dns.send_lag_p99 | µs | 1339 | 746 | 1575 | 62% | ±62% |
| steady.dns.timeouts | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| steady.dns.unexpected | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| steady.edge-2.cpu_mean | cores | 0.00 | 0.00 | 0.00 | 100% | ±100% |
| steady.edge-2.cpu_peak_1s | cores | 0.01 | 0.00 | 0.01 | 133% | ±133% |
| steady.edge-2.rss_peak | MiB | 23.0 | 22.9 | 23.2 | 1% | ±5% |
| steady.edge-2.write | MiB | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| steady.edge-3.cpu_mean | cores | 0.00 | 0.00 | 0.00 | 0% | ±5% |
| steady.edge-3.cpu_peak_1s | cores | 0.02 | 0.01 | 0.02 | 35% | ±35% |
| steady.edge-3.rss_peak | MiB | 22.8 | 22.8 | 23.2 | 2% | ±5% |
| steady.edge-3.write | MiB | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| steady.edge.cpu_mean | cores | 0.12 | 0.11 | 0.15 | 29% | ±29% |
| steady.edge.cpu_peak_1s | cores | 0.21 | 0.17 | 0.27 | 45% | ±45% |
| steady.edge.rss_peak | MiB | 28.5 | 28.0 | 28.9 | 3% | ±5% |
| steady.edge.write | MiB | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| steady.foreign_cpu | cores | 0.07 | 0.05 | 0.43 | 511% | ±511% |
