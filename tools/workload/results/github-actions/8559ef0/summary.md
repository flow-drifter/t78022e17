# Workload baseline: 8559ef0

- harness: picket-workload/2 (rev 005bad1), inputs picket-workload-feedgen/1 seed 1, profile `standard`, 5 run(s)
- build: commit 8559ef0656efbda701c72c2f0826c5ad527bc19d; cargo build --release --locked; rustc 1.100.0 (0ef1bc386 2026-11-09); RUSTFLAGS=
- picket-core: `picket-core 0.1.0` sha256 1d48f63c2bce5eb5
- picket-edge: `picket-edge 0.1.0` sha256 c381ea46a6b21aaf
- machine: 4 × Intel(R) Xeon(R) 6975P-C (x86_64), 15701 MiB RAM, kernel 7.0.0-1018-aws, cgroup cpu.max -, memory.max -
- inputs:
  - bench-hot (adblock, 150000 rules, 2751984 bytes) sha256 c1a13c1aeb818ee9ed18173bda9cbd86b91254efd89abef2f5c693dceb21cc74
  - bench-cold (plain, 300000 rules, 4710351 bytes) sha256 b1c71b2e6015ae53a2ddd60e8f1c107e99d785eb4752426617be0eecb68beea7
  - bench-allow (adblock, 2000 rules, 40070 bytes) sha256 f6b378bf62af85dbe9cdcaf74f6bbdc038a29af37e7f9fe54fca628613556dbd
- load average (1 min) at each phase's start → end:
  - run-1: control 3.75→3.45 (foreign 0.00); import 3.26→2.26 (foreign 0.13); steady 2.06→1.32 (foreign 0.00); churn 1.32→0.77 (foreign 0.00); restart 0.77→0.65 (foreign 0.00); saturate 0.65→4.70 (foreign 0.00); drain 4.70→4.13 (foreign 0.01)
  - run-2: control 4.00→3.39 (foreign 0.00); import 3.39→2.12 (foreign 0.01); steady 1.95→1.09 (foreign 0.00); churn 1.09→0.64 (foreign 0.00); restart 0.64→0.62 (foreign 0.00); saturate 0.62→3.51 (foreign 0.00); drain 3.31→3.12 (foreign 0.00)
  - run-3: control 3.61→3.32 (foreign 0.00); import 3.06→2.03 (foreign 0.01); steady 1.72→1.12 (foreign 0.00); churn 1.12→0.77 (foreign 0.00); restart 0.77→0.65 (foreign 0.00); saturate 0.65→4.54 (foreign 0.00); drain 4.54→4.00 (foreign 0.01)
  - run-4: control 3.33→3.07 (foreign 0.08); import 2.82→1.90 (foreign 0.01); steady 1.61→1.04 (foreign 0.00); churn 1.04→0.60 (foreign 0.00); restart 0.60→0.51 (foreign 0.00); saturate 0.51→5.03 (foreign 0.00); drain 5.03→4.41 (foreign 0.01)
  - run-5: control 2.58→2.37 (foreign 0.00); import 2.37→1.65 (foreign 0.01); steady 1.52→0.98 (foreign 0.00); churn 0.98→0.68 (foreign 0.00); restart 0.68→0.58 (foreign 0.00); saturate 0.58→4.54 (foreign 0.00); drain 4.54→4.25 (foreign 0.01)

No phase ran with other processes using more than 0.25 cores on average.

| metric | unit | median | min | max | spread | detectable |
|---|---|---:|---:|---:|---:|---:|
| churn.activation.dns.p99 | µs | 435 | 392 | 537 | 33% | ±33% |
| churn.change.apply | ms | 167 | 154 | 172 | 11% | ±11% |
| churn.change.build | ms | 166 | 163 | 167 | 2% | ±5% |
| churn.change.commit | ms | 52.3 | 50.3 | 52.9 | 5% | ±5% |
| churn.change.config | ms | 303 | 302 | 303 | 0% | ±5% |
| churn.change.debounce | ms | 9977 | 9953 | 9986 | 0% | ±5% |
| churn.change.failed | changes | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| churn.change.ingest | ms | 1857 | 1810 | 1867 | 3% | ±5% |
| churn.change.lane_wait | ms | 0.21 | 0.12 | 0.48 | 169% | ±169% |
| churn.change.save | ms | 29.3 | 29.0 | 30.2 | 4% | ±5% |
| churn.change.total | ms | 12537 | 12504 | 12581 | 1% | ±5% |
| churn.core.cpu_mean | cores | 0.35 | 0.35 | 0.36 | 3% | ±5% |
| churn.core.cpu_peak_1s | cores | 1.23 | 1.22 | 1.31 | 7% | ±7% |
| churn.core.rss_peak | MiB | 191 | 180 | 196 | 8% | ±8% |
| churn.core.write | MiB | 815 | 813 | 819 | 1% | ±5% |
| churn.dns.answered_qps | q/s | 1000 | 1000 | 1000 | 0% | ±5% |
| churn.dns.max | µs | 4875 | 3888 | 5508 | 33% | ±33% |
| churn.dns.p50 | µs | 116 | 112 | 117 | 4% | ±5% |
| churn.dns.p90 | µs | 196 | 191 | 199 | 4% | ±5% |
| churn.dns.p99 | µs | 458 | 413 | 478 | 14% | ±14% |
| churn.dns.p999 | µs | 1873 | 1829 | 2012 | 10% | ±10% |
| churn.dns.refused | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| churn.dns.send_lag_p99 | µs | 72.0 | 70.0 | 72.0 | 3% | ±5% |
| churn.dns.timeouts | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| churn.dns.unexpected | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| churn.edge.cpu_mean | cores | 0.11 | 0.11 | 0.11 | 4% | ±5% |
| churn.edge.cpu_peak_1s | cores | 0.16 | 0.15 | 0.17 | 12% | ±12% |
| churn.edge.rss_peak | MiB | 73.6 | 61.7 | 76.9 | 21% | ±21% |
| churn.edge.write | MiB | 1.51 | 1.51 | 1.51 | 0% | ±5% |
| churn.foreign_cpu | cores | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| control.dns.p50 | µs | 39.0 | 29.0 | 58.0 | 74% | ±74% |
| control.dns.p99 | µs | 201 | 198 | 331 | 66% | ±66% |
| control.dns.p999 | µs | 244 | 224 | 391 | 68% | ±68% |
| control.dns.send_lag_p99 | µs | 65.0 | 65.0 | 69.0 | 6% | ±6% |
| control.dns.timeouts | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| drain.core.cpu_mean | cores | 1.02 | 1.01 | 1.03 | 1% | ±5% |
| drain.core.cpu_peak_1s | cores | 1.56 | 1.40 | 1.64 | 15% | ±15% |
| drain.core.rss_peak | MiB | 85.7 | 85.1 | 85.9 | 1% | ±5% |
| drain.core.write | MiB | 262 | 244 | 275 | 12% | ±12% |
| drain.edge.cpu_mean | cores | 0.00 | 0.00 | 0.00 | 43% | ±43% |
| drain.edge.cpu_peak_1s | cores | 0.04 | 0.02 | 0.06 | 100% | ±100% |
| drain.edge.rss_peak | MiB | 127 | 117 | 132 | 12% | ±12% |
| drain.edge.write | MiB | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| drain.edge_logs_dropped | records | 554127 | 549291 | 591905 | 8% | ±8% |
| drain.foreign_cpu | cores | 0.01 | 0.00 | 0.01 | 52% | ±52% |
| drain.logged_ratio | ratio | 0.31 | 0.30 | 0.32 | 8% | ±8% |
| drain.secs | s | 0.77 | 0.51 | 0.77 | 34% | ±34% |
| end.core_data | MiB | 492 | 488 | 497 | 2% | ±5% |
| end.edge_data | MiB | 12.7 | 12.7 | 12.7 | 0% | ±5% |
| import.core.cpu_mean | cores | 0.75 | 0.74 | 0.75 | 1% | ±5% |
| import.core.cpu_peak_1s | cores | 1.26 | 1.22 | 1.28 | 5% | ±5% |
| import.core.rss_peak | MiB | 162 | 156 | 173 | 11% | ±11% |
| import.core.write | MiB | 1405 | 1402 | 1407 | 0% | ±5% |
| import.edge.cpu_mean | cores | 0.00 | 0.00 | 0.00 | 103% | ±103% |
| import.edge.cpu_peak_1s | cores | 0.06 | 0.02 | 0.10 | 133% | ±133% |
| import.edge.rss_peak | MiB | 29.4 | 21.9 | 35.7 | 47% | ±47% |
| import.edge.write | MiB | 11.3 | 10.6 | 11.3 | 7% | ±7% |
| import.effective_s | s | 38.4 | 37.9 | 38.6 | 2% | ±5% |
| import.foreign_cpu | cores | 0.01 | 0.01 | 0.13 | 1765% | ±1765% |
| import.ingested_s.bench-allow | s | 5.83 | 5.68 | 5.95 | 4% | ±5% |
| import.ingested_s.bench-cold | s | 5.83 | 5.69 | 5.93 | 4% | ±5% |
| import.ingested_s.bench-hot | s | 1.84 | 1.71 | 1.84 | 7% | ±7% |
| import.published_s.bench-allow | s | 37.7 | 37.1 | 37.8 | 2% | ±5% |
| import.published_s.bench-block | s | 36.1 | 35.5 | 36.2 | 2% | ±5% |
| restart.core.cpu_mean | cores | 0.12 | 0.11 | 0.12 | 12% | ±12% |
| restart.core.cpu_peak_1s | cores | 0.28 | 0.24 | 0.36 | 43% | ±43% |
| restart.core.rss_peak | MiB | 191 | 180 | 196 | 8% | ±8% |
| restart.core.write | MiB | 94.5 | 92.6 | 95.0 | 2% | ±5% |
| restart.core_start | ms | 75.1 | 55.5 | 75.4 | 26% | ±26% |
| restart.core_stop | ms | 231 | 231 | 246 | 7% | ±7% |
| restart.dns.answered_qps | q/s | 1000 | 1000 | 1000 | 0% | ±5% |
| restart.dns.max | µs | 2107 | 1961 | 4067 | 100% | ±100% |
| restart.dns.p50 | µs | 117 | 109 | 122 | 11% | ±11% |
| restart.dns.p90 | µs | 191 | 183 | 197 | 7% | ±7% |
| restart.dns.p99 | µs | 305 | 280 | 328 | 16% | ±16% |
| restart.dns.p999 | µs | 1167 | 861 | 1324 | 40% | ±40% |
| restart.dns.refused | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| restart.dns.send_lag_p99 | µs | 71.0 | 44.0 | 72.0 | 39% | ±39% |
| restart.dns.timeouts | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| restart.dns.unexpected | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| restart.edge.cpu_mean | cores | 0.09 | 0.09 | 0.10 | 12% | ±12% |
| restart.edge.cpu_peak_1s | cores | 0.12 | 0.12 | 0.14 | 17% | ±17% |
| restart.edge.rss_peak | MiB | 74.8 | 60.2 | 77.5 | 23% | ±23% |
| restart.edge.write | MiB | 0.00 | 0.00 | 0.14 | 3500% | ±3500% |
| restart.edge_online | ms | 99.4 | 79.9 | 99.8 | 20% | ±20% |
| restart.foreign_cpu | cores | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| run.core.hwm | MiB | 85.7 | 85.1 | 85.9 | 1% | ±5% |
| run.core.write | MiB | 4334 | 4266 | 4429 | 4% | ±5% |
| run.edge.hwm | MiB | 127 | 117 | 132 | 12% | ±12% |
| run.edge.write | MiB | 13.0 | 13.0 | 13.2 | 1% | ±5% |
| saturate.core.cpu_mean | cores | 1.17 | 1.14 | 1.18 | 4% | ±5% |
| saturate.core.cpu_peak_1s | cores | 1.26 | 1.24 | 1.27 | 2% | ±5% |
| saturate.core.rss_peak | MiB | 81.6 | 81.1 | 83.6 | 3% | ±5% |
| saturate.core.write | MiB | 1456 | 1398 | 1567 | 12% | ±12% |
| saturate.dns.answered_qps | q/s | 47897 | 47307 | 50010 | 6% | ±6% |
| saturate.dns.max | µs | 9843 | 9519 | 12496 | 30% | ±30% |
| saturate.dns.p50 | µs | 1117 | 1074 | 1136 | 6% | ±6% |
| saturate.dns.p90 | µs | 2519 | 2412 | 2557 | 6% | ±6% |
| saturate.dns.p99 | µs | 4022 | 3800 | 4056 | 6% | ±6% |
| saturate.dns.p999 | µs | 5593 | 5217 | 5642 | 8% | ±8% |
| saturate.dns.refused | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| saturate.dns.send_lag_p99 | µs | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| saturate.dns.timeouts | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| saturate.dns.unexpected | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| saturate.edge.cpu_mean | cores | 2.23 | 2.21 | 2.25 | 2% | ±5% |
| saturate.edge.cpu_peak_1s | cores | 2.37 | 2.33 | 2.44 | 5% | ±5% |
| saturate.edge.rss_peak | MiB | 126 | 116 | 132 | 12% | ±12% |
| saturate.edge.write | MiB | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| saturate.foreign_cpu | cores | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| steady.core.cpu_mean | cores | 0.17 | 0.17 | 0.17 | 3% | ±5% |
| steady.core.cpu_peak_1s | cores | 0.23 | 0.22 | 0.23 | 4% | ±5% |
| steady.core.rss_peak | MiB | 162 | 156 | 172 | 10% | ±10% |
| steady.core.write | MiB | 213 | 212 | 215 | 1% | ±5% |
| steady.dns.answered_qps | q/s | 1000 | 1000 | 1000 | 0% | ±5% |
| steady.dns.cold_block.p50 | µs | 92.0 | 86.0 | 94.0 | 9% | ±9% |
| steady.dns.cold_block.p99 | µs | 277 | 257 | 294 | 13% | ±13% |
| steady.dns.exception.p50 | µs | 110 | 106 | 117 | 10% | ±10% |
| steady.dns.exception.p99 | µs | 311 | 216 | 317 | 32% | ±32% |
| steady.dns.hot_block.p50 | µs | 54.0 | 50.0 | 54.0 | 7% | ±7% |
| steady.dns.hot_block.p99 | µs | 190 | 159 | 203 | 23% | ±23% |
| steady.dns.max | µs | 3756 | 3077 | 5708 | 70% | ±70% |
| steady.dns.miss.p50 | µs | 174 | 166 | 180 | 8% | ±8% |
| steady.dns.miss.p99 | µs | 430 | 408 | 473 | 15% | ±15% |
| steady.dns.p50 | µs | 118 | 113 | 120 | 6% | ±6% |
| steady.dns.p90 | µs | 193 | 187 | 198 | 6% | ±6% |
| steady.dns.p99 | µs | 327 | 291 | 336 | 14% | ±14% |
| steady.dns.p999 | µs | 1319 | 1217 | 1411 | 15% | ±15% |
| steady.dns.popular.p50 | µs | 118 | 113 | 121 | 7% | ±7% |
| steady.dns.popular.p99 | µs | 320 | 290 | 336 | 14% | ±14% |
| steady.dns.refused | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| steady.dns.send_lag_p99 | µs | 73.0 | 72.0 | 73.0 | 1% | ±5% |
| steady.dns.timeouts | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| steady.dns.unexpected | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| steady.edge.cpu_mean | cores | 0.11 | 0.10 | 0.11 | 4% | ±5% |
| steady.edge.cpu_peak_1s | cores | 0.13 | 0.13 | 0.14 | 8% | ±8% |
| steady.edge.rss_peak | MiB | 46.7 | 43.9 | 51.8 | 17% | ±17% |
| steady.edge.write | MiB | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| steady.foreign_cpu | cores | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
