# Workload baseline: 4b93300

- harness: picket-workload/2 (rev 005bad1), inputs picket-workload-feedgen/1 seed 1, profile `standard`, 5 run(s)
- build: commit 4b9330009d7f4b4d2674dbaf73d39e1a010d5569; cargo build --release --locked; rustc 1.100.0 (0ef1bc386 2026-11-09); RUSTFLAGS=
- picket-core: `picket-core 0.1.0` sha256 2a511a75a0368427
- picket-edge: `picket-edge 0.1.0` sha256 e5f975bce810d587
- machine: 4 × Intel(R) Xeon(R) 6975P-C (x86_64), 15701 MiB RAM, kernel 7.0.0-1018-aws, cgroup cpu.max -, memory.max -
- inputs:
  - bench-hot (adblock, 150000 rules, 2751984 bytes) sha256 c1a13c1aeb818ee9ed18173bda9cbd86b91254efd89abef2f5c693dceb21cc74
  - bench-cold (plain, 300000 rules, 4710351 bytes) sha256 b1c71b2e6015ae53a2ddd60e8f1c107e99d785eb4752426617be0eecb68beea7
  - bench-allow (adblock, 2000 rules, 40070 bytes) sha256 f6b378bf62af85dbe9cdcaf74f6bbdc038a29af37e7f9fe54fca628613556dbd
- load average (1 min) at each phase's start → end:
  - run-1: control 4.54→4.18 (foreign 0.00); import 3.84→2.53 (foreign 0.13); steady 2.14→1.35 (foreign 0.00); churn 1.35→0.79 (foreign 0.00); restart 0.79→0.67 (foreign 0.00); saturate 0.67→4.25 (foreign 0.00); drain 4.25→3.75 (foreign 0.00)
  - run-2: control 2.95→2.71 (foreign 0.05); import 2.71→1.78 (foreign 0.01); steady 1.63→0.97 (foreign 0.00); churn 0.97→0.57 (foreign 0.00); restart 0.57→0.48 (foreign 0.00); saturate 0.48→2.88 (foreign 0.00); drain 2.88→2.73 (foreign 0.01)
  - run-3: control 2.67→2.45 (foreign 0.00); import 2.45→1.70 (foreign 0.01); steady 1.44→0.93 (foreign 0.00); churn 0.93→0.79 (foreign 0.00); restart 0.79→0.67 (foreign 0.00); saturate 0.67→4.09 (foreign 0.00); drain 4.09→3.84 (foreign 0.01)
  - run-4: control 4.41→4.05 (foreign 0.00); import 3.81→2.34 (foreign 0.01); steady 2.15→1.30 (foreign 0.00); churn 1.30→0.68 (foreign 0.00); restart 0.68→0.58 (foreign 0.00); saturate 0.58→4.92 (foreign 0.00); drain 4.92→4.31 (foreign 0.01)
  - run-5: control 4.31→3.65 (foreign 0.00); import 3.65→2.32 (foreign 0.01); steady 2.14→1.26 (foreign 0.00); churn 1.26→1.04 (foreign 0.00); restart 0.96→0.81 (foreign 0.00); saturate 0.81→2.87 (foreign 0.00); drain 2.87→2.72 (foreign 0.01)

No phase ran with other processes using more than 0.25 cores on average.

| metric | unit | median | min | max | spread | detectable |
|---|---|---:|---:|---:|---:|---:|
| churn.activation.dns.p99 | µs | 337 | 253 | 418 | 49% | ±49% |
| churn.change.apply | ms | 159 | 156 | 166 | 6% | ±6% |
| churn.change.build | ms | 166 | 155 | 179 | 15% | ±15% |
| churn.change.commit | ms | 51.9 | 47.9 | 52.7 | 9% | ±9% |
| churn.change.config | ms | 303 | 302 | 303 | 0% | ±5% |
| churn.change.debounce | ms | 9975 | 9952 | 9988 | 0% | ±5% |
| churn.change.failed | changes | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| churn.change.ingest | ms | 1872 | 1745 | 1932 | 10% | ±10% |
| churn.change.lane_wait | ms | 0.49 | 0.15 | 0.61 | 95% | ±95% |
| churn.change.save | ms | 28.7 | 28.2 | 30.2 | 7% | ±7% |
| churn.change.total | ms | 12543 | 12429 | 12625 | 2% | ±5% |
| churn.core.cpu_mean | cores | 0.35 | 0.33 | 0.38 | 14% | ±14% |
| churn.core.cpu_peak_1s | cores | 1.27 | 1.20 | 1.35 | 12% | ±12% |
| churn.core.rss_peak | MiB | 181 | 179 | 195 | 9% | ±9% |
| churn.core.write | MiB | 819 | 801 | 824 | 3% | ±5% |
| churn.dns.answered_qps | q/s | 1000 | 1000 | 1000 | 0% | ±5% |
| churn.dns.max | µs | 4924 | 4085 | 4959 | 18% | ±18% |
| churn.dns.p50 | µs | 116 | 111 | 129 | 16% | ±16% |
| churn.dns.p90 | µs | 196 | 187 | 221 | 17% | ±17% |
| churn.dns.p99 | µs | 465 | 408 | 511 | 22% | ±22% |
| churn.dns.p999 | µs | 1949 | 1860 | 2074 | 11% | ±11% |
| churn.dns.refused | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| churn.dns.send_lag_p99 | µs | 72.0 | 69.0 | 73.0 | 6% | ±6% |
| churn.dns.timeouts | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| churn.dns.unexpected | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| churn.edge.cpu_mean | cores | 0.11 | 0.11 | 0.13 | 17% | ±17% |
| churn.edge.cpu_peak_1s | cores | 0.16 | 0.15 | 0.17 | 12% | ±12% |
| churn.edge.rss_peak | MiB | 75.2 | 72.9 | 78.4 | 7% | ±7% |
| churn.edge.write | MiB | 1.51 | 1.51 | 1.51 | 0% | ±5% |
| churn.foreign_cpu | cores | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| control.dns.p50 | µs | 41.0 | 40.0 | 45.0 | 12% | ±12% |
| control.dns.p99 | µs | 222 | 197 | 258 | 27% | ±27% |
| control.dns.p999 | µs | 260 | 238 | 401 | 63% | ±63% |
| control.dns.send_lag_p99 | µs | 69.0 | 57.0 | 73.0 | 23% | ±23% |
| control.dns.timeouts | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| drain.core.cpu_mean | cores | 1.02 | 1.01 | 1.03 | 1% | ±5% |
| drain.core.cpu_peak_1s | cores | 1.52 | 1.44 | 1.64 | 13% | ±13% |
| drain.core.rss_peak | MiB | 85.0 | 84.1 | 87.1 | 3% | ±5% |
| drain.core.write | MiB | 269 | 239 | 282 | 16% | ±16% |
| drain.edge.cpu_mean | cores | 0.00 | 0.00 | 0.00 | 67% | ±67% |
| drain.edge.cpu_peak_1s | cores | 0.04 | 0.04 | 0.06 | 50% | ±50% |
| drain.edge.rss_peak | MiB | 126 | 123 | 132 | 7% | ±7% |
| drain.edge.write | MiB | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| drain.edge_logs_dropped | records | 558706 | 543630 | 577843 | 6% | ±6% |
| drain.foreign_cpu | cores | 0.01 | 0.00 | 0.01 | 155% | ±155% |
| drain.logged_ratio | ratio | 0.31 | 0.30 | 0.33 | 9% | ±9% |
| drain.secs | s | 0.51 | 0.51 | 0.77 | 50% | ±50% |
| end.core_data | MiB | 494 | 486 | 503 | 3% | ±5% |
| end.edge_data | MiB | 12.7 | 12.7 | 12.7 | 0% | ±5% |
| import.core.cpu_mean | cores | 0.75 | 0.74 | 0.75 | 1% | ±5% |
| import.core.cpu_peak_1s | cores | 1.24 | 1.22 | 1.26 | 3% | ±5% |
| import.core.rss_peak | MiB | 161 | 154 | 164 | 6% | ±6% |
| import.core.write | MiB | 1404 | 1397 | 1407 | 1% | ±5% |
| import.edge.cpu_mean | cores | 0.00 | 0.00 | 0.00 | 291% | ±291% |
| import.edge.cpu_peak_1s | cores | 0.03 | 0.01 | 0.13 | 400% | ±400% |
| import.edge.rss_peak | MiB | 22.0 | 21.4 | 31.5 | 46% | ±46% |
| import.edge.write | MiB | 10.6 | 0.34 | 11.4 | 104% | ±104% |
| import.effective_s | s | 38.5 | 37.8 | 39.0 | 3% | ±5% |
| import.foreign_cpu | cores | 0.01 | 0.01 | 0.13 | 1222% | ±1222% |
| import.ingested_s.bench-allow | s | 5.83 | 5.71 | 6.05 | 6% | ±6% |
| import.ingested_s.bench-cold | s | 5.83 | 5.61 | 5.95 | 6% | ±6% |
| import.ingested_s.bench-hot | s | 1.84 | 1.73 | 1.85 | 7% | ±7% |
| import.published_s.bench-allow | s | 37.8 | 37.0 | 38.3 | 3% | ±5% |
| import.published_s.bench-block | s | 36.1 | 35.5 | 36.5 | 3% | ±5% |
| restart.core.cpu_mean | cores | 0.12 | 0.11 | 0.13 | 18% | ±18% |
| restart.core.cpu_peak_1s | cores | 0.27 | 0.23 | 0.34 | 41% | ±41% |
| restart.core.rss_peak | MiB | 181 | 161 | 195 | 18% | ±18% |
| restart.core.write | MiB | 93.7 | 45.8 | 95.7 | 53% | ±53% |
| restart.core_start | ms | 75.1 | 74.7 | 75.5 | 1% | ±5% |
| restart.core_stop | ms | 240 | 230 | 246 | 7% | ±7% |
| restart.dns.answered_qps | q/s | 1000 | 1000 | 1000 | 0% | ±5% |
| restart.dns.max | µs | 2172 | 1941 | 3008 | 49% | ±49% |
| restart.dns.p50 | µs | 108 | 102 | 131 | 27% | ±27% |
| restart.dns.p90 | µs | 190 | 179 | 214 | 18% | ±18% |
| restart.dns.p99 | µs | 310 | 270 | 360 | 29% | ±29% |
| restart.dns.p999 | µs | 1147 | 818 | 1687 | 76% | ±76% |
| restart.dns.refused | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| restart.dns.send_lag_p99 | µs | 70.0 | 59.0 | 71.0 | 17% | ±17% |
| restart.dns.timeouts | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| restart.dns.unexpected | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| restart.edge.cpu_mean | cores | 0.09 | 0.09 | 0.10 | 16% | ±16% |
| restart.edge.cpu_peak_1s | cores | 0.14 | 0.12 | 0.15 | 21% | ±21% |
| restart.edge.rss_peak | MiB | 75.4 | 73.2 | 81.1 | 11% | ±11% |
| restart.edge.write | MiB | 0.00 | 0.00 | 0.14 | 3500% | ±3500% |
| restart.edge_online | ms | 98.7 | 96.6 | 104 | 7% | ±7% |
| restart.foreign_cpu | cores | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| run.core.hwm | MiB | 85.0 | 84.1 | 87.1 | 3% | ±5% |
| run.core.write | MiB | 4307 | 4117 | 4527 | 10% | ±10% |
| run.edge.hwm | MiB | 126 | 123 | 132 | 7% | ±7% |
| run.edge.write | MiB | 13.0 | 13.0 | 13.2 | 1% | ±5% |
| saturate.core.cpu_mean | cores | 1.17 | 1.15 | 1.19 | 3% | ±5% |
| saturate.core.cpu_peak_1s | cores | 1.28 | 1.25 | 1.32 | 5% | ±5% |
| saturate.core.rss_peak | MiB | 81.9 | 81.5 | 83.5 | 2% | ±5% |
| saturate.core.write | MiB | 1423 | 1321 | 1657 | 24% | ±24% |
| saturate.dns.answered_qps | q/s | 48106 | 47179 | 49691 | 5% | ±5% |
| saturate.dns.max | µs | 9970 | 9650 | 11130 | 15% | ±15% |
| saturate.dns.p50 | µs | 1115 | 1079 | 1140 | 5% | ±5% |
| saturate.dns.p90 | µs | 2511 | 2432 | 2551 | 5% | ±5% |
| saturate.dns.p99 | µs | 3969 | 3904 | 4047 | 4% | ±5% |
| saturate.dns.p999 | µs | 5458 | 5370 | 5611 | 4% | ±5% |
| saturate.dns.refused | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| saturate.dns.send_lag_p99 | µs | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| saturate.dns.timeouts | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| saturate.dns.unexpected | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| saturate.edge.cpu_mean | cores | 2.21 | 2.19 | 2.24 | 2% | ±5% |
| saturate.edge.cpu_peak_1s | cores | 2.33 | 2.28 | 2.40 | 5% | ±5% |
| saturate.edge.rss_peak | MiB | 126 | 123 | 132 | 8% | ±8% |
| saturate.edge.write | MiB | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| saturate.foreign_cpu | cores | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| steady.core.cpu_mean | cores | 0.16 | 0.15 | 0.18 | 16% | ±16% |
| steady.core.cpu_peak_1s | cores | 0.22 | 0.20 | 0.23 | 14% | ±14% |
| steady.core.rss_peak | MiB | 155 | 126 | 163 | 24% | ±24% |
| steady.core.write | MiB | 212 | 209 | 213 | 2% | ±5% |
| steady.dns.answered_qps | q/s | 1000 | 1000 | 1000 | 0% | ±5% |
| steady.dns.cold_block.p50 | µs | 90.0 | 85.0 | 111 | 29% | ±29% |
| steady.dns.cold_block.p99 | µs | 263 | 211 | 318 | 41% | ±41% |
| steady.dns.exception.p50 | µs | 110 | 102 | 134 | 29% | ±29% |
| steady.dns.exception.p99 | µs | 287 | 212 | 395 | 64% | ±64% |
| steady.dns.hot_block.p50 | µs | 52.0 | 48.0 | 65.0 | 33% | ±33% |
| steady.dns.hot_block.p99 | µs | 161 | 131 | 186 | 34% | ±34% |
| steady.dns.max | µs | 2878 | 2706 | 4817 | 73% | ±73% |
| steady.dns.miss.p50 | µs | 176 | 163 | 201 | 22% | ±22% |
| steady.dns.miss.p99 | µs | 433 | 378 | 485 | 25% | ±25% |
| steady.dns.p50 | µs | 120 | 112 | 134 | 18% | ±18% |
| steady.dns.p90 | µs | 191 | 181 | 221 | 21% | ±21% |
| steady.dns.p99 | µs | 300 | 294 | 367 | 24% | ±24% |
| steady.dns.p999 | µs | 1363 | 1169 | 1439 | 20% | ±20% |
| steady.dns.popular.p50 | µs | 121 | 114 | 134 | 17% | ±17% |
| steady.dns.popular.p99 | µs | 293 | 285 | 347 | 21% | ±21% |
| steady.dns.refused | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| steady.dns.send_lag_p99 | µs | 72.0 | 72.0 | 73.0 | 1% | ±5% |
| steady.dns.timeouts | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| steady.dns.unexpected | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| steady.edge.cpu_mean | cores | 0.11 | 0.10 | 0.12 | 23% | ±23% |
| steady.edge.cpu_peak_1s | cores | 0.13 | 0.12 | 0.16 | 31% | ±31% |
| steady.edge.rss_peak | MiB | 48.9 | 47.4 | 49.8 | 5% | ±5% |
| steady.edge.write | MiB | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| steady.foreign_cpu | cores | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
