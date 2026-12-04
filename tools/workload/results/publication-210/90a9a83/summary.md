# Workload baseline: 90a9a83

- harness: picket-workload/2 (rev 0058eef), inputs picket-workload-feedgen/1 seed 1, profile `standard`, 5 run(s)
- build: commit 90a9a8364e1f12abc14591997b261fa7e3a85944; cargo build --release --locked; rustc 1.100.0 (0ef1bc386 2026-11-09); RUSTFLAGS=
- picket-core: `picket-core 0.1.0` sha256 bd40617a1f2bb74b
- picket-edge: `picket-edge 0.1.0` sha256 7ba3635c63a42d9c
- machine: 4 × AMD EPYC 9V45 96-Core Processor (x86_64), 18007 MiB RAM, kernel 6.18.64, cgroup cpu.max 400000 100000, memory.max 17179869184
- inputs:
  - bench-hot (adblock, 150000 rules, 2751984 bytes) sha256 c1a13c1aeb818ee9ed18173bda9cbd86b91254efd89abef2f5c693dceb21cc74
  - bench-cold (plain, 300000 rules, 4710351 bytes) sha256 b1c71b2e6015ae53a2ddd60e8f1c107e99d785eb4752426617be0eecb68beea7
  - bench-allow (adblock, 2000 rules, 40070 bytes) sha256 f6b378bf62af85dbe9cdcaf74f6bbdc038a29af37e7f9fe54fca628613556dbd
- load average (1 min) at each phase's start → end:
  - run-1: control 2.62→2.41 (foreign 0.01); import 2.22→1.57 (foreign 0.02); steady 1.76→1.55 (foreign 0.22); churn 1.55→1.04 (foreign 0.00); restart 1.04→0.88 (foreign 0.00); saturate 0.88→2.99 (foreign 0.00); drain 2.99→2.76 (foreign 0.04)
  - run-2: control 3.85→3.62 (foreign 0.00); import 3.62→2.48 (foreign 0.03); steady 2.28→1.79 (foreign 0.00); churn 1.64→0.97 (foreign 0.00); restart 0.97→1.06 (foreign 0.00); saturate 1.06→3.37 (foreign 0.00); drain 3.37→3.08 (foreign 0.03)
  - run-3: control 4.04→3.72 (foreign 0.00); import 3.42→2.34 (foreign 0.02); steady 2.06→1.38 (foreign 0.00); churn 1.38→1.27 (foreign 0.00); restart 1.27→1.30 (foreign 0.00); saturate 1.30→5.57 (foreign 0.00); drain 5.57→5.20 (foreign 0.05)
  - run-4: control 4.86→4.47 (foreign 0.02); import 4.20→2.94 (foreign 0.03); steady 2.49→1.83 (foreign 0.00); churn 1.83→1.48 (foreign 0.00); restart 1.48→1.32 (foreign 0.00); saturate 1.22→2.60 (foreign 0.00); drain 2.87→2.72 (foreign 0.04)
  - run-5: control 2.67→2.46 (foreign 0.01); import 2.26→1.64 (foreign 0.06); steady 1.51→1.07 (foreign 0.00); churn 1.07→0.68 (foreign 0.00); restart 0.68→0.95 (foreign 0.07); saturate 0.95→3.55 (foreign 0.00); drain 3.55→3.16 (foreign 0.06)

No phase ran with other processes using more than 0.25 cores on average.

| metric | unit | median | min | max | spread | detectable |
|---|---|---:|---:|---:|---:|---:|
| churn.activation.dns.p99 | µs | 2751 | 2019 | 3443 | 52% | ±52% |
| churn.change.apply | ms | 218 | 203 | 272 | 32% | ±32% |
| churn.change.build | ms | 355 | 312 | 391 | 22% | ±22% |
| churn.change.commit | ms | 8.75 | 7.54 | 8.95 | 16% | ±16% |
| churn.change.config | ms | 303 | 303 | 304 | 0% | ±5% |
| churn.change.debounce | ms | 9972 | 9962 | 9987 | 0% | ±5% |
| churn.change.failed | changes | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| churn.change.ingest | ms | 1020 | 944 | 1045 | 10% | ±10% |
| churn.change.lane_wait | ms | 0.76 | 0.45 | 1.63 | 156% | ±156% |
| churn.change.save | ms | 156 | 149 | 179 | 20% | ±20% |
| churn.change.total | ms | 12032 | 11945 | 12145 | 2% | ±5% |
| churn.core.cpu_mean | cores | 0.36 | 0.34 | 0.37 | 7% | ±7% |
| churn.core.cpu_peak_1s | cores | 1.27 | 1.25 | 1.35 | 8% | ±8% |
| churn.core.rss_peak | MiB | 144 | 136 | 145 | 7% | ±7% |
| churn.core.write | MiB | 501 | 497 | 507 | 2% | ±5% |
| churn.dns.answered_qps | q/s | 1000 | 1000 | 1000 | 0% | ±5% |
| churn.dns.max | µs | 37265 | 31962 | 41459 | 25% | ±25% |
| churn.dns.p50 | µs | 150 | 144 | 156 | 8% | ±8% |
| churn.dns.p90 | µs | 371 | 330 | 534 | 55% | ±55% |
| churn.dns.p99 | µs | 3739 | 2814 | 6273 | 93% | ±93% |
| churn.dns.p999 | µs | 12341 | 7749 | 23380 | 127% | ±127% |
| churn.dns.refused | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| churn.dns.send_lag_p99 | µs | 843 | 617 | 1284 | 79% | ±79% |
| churn.dns.timeouts | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| churn.dns.unexpected | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| churn.edge.cpu_mean | cores | 0.13 | 0.12 | 0.14 | 12% | ±12% |
| churn.edge.cpu_peak_1s | cores | 0.22 | 0.20 | 0.51 | 139% | ±139% |
| churn.edge.rss_peak | MiB | 85.9 | 84.3 | 94.7 | 12% | ±12% |
| churn.edge.write | MiB | 1.56 | 1.54 | 1.57 | 2% | ±5% |
| churn.foreign_cpu | cores | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| control.dns.p50 | µs | 47.0 | 45.0 | 71.0 | 55% | ±55% |
| control.dns.p99 | µs | 635 | 317 | 1129 | 128% | ±128% |
| control.dns.p999 | µs | 6078 | 2074 | 9480 | 122% | ±122% |
| control.dns.send_lag_p99 | µs | 299 | 180 | 466 | 96% | ±96% |
| control.dns.timeouts | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| drain.core.cpu_mean | cores | 0.97 | 0.97 | 0.98 | 2% | ±5% |
| drain.core.cpu_peak_1s | cores | 1.34 | 1.32 | 1.40 | 6% | ±6% |
| drain.core.rss_peak | MiB | 85.5 | 82.9 | 87.4 | 5% | ±5% |
| drain.core.write | MiB | 242 | 213 | 254 | 17% | ±17% |
| drain.edge.cpu_mean | cores | 0.00 | 0.00 | 0.01 | 70% | ±70% |
| drain.edge.cpu_peak_1s | cores | 0.04 | 0.02 | 0.08 | 150% | ±150% |
| drain.edge.rss_peak | MiB | 124 | 114 | 138 | 20% | ±20% |
| drain.edge.write | MiB | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| drain.edge_logs_dropped | records | 632014 | 577702 | 691675 | 18% | ±18% |
| drain.foreign_cpu | cores | 0.04 | 0.03 | 0.06 | 66% | ±66% |
| drain.logged_ratio | ratio | 0.26 | 0.25 | 0.27 | 9% | ±9% |
| drain.secs | s | 0.78 | 0.77 | 1.04 | 35% | ±35% |
| end.core_data | MiB | 196 | 185 | 204 | 9% | ±9% |
| end.edge_data | MiB | 12.7 | 12.7 | 12.7 | 0% | ±5% |
| import.core.cpu_mean | cores | 0.70 | 0.70 | 0.72 | 3% | ±5% |
| import.core.cpu_peak_1s | cores | 1.54 | 1.50 | 1.60 | 6% | ±6% |
| import.core.rss_peak | MiB | 126 | 122 | 140 | 14% | ±14% |
| import.core.write | MiB | 136 | 127 | 137 | 7% | ±7% |
| import.edge.cpu_mean | cores | 0.01 | 0.00 | 0.01 | 64% | ±64% |
| import.edge.cpu_peak_1s | cores | 0.13 | 0.09 | 0.18 | 70% | ±70% |
| import.edge.rss_peak | MiB | 31.9 | 28.7 | 34.3 | 17% | ±17% |
| import.edge.write | MiB | 11.4 | 11.4 | 11.4 | 1% | ±5% |
| import.effective_s | s | 31.6 | 31.2 | 33.0 | 6% | ±6% |
| import.foreign_cpu | cores | 0.03 | 0.02 | 0.06 | 144% | ±144% |
| import.ingested_s.bench-allow | s | 3.63 | 3.35 | 4.08 | 20% | ±20% |
| import.ingested_s.bench-cold | s | 3.63 | 3.35 | 4.08 | 20% | ±20% |
| import.ingested_s.bench-hot | s | 1.43 | 1.36 | 1.58 | 16% | ±16% |
| import.published_s.bench-allow | s | 30.7 | 30.5 | 32.1 | 5% | ±5% |
| import.published_s.bench-block | s | 30.1 | 30.1 | 31.6 | 5% | ±5% |
| restart.core.cpu_mean | cores | 0.15 | 0.14 | 0.17 | 22% | ±22% |
| restart.core.cpu_peak_1s | cores | 0.33 | 0.30 | 0.37 | 22% | ±22% |
| restart.core.rss_peak | MiB | 144 | 136 | 145 | 7% | ±7% |
| restart.core.write | MiB | 93.4 | 93.1 | 97.4 | 5% | ±5% |
| restart.core_start | ms | 79.9 | 76.4 | 82.7 | 8% | ±8% |
| restart.core_stop | ms | 229 | 226 | 232 | 2% | ±5% |
| restart.dns.answered_qps | q/s | 1000 | 1000 | 1000 | 0% | ±5% |
| restart.dns.max | µs | 20729 | 13614 | 43119 | 142% | ±142% |
| restart.dns.p50 | µs | 158 | 134 | 171 | 23% | ±23% |
| restart.dns.p90 | µs | 401 | 250 | 519 | 67% | ±67% |
| restart.dns.p99 | µs | 3589 | 2452 | 6469 | 112% | ±112% |
| restart.dns.p999 | µs | 12506 | 7768 | 20344 | 101% | ±101% |
| restart.dns.refused | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| restart.dns.send_lag_p99 | µs | 1421 | 385 | 2554 | 153% | ±153% |
| restart.dns.timeouts | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| restart.dns.unexpected | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| restart.edge.cpu_mean | cores | 0.12 | 0.09 | 0.14 | 38% | ±38% |
| restart.edge.cpu_peak_1s | cores | 0.19 | 0.15 | 0.30 | 79% | ±79% |
| restart.edge.rss_peak | MiB | 90.2 | 85.4 | 96.8 | 13% | ±13% |
| restart.edge.write | MiB | 0.19 | 0.00 | 0.21 | 110% | ±110% |
| restart.edge_online | ms | 105 | 100.0 | 109 | 9% | ±9% |
| restart.foreign_cpu | cores | 0.00 | 0.00 | 0.07 | 0% | > 0.07 |
| run.core.hwm | MiB | 85.5 | 82.9 | 87.4 | 5% | ±5% |
| run.core.write | MiB | 2425 | 2237 | 2526 | 12% | ±12% |
| run.edge.hwm | MiB | 124 | 114 | 138 | 20% | ±20% |
| run.edge.write | MiB | 13.3 | 13.2 | 13.3 | 1% | ±5% |
| saturate.core.cpu_mean | cores | 1.04 | 1.00 | 1.08 | 7% | ±7% |
| saturate.core.cpu_peak_1s | cores | 1.16 | 1.11 | 1.17 | 5% | ±5% |
| saturate.core.rss_peak | MiB | 82.9 | 82.6 | 83.9 | 2% | ±5% |
| saturate.core.write | MiB | 1161 | 1022 | 1270 | 21% | ±21% |
| saturate.dns.answered_qps | q/s | 50770 | 46029 | 55233 | 18% | ±18% |
| saturate.dns.max | µs | 49198 | 30397 | 70160 | 81% | ±81% |
| saturate.dns.p50 | µs | 928 | 860 | 1012 | 16% | ±16% |
| saturate.dns.p90 | µs | 2349 | 2136 | 2578 | 19% | ±19% |
| saturate.dns.p99 | µs | 6125 | 5717 | 7140 | 23% | ±23% |
| saturate.dns.p999 | µs | 14487 | 13706 | 16028 | 16% | ±16% |
| saturate.dns.refused | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| saturate.dns.send_lag_p99 | µs | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| saturate.dns.timeouts | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| saturate.dns.unexpected | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| saturate.edge.cpu_mean | cores | 2.48 | 2.42 | 2.49 | 3% | ±5% |
| saturate.edge.cpu_peak_1s | cores | 2.62 | 2.56 | 2.70 | 5% | ±5% |
| saturate.edge.rss_peak | MiB | 124 | 112 | 137 | 20% | ±20% |
| saturate.edge.write | MiB | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| saturate.foreign_cpu | cores | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| steady.core.cpu_mean | cores | 0.18 | 0.18 | 0.20 | 12% | ±12% |
| steady.core.cpu_peak_1s | cores | 0.34 | 0.26 | 0.34 | 24% | ±24% |
| steady.core.rss_peak | MiB | 123 | 122 | 141 | 15% | ±15% |
| steady.core.write | MiB | 211 | 211 | 212 | 1% | ±5% |
| steady.dns.answered_qps | q/s | 1000 | 1000 | 1000 | 0% | ±5% |
| steady.dns.cold_block.p50 | µs | 132 | 127 | 148 | 16% | ±16% |
| steady.dns.cold_block.p99 | µs | 2570 | 2461 | 3426 | 38% | ±38% |
| steady.dns.exception.p50 | µs | 128 | 122 | 147 | 20% | ±20% |
| steady.dns.exception.p99 | µs | 2758 | 1808 | 2837 | 37% | ±37% |
| steady.dns.hot_block.p50 | µs | 63.0 | 57.0 | 67.0 | 16% | ±16% |
| steady.dns.hot_block.p99 | µs | 1838 | 1560 | 2280 | 39% | ±39% |
| steady.dns.max | µs | 24528 | 18273 | 42478 | 99% | ±99% |
| steady.dns.miss.p50 | µs | 216 | 202 | 223 | 10% | ±10% |
| steady.dns.miss.p99 | µs | 3709 | 3252 | 4687 | 39% | ±39% |
| steady.dns.p50 | µs | 149 | 139 | 164 | 17% | ±17% |
| steady.dns.p90 | µs | 298 | 290 | 327 | 12% | ±12% |
| steady.dns.p99 | µs | 3000 | 2716 | 3684 | 32% | ±32% |
| steady.dns.p999 | µs | 9230 | 8697 | 18210 | 103% | ±103% |
| steady.dns.popular.p50 | µs | 148 | 141 | 164 | 16% | ±16% |
| steady.dns.popular.p99 | µs | 3059 | 2790 | 3602 | 27% | ±27% |
| steady.dns.refused | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| steady.dns.send_lag_p99 | µs | 664 | 582 | 715 | 20% | ±20% |
| steady.dns.timeouts | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| steady.dns.unexpected | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| steady.edge.cpu_mean | cores | 0.12 | 0.11 | 0.13 | 12% | ±12% |
| steady.edge.cpu_peak_1s | cores | 0.19 | 0.18 | 0.26 | 42% | ±42% |
| steady.edge.rss_peak | MiB | 54.8 | 50.7 | 57.8 | 13% | ±13% |
| steady.edge.write | MiB | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| steady.foreign_cpu | cores | 0.00 | 0.00 | 0.22 | 0% | > 0.22 |
