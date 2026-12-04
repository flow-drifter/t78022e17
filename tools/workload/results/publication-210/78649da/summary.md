# Workload baseline: 78649da

- harness: picket-workload/2 (rev 0058eef), inputs picket-workload-feedgen/1 seed 1, profile `standard`, 5 run(s)
- build: commit 78649da7a97e74add12aecbd1756d6248168e981; cargo build --release --locked; rustc 1.100.0 (0ef1bc386 2026-11-09); RUSTFLAGS=
- picket-core: `picket-core 0.1.0` sha256 b3851e78e0cfc381
- picket-edge: `picket-edge 0.1.0` sha256 24e823f964e2bf9a
- machine: 4 × AMD EPYC 9V45 96-Core Processor (x86_64), 18007 MiB RAM, kernel 6.18.64, cgroup cpu.max 400000 100000, memory.max 17179869184
- inputs:
  - bench-hot (adblock, 150000 rules, 2751984 bytes) sha256 c1a13c1aeb818ee9ed18173bda9cbd86b91254efd89abef2f5c693dceb21cc74
  - bench-cold (plain, 300000 rules, 4710351 bytes) sha256 b1c71b2e6015ae53a2ddd60e8f1c107e99d785eb4752426617be0eecb68beea7
  - bench-allow (adblock, 2000 rules, 40070 bytes) sha256 f6b378bf62af85dbe9cdcaf74f6bbdc038a29af37e7f9fe54fca628613556dbd
- load average (1 min) at each phase's start → end:
  - run-1: control 4.51→4.15 (foreign 0.00); import 4.15→1.42 (foreign 0.02); steady 1.20→0.79 (foreign 0.00); churn 0.79→0.88 (foreign 0.00); restart 0.88→0.97 (foreign 0.05); saturate 0.97→2.00 (foreign 0.00); drain 2.00→1.84 (foreign 0.04)
  - run-2: control 3.09→2.84 (foreign 0.00); import 2.61→1.30 (foreign 0.01); steady 1.19→0.78 (foreign 0.00); churn 0.72→0.96 (foreign 0.00); restart 0.96→1.04 (foreign 0.00); saturate 1.04→3.91 (foreign 0.00); drain 3.91→3.46 (foreign 0.03)
  - run-3: control 3.46→3.18 (foreign 0.03); import 2.93→1.28 (foreign 0.01); steady 1.18→0.95 (foreign 0.06); churn 0.95→0.81 (foreign 0.00); restart 0.81→0.84 (foreign 0.11); saturate 0.84→4.59 (foreign 0.00); drain 4.59→4.04 (foreign 0.04)
  - run-4: control 2.58→2.37 (foreign 0.00); import 2.37→1.13 (foreign 0.01); steady 1.10→0.83 (foreign 0.00); churn 0.83→0.64 (foreign 0.00); restart 0.59→0.57 (foreign 0.00); saturate 0.57→4.00 (foreign 0.00); drain 4.00→3.76 (foreign 0.03)
  - run-5: control 3.54→3.26 (foreign 0.01); import 3.26→1.42 (foreign 0.05); steady 1.49→1.04 (foreign 0.00); churn 1.04→0.89 (foreign 0.08); restart 0.89→0.76 (foreign 0.00); saturate 0.76→2.98 (foreign 0.00); drain 2.98→2.82 (foreign 0.11)

No phase ran with other processes using more than 0.25 cores on average.

| metric | unit | median | min | max | spread | detectable |
|---|---|---:|---:|---:|---:|---:|
| churn.activation.dns.p99 | µs | 3354 | 2327 | 7508 | 154% | ±154% |
| churn.change.apply | ms | 204 | 174 | 255 | 40% | ±40% |
| churn.change.build | ms | 1437 | 1400 | 1596 | 14% | ±14% |
| churn.change.commit | ms | 9.62 | 7.65 | 12.3 | 48% | ±48% |
| churn.change.config | ms | 303 | 303 | 304 | 0% | ±5% |
| churn.change.debounce | ms | 9971 | 9965 | 9990 | 0% | ±5% |
| churn.change.failed | changes | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| churn.change.ingest | ms | 1005 | 943 | 1079 | 14% | ±14% |
| churn.change.lane_wait | ms | 143 | 130 | 259 | 91% | ±91% |
| churn.change.save | ms | 165 | 153 | 170 | 10% | ±10% |
| churn.change.total | ms | 13506 | 13475 | 13659 | 1% | ±5% |
| churn.core.cpu_mean | cores | 0.42 | 0.40 | 0.44 | 9% | ±9% |
| churn.core.cpu_peak_1s | cores | 1.39 | 1.28 | 1.45 | 12% | ±12% |
| churn.core.rss_peak | MiB | 130 | 125 | 153 | 22% | ±22% |
| churn.core.write | MiB | 547 | 539 | 555 | 3% | ±5% |
| churn.dns.answered_qps | q/s | 1000 | 1000 | 1000 | 0% | ±5% |
| churn.dns.max | µs | 29555 | 22576 | 66459 | 148% | ±148% |
| churn.dns.p50 | µs | 161 | 146 | 184 | 24% | ±24% |
| churn.dns.p90 | µs | 460 | 325 | 492 | 36% | ±36% |
| churn.dns.p99 | µs | 4041 | 3149 | 6276 | 77% | ±77% |
| churn.dns.p999 | µs | 14946 | 9103 | 34534 | 170% | ±170% |
| churn.dns.refused | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| churn.dns.send_lag_p99 | µs | 1205 | 775 | 1617 | 70% | ±70% |
| churn.dns.timeouts | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| churn.dns.unexpected | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| churn.edge.cpu_mean | cores | 0.14 | 0.12 | 0.15 | 21% | ±21% |
| churn.edge.cpu_peak_1s | cores | 0.24 | 0.21 | 0.44 | 96% | ±96% |
| churn.edge.rss_peak | MiB | 88.8 | 79.3 | 93.2 | 16% | ±16% |
| churn.edge.write | MiB | 1.55 | 1.52 | 1.57 | 3% | ±5% |
| churn.foreign_cpu | cores | 0.00 | 0.00 | 0.08 | 0% | > 0.08 |
| control.dns.p50 | µs | 44.0 | 42.0 | 54.0 | 27% | ±27% |
| control.dns.p99 | µs | 815 | 535 | 1121 | 72% | ±72% |
| control.dns.p999 | µs | 6562 | 3507 | 9179 | 86% | ±86% |
| control.dns.send_lag_p99 | µs | 408 | 187 | 1118 | 228% | ±228% |
| control.dns.timeouts | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| drain.core.cpu_mean | cores | 0.96 | 0.95 | 0.98 | 3% | ±5% |
| drain.core.cpu_peak_1s | cores | 1.34 | 1.12 | 1.34 | 16% | ±16% |
| drain.core.rss_peak | MiB | 81.1 | 79.6 | 84.0 | 5% | ±5% |
| drain.core.write | MiB | 226 | 187 | 257 | 31% | ±31% |
| drain.edge.cpu_mean | cores | 0.00 | 0.00 | 0.01 | 67% | ±67% |
| drain.edge.cpu_peak_1s | cores | 0.04 | 0.04 | 0.08 | 100% | ±100% |
| drain.edge.rss_peak | MiB | 127 | 120 | 140 | 15% | ±15% |
| drain.edge.write | MiB | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| drain.edge_logs_dropped | records | 663743 | 600504 | 691874 | 14% | ±14% |
| drain.foreign_cpu | cores | 0.04 | 0.03 | 0.11 | 207% | ±207% |
| drain.logged_ratio | ratio | 0.26 | 0.25 | 0.29 | 14% | ±14% |
| drain.secs | s | 0.78 | 0.77 | 1.08 | 40% | ±40% |
| end.core_data | MiB | 202 | 197 | 204 | 4% | ±5% |
| end.edge_data | MiB | 12.7 | 12.7 | 12.7 | 0% | ±5% |
| import.core.cpu_mean | cores | 0.94 | 0.94 | 0.96 | 2% | ±5% |
| import.core.cpu_peak_1s | cores | 1.60 | 1.56 | 1.62 | 4% | ±5% |
| import.core.rss_peak | MiB | 121 | 111 | 134 | 19% | ±19% |
| import.core.write | MiB | 137 | 136 | 138 | 1% | ±5% |
| import.edge.cpu_mean | cores | 0.00 | 0.00 | 0.00 | 75% | ±75% |
| import.edge.cpu_peak_1s | cores | 0.07 | 0.06 | 0.10 | 57% | ±57% |
| import.edge.rss_peak | MiB | 28.1 | 26.5 | 32.1 | 20% | ±20% |
| import.edge.write | MiB | 11.4 | 11.4 | 11.4 | 0% | ±5% |
| import.effective_s | s | 130 | 130 | 139 | 7% | ±7% |
| import.foreign_cpu | cores | 0.01 | 0.01 | 0.05 | 312% | ±312% |
| import.ingested_s.bench-allow | s | 3.67 | 3.52 | 6.55 | 82% | ±82% |
| import.ingested_s.bench-cold | s | 3.67 | 3.52 | 6.44 | 79% | ±79% |
| import.ingested_s.bench-hot | s | 1.42 | 1.34 | 1.67 | 23% | ±23% |
| import.published_s.bench-allow | s | 130 | 129 | 139 | 7% | ±7% |
| import.published_s.bench-block | s | 129 | 128 | 138 | 7% | ±7% |
| restart.core.cpu_mean | cores | 0.14 | 0.14 | 0.17 | 24% | ±24% |
| restart.core.cpu_peak_1s | cores | 0.30 | 0.29 | 0.43 | 47% | ±47% |
| restart.core.rss_peak | MiB | 130 | 125 | 153 | 21% | ±21% |
| restart.core.write | MiB | 93.6 | 91.9 | 95.0 | 3% | ±5% |
| restart.core_start | ms | 77.6 | 74.9 | 85.3 | 13% | ±13% |
| restart.core_stop | ms | 232 | 227 | 240 | 6% | ±6% |
| restart.dns.answered_qps | q/s | 1000 | 1000 | 1000 | 0% | ±5% |
| restart.dns.max | µs | 19468 | 13201 | 32906 | 101% | ±101% |
| restart.dns.p50 | µs | 146 | 140 | 173 | 23% | ±23% |
| restart.dns.p90 | µs | 343 | 268 | 579 | 91% | ±91% |
| restart.dns.p99 | µs | 4307 | 3087 | 6401 | 77% | ±77% |
| restart.dns.p999 | µs | 13002 | 7129 | 25108 | 138% | ±138% |
| restart.dns.refused | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| restart.dns.send_lag_p99 | µs | 781 | 364 | 4141 | 484% | ±484% |
| restart.dns.timeouts | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| restart.dns.unexpected | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| restart.edge.cpu_mean | cores | 0.11 | 0.10 | 0.15 | 44% | ±44% |
| restart.edge.cpu_peak_1s | cores | 0.19 | 0.16 | 0.31 | 79% | ±79% |
| restart.edge.rss_peak | MiB | 92.4 | 79.5 | 97.9 | 20% | ±20% |
| restart.edge.write | MiB | 0.18 | 0.00 | 0.19 | 104% | ±104% |
| restart.edge_online | ms | 102 | 96.9 | 116 | 19% | ±19% |
| restart.foreign_cpu | cores | 0.00 | 0.00 | 0.11 | 0% | > 0.11 |
| run.core.hwm | MiB | 81.1 | 79.6 | 84.0 | 5% | ±5% |
| run.core.write | MiB | 2486 | 2451 | 2583 | 5% | ±5% |
| run.edge.hwm | MiB | 127 | 120 | 140 | 15% | ±15% |
| run.edge.write | MiB | 13.3 | 13.1 | 13.4 | 2% | ±5% |
| saturate.core.cpu_mean | cores | 1.02 | 1.02 | 1.09 | 7% | ±7% |
| saturate.core.cpu_peak_1s | cores | 1.13 | 1.13 | 1.20 | 6% | ±6% |
| saturate.core.rss_peak | MiB | 80.1 | 79.4 | 81.1 | 2% | ±5% |
| saturate.core.write | MiB | 1204 | 1142 | 1325 | 15% | ±15% |
| saturate.dns.answered_qps | q/s | 52691 | 49617 | 54984 | 10% | ±10% |
| saturate.dns.max | µs | 34212 | 27960 | 38165 | 30% | ±30% |
| saturate.dns.p50 | µs | 905 | 873 | 963 | 10% | ±10% |
| saturate.dns.p90 | µs | 2223 | 2154 | 2426 | 12% | ±12% |
| saturate.dns.p99 | µs | 6011 | 5592 | 6149 | 9% | ±9% |
| saturate.dns.p999 | µs | 14154 | 12882 | 15514 | 19% | ±19% |
| saturate.dns.refused | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| saturate.dns.send_lag_p99 | µs | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| saturate.dns.timeouts | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| saturate.dns.unexpected | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| saturate.edge.cpu_mean | cores | 2.50 | 2.40 | 2.51 | 4% | ±5% |
| saturate.edge.cpu_peak_1s | cores | 2.64 | 2.56 | 2.70 | 5% | ±5% |
| saturate.edge.rss_peak | MiB | 127 | 120 | 139 | 15% | ±15% |
| saturate.edge.write | MiB | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| saturate.foreign_cpu | cores | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| steady.core.cpu_mean | cores | 0.18 | 0.17 | 0.20 | 16% | ±16% |
| steady.core.cpu_peak_1s | cores | 0.28 | 0.27 | 0.60 | 119% | ±119% |
| steady.core.rss_peak | MiB | 121 | 111 | 135 | 19% | ±19% |
| steady.core.write | MiB | 210 | 209 | 212 | 2% | ±5% |
| steady.dns.answered_qps | q/s | 1000 | 1000 | 1000 | 0% | ±5% |
| steady.dns.cold_block.p50 | µs | 126 | 121 | 136 | 12% | ±12% |
| steady.dns.cold_block.p99 | µs | 3338 | 1881 | 7856 | 179% | ±179% |
| steady.dns.exception.p50 | µs | 122 | 119 | 130 | 9% | ±9% |
| steady.dns.exception.p99 | µs | 6132 | 1437 | 10468 | 147% | ±147% |
| steady.dns.hot_block.p50 | µs | 61.0 | 59.0 | 65.0 | 10% | ±10% |
| steady.dns.hot_block.p99 | µs | 2369 | 1317 | 4698 | 143% | ±143% |
| steady.dns.max | µs | 21080 | 12174 | 77152 | 308% | ±308% |
| steady.dns.miss.p50 | µs | 201 | 188 | 217 | 14% | ±14% |
| steady.dns.miss.p99 | µs | 4372 | 2954 | 9942 | 160% | ±160% |
| steady.dns.p50 | µs | 141 | 131 | 156 | 18% | ±18% |
| steady.dns.p90 | µs | 296 | 260 | 355 | 32% | ±32% |
| steady.dns.p99 | µs | 3533 | 2412 | 6046 | 103% | ±103% |
| steady.dns.p999 | µs | 12441 | 6535 | 43911 | 300% | ±300% |
| steady.dns.popular.p50 | µs | 140 | 132 | 155 | 16% | ±16% |
| steady.dns.popular.p99 | µs | 3370 | 2445 | 5224 | 82% | ±82% |
| steady.dns.refused | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| steady.dns.send_lag_p99 | µs | 577 | 357 | 995 | 111% | ±111% |
| steady.dns.timeouts | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| steady.dns.unexpected | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| steady.edge.cpu_mean | cores | 0.12 | 0.11 | 0.14 | 28% | ±28% |
| steady.edge.cpu_peak_1s | cores | 0.22 | 0.16 | 0.72 | 254% | ±254% |
| steady.edge.rss_peak | MiB | 55.1 | 50.3 | 55.8 | 10% | ±10% |
| steady.edge.write | MiB | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| steady.foreign_cpu | cores | 0.00 | 0.00 | 0.06 | 0% | > 0.06 |
