# Workload baseline: 78649da

- harness: picket-workload/2 (rev 005bad1), inputs picket-workload-feedgen/1 seed 1, profile `standard`, 5 run(s)
- build: commit 78649da7a97e74add12aecbd1756d6248168e981; cargo build --release --locked; rustc 1.100.0 (0ef1bc386 2026-11-09); RUSTFLAGS=
- picket-core: `picket-core 0.1.0` sha256 d2deb46702be1ca7
- picket-edge: `picket-edge 0.1.0` sha256 2d5e5e502579093a
- machine: 4 × INTEL(R) XEON(R) PLATINUM 8573C (x86_64), 18007 MiB RAM, kernel 6.18.57, cgroup cpu.max 400000 100000, memory.max 17179869184
- inputs:
  - bench-hot (adblock, 150000 rules, 2751984 bytes) sha256 c1a13c1aeb818ee9ed18173bda9cbd86b91254efd89abef2f5c693dceb21cc74
  - bench-cold (plain, 300000 rules, 4710351 bytes) sha256 b1c71b2e6015ae53a2ddd60e8f1c107e99d785eb4752426617be0eecb68beea7
  - bench-allow (adblock, 2000 rules, 40070 bytes) sha256 f6b378bf62af85dbe9cdcaf74f6bbdc038a29af37e7f9fe54fca628613556dbd
- load average (1 min) at each phase's start → end:
  - run-1: control 3.68→3.39 (foreign 0.05); import 3.19→1.20 (foreign 0.05); steady 1.16→1.11 (foreign 0.12); churn 1.11→1.41 (foreign 0.00); restart 1.41→1.27 (foreign 0.00); saturate 1.27→2.91 (foreign 0.04); drain 2.91→2.62 (foreign 0.06)
  - run-2: control 4.00→3.68 (foreign 0.17); import 3.68→1.10 (foreign 0.03); steady 1.01→0.70 (foreign 0.00); churn 0.70→2.12 (foreign 0.21); restart 1.95→1.80 (foreign 0.25); saturate 1.80→5.75 (foreign 0.03); drain 5.75→5.37 (foreign 0.04)
  - run-3: control 2.26→1.91 (foreign 0.13); import 1.91→1.09 (foreign 0.02); steady 1.01→0.73 (foreign 0.01); churn 0.73→1.00 (foreign 0.00); restart 1.00→0.85 (foreign 0.07); saturate 0.85→2.24 (foreign 0.06); drain 2.24→2.05 (foreign 0.05)
  - run-4: control 2.05→1.73 (foreign 0.01); import 1.73→1.19 (foreign 0.04); steady 1.10→0.82 (foreign 0.04); churn 0.82→0.97 (foreign 0.01); restart 0.97→0.89 (foreign 0.00); saturate 0.89→3.78 (foreign 0.08); drain 3.78→3.35 (foreign 0.02)
  - run-5: control 3.50→3.22 (foreign 0.03); import 2.96→1.16 (foreign 0.03); steady 1.06→1.01 (foreign 0.05); churn 1.01→1.18 (foreign 0.00); restart 1.18→1.07 (foreign 0.00); saturate 1.07→3.61 (foreign 0.07); drain 3.61→3.48 (foreign 0.05)

No phase ran with other processes using more than 0.25 cores on average.

| metric | unit | median | min | max | spread | detectable |
|---|---|---:|---:|---:|---:|---:|
| churn.activation.dns.p99 | µs | 4343 | 3698 | 6959 | 75% | ±75% |
| churn.change.apply | ms | 279 | 240 | 303 | 22% | ±22% |
| churn.change.build | ms | 3140 | 2716 | 3410 | 22% | ±22% |
| churn.change.commit | ms | 13.4 | 13.1 | 19.5 | 48% | ±48% |
| churn.change.config | ms | 304 | 303 | 306 | 1% | ±5% |
| churn.change.debounce | ms | 9974 | 9950 | 9988 | 0% | ±5% |
| churn.change.failed | changes | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| churn.change.ingest | ms | 1292 | 1236 | 1409 | 13% | ±13% |
| churn.change.lane_wait | ms | 271 | 248 | 292 | 16% | ±16% |
| churn.change.save | ms | 251 | 244 | 332 | 35% | ±35% |
| churn.change.total | ms | 16028 | 15558 | 16396 | 5% | ±5% |
| churn.core.cpu_mean | cores | 0.70 | 0.67 | 0.78 | 15% | ±15% |
| churn.core.cpu_peak_1s | cores | 1.74 | 1.57 | 1.89 | 18% | ±18% |
| churn.core.rss_peak | MiB | 136 | 129 | 156 | 20% | ±20% |
| churn.core.write | MiB | 621 | 616 | 643 | 4% | ±5% |
| churn.dns.answered_qps | q/s | 1000 | 1000 | 1000 | 0% | ±5% |
| churn.dns.max | µs | 107691 | 89426 | 164612 | 70% | ±70% |
| churn.dns.p50 | µs | 277 | 246 | 329 | 30% | ±30% |
| churn.dns.p90 | µs | 1146 | 833 | 2161 | 116% | ±116% |
| churn.dns.p99 | µs | 5689 | 4903 | 18471 | 238% | ±238% |
| churn.dns.p999 | µs | 42042 | 21790 | 98041 | 181% | ±181% |
| churn.dns.refused | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| churn.dns.send_lag_p99 | µs | 2372 | 1761 | 34717 | 1389% | ±1389% |
| churn.dns.timeouts | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| churn.dns.unexpected | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| churn.edge.cpu_mean | cores | 0.23 | 0.21 | 0.28 | 32% | ±32% |
| churn.edge.cpu_peak_1s | cores | 0.46 | 0.33 | 0.73 | 87% | ±87% |
| churn.edge.rss_peak | MiB | 98.1 | 92.0 | 102 | 10% | ±10% |
| churn.edge.write | MiB | 1.52 | 1.51 | 1.52 | 1% | ±5% |
| churn.foreign_cpu | cores | 0.00 | 0.00 | 0.21 | 11567% | ±11567% |
| control.dns.p50 | µs | 63.0 | 58.0 | 77.0 | 30% | ±30% |
| control.dns.p99 | µs | 1370 | 691 | 20182 | 1423% | ±1423% |
| control.dns.p999 | µs | 9162 | 1986 | 72049 | 765% | ±765% |
| control.dns.send_lag_p99 | µs | 4221 | 605 | 38022 | 886% | ±886% |
| control.dns.timeouts | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| drain.core.cpu_mean | cores | 1.01 | 1.00 | 1.02 | 2% | ±5% |
| drain.core.cpu_peak_1s | cores | 1.49 | 1.38 | 1.54 | 11% | ±11% |
| drain.core.rss_peak | MiB | 81.2 | 80.1 | 84.5 | 5% | ±5% |
| drain.core.write | MiB | 160 | 147 | 174 | 17% | ±17% |
| drain.edge.cpu_mean | cores | 0.01 | 0.00 | 0.01 | 50% | ±50% |
| drain.edge.cpu_peak_1s | cores | 0.06 | 0.04 | 0.08 | 67% | ±67% |
| drain.edge.rss_peak | MiB | 125 | 117 | 133 | 12% | ±12% |
| drain.edge.write | MiB | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| drain.edge_logs_dropped | records | 239714 | 219443 | 258839 | 16% | ±16% |
| drain.foreign_cpu | cores | 0.05 | 0.02 | 0.06 | 65% | ±65% |
| drain.logged_ratio | ratio | 0.45 | 0.43 | 0.48 | 11% | ±11% |
| drain.secs | s | 1.04 | 1.03 | 1.06 | 2% | ±5% |
| end.core_data | MiB | 179 | 178 | 184 | 3% | ±5% |
| end.edge_data | MiB | 12.7 | 12.7 | 12.7 | 0% | ±5% |
| import.core.cpu_mean | cores | 0.99 | 0.98 | 0.99 | 1% | ±5% |
| import.core.cpu_peak_1s | cores | 1.67 | 1.54 | 1.74 | 12% | ±12% |
| import.core.rss_peak | MiB | 123 | 116 | 142 | 21% | ±21% |
| import.core.write | MiB | 139 | 138 | 143 | 4% | ±5% |
| import.edge.cpu_mean | cores | 0.00 | 0.00 | 0.00 | 41% | ±41% |
| import.edge.cpu_peak_1s | cores | 0.17 | 0.16 | 0.23 | 40% | ±40% |
| import.edge.rss_peak | MiB | 29.7 | 28.5 | 47.0 | 62% | ±62% |
| import.edge.write | MiB | 11.4 | 11.4 | 11.4 | 1% | ±5% |
| import.effective_s | s | 259 | 238 | 263 | 10% | ±10% |
| import.foreign_cpu | cores | 0.03 | 0.02 | 0.05 | 70% | ±70% |
| import.ingested_s.bench-allow | s | 4.65 | 4.30 | 5.85 | 33% | ±33% |
| import.ingested_s.bench-cold | s | 4.65 | 4.31 | 5.85 | 33% | ±33% |
| import.ingested_s.bench-hot | s | 1.82 | 1.72 | 2.35 | 35% | ±35% |
| import.published_s.bench-allow | s | 258 | 237 | 262 | 10% | ±10% |
| import.published_s.bench-block | s | 257 | 236 | 261 | 10% | ±10% |
| restart.core.cpu_mean | cores | 0.26 | 0.24 | 0.27 | 9% | ±9% |
| restart.core.cpu_peak_1s | cores | 0.61 | 0.57 | 0.63 | 10% | ±10% |
| restart.core.rss_peak | MiB | 135 | 129 | 156 | 20% | ±20% |
| restart.core.write | MiB | 97.9 | 95.9 | 100 | 4% | ±5% |
| restart.core_start | ms | 139 | 91.0 | 150 | 42% | ±42% |
| restart.core_stop | ms | 241 | 233 | 261 | 12% | ±12% |
| restart.dns.answered_qps | q/s | 1000 | 1000 | 1000 | 0% | ±5% |
| restart.dns.max | µs | 35278 | 7890 | 93286 | 242% | ±242% |
| restart.dns.p50 | µs | 261 | 227 | 291 | 25% | ±25% |
| restart.dns.p90 | µs | 843 | 527 | 1082 | 66% | ±66% |
| restart.dns.p99 | µs | 4028 | 2639 | 4856 | 55% | ±55% |
| restart.dns.p999 | µs | 8078 | 5239 | 27376 | 274% | ±274% |
| restart.dns.refused | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| restart.dns.send_lag_p99 | µs | 1039 | 644 | 6498 | 563% | ±563% |
| restart.dns.timeouts | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| restart.dns.unexpected | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| restart.edge.cpu_mean | cores | 0.18 | 0.16 | 0.21 | 29% | ±29% |
| restart.edge.cpu_peak_1s | cores | 0.28 | 0.22 | 0.39 | 61% | ±61% |
| restart.edge.rss_peak | MiB | 98.8 | 95.3 | 104 | 9% | ±9% |
| restart.edge.write | MiB | 0.00 | 0.00 | 0.18 | 0% | > 0.18 |
| restart.edge_online | ms | 182 | 123 | 197 | 41% | ±41% |
| restart.foreign_cpu | cores | 0.00 | 0.00 | 0.25 | 0% | > 0.25 |
| run.core.hwm | MiB | 81.2 | 80.1 | 84.5 | 5% | ±5% |
| run.core.write | MiB | 2102 | 2081 | 2194 | 5% | ±5% |
| run.edge.hwm | MiB | 125 | 117 | 133 | 12% | ±12% |
| run.edge.write | MiB | 13.1 | 13.1 | 13.3 | 2% | ±5% |
| saturate.core.cpu_mean | cores | 1.11 | 1.10 | 1.14 | 4% | ±5% |
| saturate.core.cpu_peak_1s | cores | 1.27 | 1.20 | 1.27 | 5% | ±5% |
| saturate.core.rss_peak | MiB | 79.8 | 79.0 | 80.8 | 2% | ±5% |
| saturate.core.write | MiB | 801 | 788 | 912 | 15% | ±15% |
| saturate.dns.answered_qps | q/s | 22251 | 21214 | 23782 | 12% | ±12% |
| saturate.dns.max | µs | 44523 | 30828 | 116161 | 192% | ±192% |
| saturate.dns.p50 | µs | 2176 | 2110 | 2323 | 10% | ±10% |
| saturate.dns.p90 | µs | 5484 | 5134 | 5882 | 14% | ±14% |
| saturate.dns.p99 | µs | 11177 | 10659 | 12840 | 20% | ±20% |
| saturate.dns.p999 | µs | 19254 | 17415 | 20224 | 15% | ±15% |
| saturate.dns.refused | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| saturate.dns.send_lag_p99 | µs | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| saturate.dns.timeouts | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| saturate.dns.unexpected | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| saturate.edge.cpu_mean | cores | 2.40 | 2.37 | 2.43 | 2% | ±5% |
| saturate.edge.cpu_peak_1s | cores | 2.60 | 2.52 | 2.68 | 6% | ±6% |
| saturate.edge.rss_peak | MiB | 125 | 117 | 132 | 12% | ±12% |
| saturate.edge.write | MiB | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| saturate.foreign_cpu | cores | 0.06 | 0.03 | 0.08 | 83% | ±83% |
| steady.core.cpu_mean | cores | 0.34 | 0.31 | 0.42 | 31% | ±31% |
| steady.core.cpu_peak_1s | cores | 0.77 | 0.45 | 1.07 | 80% | ±80% |
| steady.core.rss_peak | MiB | 123 | 116 | 142 | 21% | ±21% |
| steady.core.write | MiB | 211 | 207 | 213 | 3% | ±5% |
| steady.dns.answered_qps | q/s | 1000 | 1000 | 1000 | 0% | ±5% |
| steady.dns.cold_block.p50 | µs | 193 | 185 | 209 | 12% | ±12% |
| steady.dns.cold_block.p99 | µs | 3476 | 2789 | 15182 | 357% | ±357% |
| steady.dns.exception.p50 | µs | 206 | 201 | 226 | 12% | ±12% |
| steady.dns.exception.p99 | µs | 3411 | 2262 | 87454 | 2498% | ±2498% |
| steady.dns.hot_block.p50 | µs | 94.0 | 93.0 | 103 | 11% | ±11% |
| steady.dns.hot_block.p99 | µs | 2596 | 2277 | 11816 | 367% | ±367% |
| steady.dns.max | µs | 71123 | 17091 | 211822 | 274% | ±274% |
| steady.dns.miss.p50 | µs | 345 | 331 | 385 | 16% | ±16% |
| steady.dns.miss.p99 | µs | 5141 | 4299 | 22553 | 355% | ±355% |
| steady.dns.p50 | µs | 241 | 232 | 277 | 19% | ±19% |
| steady.dns.p90 | µs | 742 | 630 | 1554 | 125% | ±125% |
| steady.dns.p99 | µs | 4039 | 3588 | 20850 | 427% | ±427% |
| steady.dns.p999 | µs | 31856 | 7159 | 116927 | 345% | ±345% |
| steady.dns.popular.p50 | µs | 238 | 230 | 280 | 21% | ±21% |
| steady.dns.popular.p99 | µs | 4001 | 3644 | 23404 | 494% | ±494% |
| steady.dns.refused | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| steady.dns.send_lag_p99 | µs | 1417 | 963 | 42674 | 2944% | ±2944% |
| steady.dns.timeouts | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| steady.dns.unexpected | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| steady.edge.cpu_mean | cores | 0.19 | 0.19 | 0.25 | 31% | ±31% |
| steady.edge.cpu_peak_1s | cores | 0.29 | 0.28 | 0.75 | 162% | ±162% |
| steady.edge.rss_peak | MiB | 53.9 | 50.6 | 60.4 | 18% | ±18% |
| steady.edge.write | MiB | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| steady.foreign_cpu | cores | 0.04 | 0.00 | 0.12 | 285% | ±285% |
