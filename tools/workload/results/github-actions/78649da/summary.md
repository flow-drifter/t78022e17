# Workload baseline: 78649da

- harness: picket-workload/2 (rev 005bad1), inputs picket-workload-feedgen/1 seed 1, profile `standard`, 5 run(s)
- build: commit 78649da7a97e74add12aecbd1756d6248168e981; cargo build --release --locked; rustc 1.100.0 (0ef1bc386 2026-11-09); RUSTFLAGS=
- picket-core: `picket-core 0.1.0` sha256 a4395737527d3d7e
- picket-edge: `picket-edge 0.1.0` sha256 924247ce13ffe98f
- machine: 4 × Intel(R) Xeon(R) 6975P-C (x86_64), 15701 MiB RAM, kernel 7.0.0-1018-aws, cgroup cpu.max -, memory.max -
- inputs:
  - bench-hot (adblock, 150000 rules, 2751984 bytes) sha256 c1a13c1aeb818ee9ed18173bda9cbd86b91254efd89abef2f5c693dceb21cc74
  - bench-cold (plain, 300000 rules, 4710351 bytes) sha256 b1c71b2e6015ae53a2ddd60e8f1c107e99d785eb4752426617be0eecb68beea7
  - bench-allow (adblock, 2000 rules, 40070 bytes) sha256 f6b378bf62af85dbe9cdcaf74f6bbdc038a29af37e7f9fe54fca628613556dbd
- load average (1 min) at each phase's start → end:
  - run-1: control 4.13→3.80 (foreign 0.17); import 3.50→1.25 (foreign 0.03); steady 1.15→0.71 (foreign 0.00); churn 0.71→0.65 (foreign 0.00); restart 0.65→0.55 (foreign 0.00); saturate 0.55→3.64 (foreign 0.00); drain 3.64→3.23 (foreign 0.01)
  - run-2: control 3.23→2.73 (foreign 0.00); import 2.73→1.11 (foreign 0.01); steady 1.10→0.98 (foreign 0.00); churn 0.98→0.67 (foreign 0.00); restart 0.67→0.57 (foreign 0.00); saturate 0.57→4.55 (foreign 0.00); drain 4.55→4.00 (foreign 0.01)
  - run-3: control 4.00→3.68 (foreign 0.00); import 3.38→1.14 (foreign 0.01); steady 0.96→0.64 (foreign 0.00); churn 0.64→0.56 (foreign 0.00); restart 0.56→0.48 (foreign 0.00); saturate 0.48→2.97 (foreign 0.00); drain 2.97→2.74 (foreign 0.01)
  - run-4: control 2.74→2.32 (foreign 0.00); import 2.32→0.98 (foreign 0.01); steady 0.98→0.67 (foreign 0.00); churn 0.67→0.60 (foreign 0.00); restart 0.60→0.58 (foreign 0.00); saturate 0.58→3.76 (foreign 0.00); drain 3.76→3.33 (foreign 0.01)
  - run-5: control 3.99→3.67 (foreign 0.00); import 3.67→1.21 (foreign 0.00); steady 1.19→0.73 (foreign 0.00); churn 0.73→0.58 (foreign 0.00); restart 0.58→0.56 (foreign 0.00); saturate 0.56→4.73 (foreign 0.00); drain 4.73→4.16 (foreign 0.01)

No phase ran with other processes using more than 0.25 cores on average.

| metric | unit | median | min | max | spread | detectable |
|---|---|---:|---:|---:|---:|---:|
| churn.activation.dns.p99 | µs | 344 | 308 | 403 | 28% | ±28% |
| churn.change.apply | ms | 157 | 154 | 166 | 7% | ±7% |
| churn.change.build | ms | 1857 | 1822 | 1920 | 5% | ±5% |
| churn.change.commit | ms | 7.97 | 7.11 | 9.60 | 31% | ±31% |
| churn.change.config | ms | 303 | 302 | 303 | 0% | ±5% |
| churn.change.debounce | ms | 9980 | 9963 | 9995 | 0% | ±5% |
| churn.change.failed | changes | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| churn.change.ingest | ms | 808 | 796 | 859 | 8% | ±8% |
| churn.change.lane_wait | ms | 180 | 172 | 184 | 7% | ±7% |
| churn.change.save | ms | 153 | 151 | 164 | 8% | ±8% |
| churn.change.total | ms | 13836 | 13754 | 13886 | 1% | ±5% |
| churn.core.cpu_mean | cores | 0.47 | 0.45 | 0.47 | 5% | ±5% |
| churn.core.cpu_peak_1s | cores | 1.41 | 1.38 | 1.43 | 4% | ±5% |
| churn.core.rss_peak | MiB | 142 | 136 | 152 | 11% | ±11% |
| churn.core.write | MiB | 552 | 545 | 557 | 2% | ±5% |
| churn.dns.answered_qps | q/s | 1000 | 1000 | 1000 | 0% | ±5% |
| churn.dns.max | µs | 4853 | 3702 | 5646 | 40% | ±40% |
| churn.dns.p50 | µs | 122 | 113 | 126 | 11% | ±11% |
| churn.dns.p90 | µs | 209 | 193 | 215 | 11% | ±11% |
| churn.dns.p99 | µs | 493 | 455 | 530 | 15% | ±15% |
| churn.dns.p999 | µs | 1710 | 1649 | 1906 | 15% | ±15% |
| churn.dns.refused | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| churn.dns.send_lag_p99 | µs | 73.0 | 72.0 | 73.0 | 1% | ±5% |
| churn.dns.timeouts | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| churn.dns.unexpected | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| churn.edge.cpu_mean | cores | 0.12 | 0.11 | 0.12 | 10% | ±10% |
| churn.edge.cpu_peak_1s | cores | 0.17 | 0.16 | 0.17 | 6% | ±6% |
| churn.edge.rss_peak | MiB | 74.6 | 68.9 | 78.7 | 13% | ±13% |
| churn.edge.write | MiB | 1.51 | 1.51 | 1.51 | 0% | ±5% |
| churn.foreign_cpu | cores | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| control.dns.p50 | µs | 41.0 | 39.0 | 45.0 | 15% | ±15% |
| control.dns.p99 | µs | 218 | 195 | 257 | 28% | ±28% |
| control.dns.p999 | µs | 251 | 242 | 318 | 30% | ±30% |
| control.dns.send_lag_p99 | µs | 68.0 | 65.0 | 69.0 | 6% | ±6% |
| control.dns.timeouts | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| drain.core.cpu_mean | cores | 1.03 | 1.03 | 1.04 | 1% | ±5% |
| drain.core.cpu_peak_1s | cores | 1.60 | 1.52 | 1.72 | 12% | ±12% |
| drain.core.rss_peak | MiB | 84.1 | 82.4 | 85.6 | 4% | ±5% |
| drain.core.write | MiB | 216 | 192 | 235 | 20% | ±20% |
| drain.edge.cpu_mean | cores | 0.00 | 0.00 | 0.00 | 34% | ±34% |
| drain.edge.cpu_peak_1s | cores | 0.06 | 0.04 | 0.06 | 33% | ±33% |
| drain.edge.rss_peak | MiB | 136 | 126 | 149 | 17% | ±17% |
| drain.edge.write | MiB | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| drain.edge_logs_dropped | records | 540016 | 531827 | 556932 | 5% | ±5% |
| drain.foreign_cpu | cores | 0.01 | 0.01 | 0.01 | 23% | ±23% |
| drain.logged_ratio | ratio | 0.31 | 0.30 | 0.33 | 11% | ±11% |
| drain.secs | s | 0.77 | 0.51 | 0.77 | 34% | ±34% |
| end.core_data | MiB | 205 | 201 | 216 | 7% | ±7% |
| end.edge_data | MiB | 12.7 | 12.7 | 12.7 | 0% | ±5% |
| import.core.cpu_mean | cores | 0.96 | 0.96 | 0.96 | 0% | ±5% |
| import.core.cpu_peak_1s | cores | 1.60 | 1.60 | 1.64 | 2% | ±5% |
| import.core.rss_peak | MiB | 129 | 125 | 142 | 14% | ±14% |
| import.core.write | MiB | 138 | 137 | 138 | 0% | ±5% |
| import.edge.cpu_mean | cores | 0.00 | 0.00 | 0.00 | 18% | ±18% |
| import.edge.cpu_peak_1s | cores | 0.11 | 0.10 | 0.13 | 27% | ±27% |
| import.edge.rss_peak | MiB | 36.1 | 30.6 | 49.2 | 51% | ±51% |
| import.edge.write | MiB | 11.4 | 11.4 | 11.4 | 0% | ±5% |
| import.effective_s | s | 167 | 166 | 167 | 1% | ±5% |
| import.foreign_cpu | cores | 0.01 | 0.00 | 0.03 | 501% | ±501% |
| import.ingested_s.bench-allow | s | 3.12 | 3.01 | 3.13 | 4% | ±5% |
| import.ingested_s.bench-cold | s | 3.01 | 3.01 | 3.13 | 4% | ±5% |
| import.ingested_s.bench-hot | s | 1.27 | 1.17 | 1.29 | 10% | ±10% |
| import.published_s.bench-allow | s | 166 | 165 | 167 | 1% | ±5% |
| import.published_s.bench-block | s | 166 | 164 | 166 | 1% | ±5% |
| restart.core.cpu_mean | cores | 0.16 | 0.16 | 0.18 | 16% | ±16% |
| restart.core.cpu_peak_1s | cores | 0.37 | 0.31 | 0.50 | 51% | ±51% |
| restart.core.rss_peak | MiB | 142 | 136 | 152 | 11% | ±11% |
| restart.core.write | MiB | 96.9 | 93.5 | 98.9 | 6% | ±6% |
| restart.core_start | ms | 75.3 | 74.8 | 75.9 | 1% | ±5% |
| restart.core_stop | ms | 229 | 227 | 267 | 17% | ±17% |
| restart.dns.answered_qps | q/s | 1000 | 1000 | 1000 | 0% | ±5% |
| restart.dns.max | µs | 2980 | 2497 | 4587 | 70% | ±70% |
| restart.dns.p50 | µs | 124 | 115 | 127 | 10% | ±10% |
| restart.dns.p90 | µs | 203 | 187 | 214 | 13% | ±13% |
| restart.dns.p99 | µs | 320 | 294 | 441 | 46% | ±46% |
| restart.dns.p999 | µs | 1089 | 1052 | 1651 | 55% | ±55% |
| restart.dns.refused | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| restart.dns.send_lag_p99 | µs | 72.0 | 71.0 | 73.0 | 3% | ±5% |
| restart.dns.timeouts | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| restart.dns.unexpected | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| restart.edge.cpu_mean | cores | 0.10 | 0.09 | 0.10 | 10% | ±10% |
| restart.edge.cpu_peak_1s | cores | 0.14 | 0.13 | 0.15 | 14% | ±14% |
| restart.edge.rss_peak | MiB | 77.1 | 69.4 | 79.5 | 13% | ±13% |
| restart.edge.write | MiB | 0.12 | 0.00 | 0.16 | 122% | ±122% |
| restart.edge_online | ms | 100 | 98.9 | 102 | 3% | ±5% |
| restart.foreign_cpu | cores | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| run.core.hwm | MiB | 84.1 | 82.4 | 85.6 | 4% | ±5% |
| run.core.write | MiB | 2603 | 2530 | 2806 | 11% | ±11% |
| run.edge.hwm | MiB | 136 | 126 | 149 | 17% | ±17% |
| run.edge.write | MiB | 13.1 | 13.0 | 13.2 | 1% | ±5% |
| saturate.core.cpu_mean | cores | 1.20 | 1.14 | 1.21 | 6% | ±6% |
| saturate.core.cpu_peak_1s | cores | 1.33 | 1.27 | 1.35 | 6% | ±6% |
| saturate.core.rss_peak | MiB | 83.8 | 82.2 | 85.6 | 4% | ±5% |
| saturate.core.write | MiB | 1325 | 1251 | 1525 | 21% | ±21% |
| saturate.dns.answered_qps | q/s | 46516 | 45726 | 46981 | 3% | ±5% |
| saturate.dns.max | µs | 10616 | 9500 | 12290 | 26% | ±26% |
| saturate.dns.p50 | µs | 1163 | 1147 | 1177 | 3% | ±5% |
| saturate.dns.p90 | µs | 2579 | 2568 | 2641 | 3% | ±5% |
| saturate.dns.p99 | µs | 4026 | 4017 | 4168 | 4% | ±5% |
| saturate.dns.p999 | µs | 5527 | 5465 | 5628 | 3% | ±5% |
| saturate.dns.refused | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| saturate.dns.send_lag_p99 | µs | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| saturate.dns.timeouts | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| saturate.dns.unexpected | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| saturate.edge.cpu_mean | cores | 2.21 | 2.20 | 2.28 | 3% | ±5% |
| saturate.edge.cpu_peak_1s | cores | 2.36 | 2.35 | 2.48 | 5% | ±5% |
| saturate.edge.rss_peak | MiB | 135 | 126 | 149 | 17% | ±17% |
| saturate.edge.write | MiB | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| saturate.foreign_cpu | cores | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| steady.core.cpu_mean | cores | 0.22 | 0.21 | 0.22 | 5% | ±5% |
| steady.core.cpu_peak_1s | cores | 0.28 | 0.28 | 0.29 | 4% | ±5% |
| steady.core.rss_peak | MiB | 129 | 125 | 142 | 14% | ±14% |
| steady.core.write | MiB | 210 | 208 | 211 | 1% | ±5% |
| steady.dns.answered_qps | q/s | 1000 | 1000 | 1000 | 0% | ±5% |
| steady.dns.cold_block.p50 | µs | 96.0 | 85.0 | 105 | 21% | ±21% |
| steady.dns.cold_block.p99 | µs | 283 | 188 | 327 | 49% | ±49% |
| steady.dns.exception.p50 | µs | 116 | 105 | 128 | 20% | ±20% |
| steady.dns.exception.p99 | µs | 339 | 247 | 494 | 73% | ±73% |
| steady.dns.hot_block.p50 | µs | 56.0 | 50.0 | 63.0 | 23% | ±23% |
| steady.dns.hot_block.p99 | µs | 176 | 134 | 195 | 35% | ±35% |
| steady.dns.max | µs | 3767 | 2766 | 4732 | 52% | ±52% |
| steady.dns.miss.p50 | µs | 183 | 168 | 196 | 15% | ±15% |
| steady.dns.miss.p99 | µs | 428 | 378 | 466 | 21% | ±21% |
| steady.dns.p50 | µs | 123 | 115 | 132 | 14% | ±14% |
| steady.dns.p90 | µs | 201 | 189 | 215 | 13% | ±13% |
| steady.dns.p99 | µs | 321 | 291 | 331 | 12% | ±12% |
| steady.dns.p999 | µs | 1209 | 1202 | 1755 | 46% | ±46% |
| steady.dns.popular.p50 | µs | 124 | 116 | 132 | 13% | ±13% |
| steady.dns.popular.p99 | µs | 319 | 288 | 325 | 12% | ±12% |
| steady.dns.refused | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| steady.dns.send_lag_p99 | µs | 72.0 | 72.0 | 72.0 | 0% | ±5% |
| steady.dns.timeouts | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| steady.dns.unexpected | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| steady.edge.cpu_mean | cores | 0.12 | 0.11 | 0.12 | 14% | ±14% |
| steady.edge.cpu_peak_1s | cores | 0.14 | 0.13 | 0.15 | 14% | ±14% |
| steady.edge.rss_peak | MiB | 48.5 | 46.8 | 50.6 | 8% | ±8% |
| steady.edge.write | MiB | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| steady.foreign_cpu | cores | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
