# Workload baseline: 8559ef0

- harness: picket-workload/2 (rev 005bad1), inputs picket-workload-feedgen/1 seed 1, profile `standard`, 5 run(s)
- build: commit 8559ef0656efbda701c72c2f0826c5ad527bc19d; cargo build --release --locked; rustc 1.100.0 (0ef1bc386 2026-11-09); RUSTFLAGS=
- picket-core: `picket-core 0.1.0` sha256 d1599f987cfa248f
- picket-edge: `picket-edge 0.1.0` sha256 9aa69894034c396b
- machine: 4 × INTEL(R) XEON(R) PLATINUM 8573C (x86_64), 18007 MiB RAM, kernel 6.18.57, cgroup cpu.max 400000 100000, memory.max 17179869184
- inputs:
  - bench-hot (adblock, 150000 rules, 2751984 bytes) sha256 c1a13c1aeb818ee9ed18173bda9cbd86b91254efd89abef2f5c693dceb21cc74
  - bench-cold (plain, 300000 rules, 4710351 bytes) sha256 b1c71b2e6015ae53a2ddd60e8f1c107e99d785eb4752426617be0eecb68beea7
  - bench-allow (adblock, 2000 rules, 40070 bytes) sha256 f6b378bf62af85dbe9cdcaf74f6bbdc038a29af37e7f9fe54fca628613556dbd
- load average (1 min) at each phase's start → end:
  - run-1: control 1.82→1.76 (foreign 0.04); import 1.70→1.31 (foreign 0.03); steady 1.20→1.30 (foreign 0.00); churn 1.30→1.19 (foreign 0.00); restart 1.19→1.17 (foreign 0.00); saturate 1.87→5.39 (foreign 0.14); drain 5.12→4.79 (foreign 0.05)
  - run-2: control 2.67→2.46 (foreign 0.02); import 2.26→1.65 (foreign 0.02); steady 1.47→1.42 (foreign 0.20); churn 1.42→1.53 (foreign 0.00); restart 1.53→1.29 (foreign 0.00); saturate 1.29→3.63 (foreign 0.11); drain 3.63→3.22 (foreign 0.09)
  - run-3: control 3.85→3.26 (foreign 0.06); import 3.26→1.86 (foreign 0.03); steady 1.71→1.58 (foreign 0.00); churn 1.58→1.56 (foreign 0.00); restart 1.56→1.32 (foreign 0.03); saturate 1.61→2.21 (foreign 0.05); drain 2.19→2.17 (foreign 0.08)
  - run-4: control 3.43→3.16 (foreign 0.01); import 2.91→1.74 (foreign 0.02); steady 1.60→1.32 (foreign 0.15); churn 1.32→1.08 (foreign 0.00); restart 1.08→1.59 (foreign 0.24); saturate 1.47→2.28 (foreign 0.02); drain 3.29→3.19 (foreign 0.07)
  - run-5: control 2.62→2.41 (foreign 0.07); import 2.45→1.57 (foreign 0.03); steady 1.33→1.31 (foreign 0.15); churn 1.31→2.05 (foreign 0.05); restart 2.05→2.04 (foreign 0.06); saturate 2.04→5.88 (foreign 0.08); drain 5.88→5.21 (foreign 0.07)

No phase ran with other processes using more than 0.25 cores on average.

| metric | unit | median | min | max | spread | detectable |
|---|---|---:|---:|---:|---:|---:|
| churn.activation.dns.p99 | µs | 3797 | 3360 | 5437 | 55% | ±55% |
| churn.change.apply | ms | 264 | 205 | 314 | 41% | ±41% |
| churn.change.build | ms | 296 | 254 | 512 | 87% | ±87% |
| churn.change.commit | ms | 110 | 108 | 116 | 7% | ±7% |
| churn.change.config | ms | 304 | 303 | 305 | 1% | ±5% |
| churn.change.debounce | ms | 9972 | 9950 | 9976 | 0% | ±5% |
| churn.change.failed | changes | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| churn.change.ingest | ms | 3091 | 2806 | 3225 | 14% | ±14% |
| churn.change.lane_wait | ms | 1.35 | 1.08 | 3.19 | 156% | ±156% |
| churn.change.save | ms | 75.3 | 69.8 | 86.8 | 23% | ±23% |
| churn.change.total | ms | 14214 | 13753 | 14519 | 5% | ±5% |
| churn.core.cpu_mean | cores | 0.56 | 0.52 | 0.59 | 14% | ±14% |
| churn.core.cpu_peak_1s | cores | 1.30 | 1.26 | 1.60 | 26% | ±26% |
| churn.core.rss_peak | MiB | 186 | 184 | 201 | 9% | ±9% |
| churn.core.write | MiB | 841 | 826 | 866 | 5% | ±5% |
| churn.dns.answered_qps | q/s | 1000 | 1000 | 1000 | 0% | ±5% |
| churn.dns.max | µs | 98674 | 51626 | 101517 | 51% | ±51% |
| churn.dns.p50 | µs | 267 | 235 | 293 | 22% | ±22% |
| churn.dns.p90 | µs | 989 | 796 | 1426 | 64% | ±64% |
| churn.dns.p99 | µs | 4248 | 4081 | 6855 | 65% | ±65% |
| churn.dns.p999 | µs | 11127 | 8628 | 32112 | 211% | ±211% |
| churn.dns.refused | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| churn.dns.send_lag_p99 | µs | 1781 | 1097 | 2460 | 77% | ±77% |
| churn.dns.timeouts | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| churn.dns.unexpected | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| churn.edge.cpu_mean | cores | 0.21 | 0.19 | 0.24 | 24% | ±24% |
| churn.edge.cpu_peak_1s | cores | 0.38 | 0.30 | 0.45 | 40% | ±40% |
| churn.edge.rss_peak | MiB | 89.2 | 86.1 | 95.8 | 11% | ±11% |
| churn.edge.write | MiB | 1.57 | 1.51 | 1.58 | 4% | ±5% |
| churn.foreign_cpu | cores | 0.00 | 0.00 | 0.05 | 0% | > 0.05 |
| control.dns.p50 | µs | 63.0 | 50.0 | 65.0 | 24% | ±24% |
| control.dns.p99 | µs | 2058 | 934 | 12915 | 582% | ±582% |
| control.dns.p999 | µs | 13573 | 3938 | 56817 | 390% | ±390% |
| control.dns.send_lag_p99 | µs | 1470 | 394 | 8881 | 577% | ±577% |
| control.dns.timeouts | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| drain.core.cpu_mean | cores | 1.00 | 0.99 | 1.02 | 3% | ±5% |
| drain.core.cpu_peak_1s | cores | 1.45 | 1.43 | 1.50 | 5% | ±5% |
| drain.core.rss_peak | MiB | 78.1 | 77.1 | 79.0 | 2% | ±5% |
| drain.core.write | MiB | 184 | 172 | 208 | 19% | ±19% |
| drain.edge.cpu_mean | cores | 0.01 | 0.01 | 0.01 | 39% | ±39% |
| drain.edge.cpu_peak_1s | cores | 0.06 | 0.04 | 0.07 | 44% | ±44% |
| drain.edge.rss_peak | MiB | 131 | 123 | 141 | 14% | ±14% |
| drain.edge.write | MiB | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| drain.edge_logs_dropped | records | 257039 | 205195 | 271040 | 26% | ±26% |
| drain.foreign_cpu | cores | 0.07 | 0.05 | 0.09 | 56% | ±56% |
| drain.logged_ratio | ratio | 0.43 | 0.41 | 0.48 | 15% | ±15% |
| drain.secs | s | 1.04 | 1.04 | 1.33 | 27% | ±27% |
| end.core_data | MiB | 454 | 454 | 456 | 0% | ±5% |
| end.edge_data | MiB | 12.7 | 12.7 | 12.7 | 0% | ±5% |
| import.core.cpu_mean | cores | 0.81 | 0.79 | 0.82 | 3% | ±5% |
| import.core.cpu_peak_1s | cores | 1.32 | 1.24 | 1.50 | 20% | ±20% |
| import.core.rss_peak | MiB | 166 | 158 | 193 | 21% | ±21% |
| import.core.write | MiB | 1401 | 1398 | 1407 | 1% | ±5% |
| import.edge.cpu_mean | cores | 0.01 | 0.00 | 0.01 | 69% | ±69% |
| import.edge.cpu_peak_1s | cores | 0.25 | 0.12 | 0.32 | 80% | ±80% |
| import.edge.rss_peak | MiB | 34.0 | 26.7 | 45.6 | 56% | ±56% |
| import.edge.write | MiB | 11.4 | 11.3 | 11.4 | 1% | ±5% |
| import.effective_s | s | 53.2 | 51.8 | 54.5 | 5% | ±5% |
| import.foreign_cpu | cores | 0.03 | 0.02 | 0.03 | 42% | ±42% |
| import.ingested_s.bench-allow | s | 9.36 | 8.73 | 10.2 | 16% | ±16% |
| import.ingested_s.bench-cold | s | 9.37 | 8.73 | 10.2 | 16% | ±16% |
| import.ingested_s.bench-hot | s | 2.88 | 2.71 | 3.49 | 27% | ±27% |
| import.published_s.bench-allow | s | 52.2 | 50.9 | 53.5 | 5% | ±5% |
| import.published_s.bench-block | s | 49.2 | 47.9 | 50.6 | 5% | ±5% |
| restart.core.cpu_mean | cores | 0.21 | 0.19 | 0.28 | 41% | ±41% |
| restart.core.cpu_peak_1s | cores | 0.55 | 0.46 | 0.88 | 77% | ±77% |
| restart.core.rss_peak | MiB | 186 | 184 | 201 | 9% | ±9% |
| restart.core.write | MiB | 99.1 | 95.5 | 101 | 6% | ±6% |
| restart.core_start | ms | 140 | 96.3 | 186 | 64% | ±64% |
| restart.core_stop | ms | 244 | 236 | 355 | 49% | ±49% |
| restart.dns.answered_qps | q/s | 1000 | 1000 | 1000 | 0% | ±5% |
| restart.dns.max | µs | 49048 | 10990 | 162115 | 308% | ±308% |
| restart.dns.p50 | µs | 246 | 228 | 286 | 24% | ±24% |
| restart.dns.p90 | µs | 969 | 596 | 4541 | 407% | ±407% |
| restart.dns.p99 | µs | 4922 | 3705 | 76760 | 1484% | ±1484% |
| restart.dns.p999 | µs | 10309 | 8280 | 144460 | 1321% | ±1321% |
| restart.dns.refused | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| restart.dns.send_lag_p99 | µs | 2142 | 941 | 86920 | 4014% | ±4014% |
| restart.dns.timeouts | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| restart.dns.unexpected | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| restart.edge.cpu_mean | cores | 0.18 | 0.16 | 0.33 | 98% | ±98% |
| restart.edge.cpu_peak_1s | cores | 0.29 | 0.24 | 1.01 | 263% | ±263% |
| restart.edge.rss_peak | MiB | 95.8 | 89.9 | 96.8 | 7% | ±7% |
| restart.edge.write | MiB | 0.00 | 0.00 | 0.18 | 0% | > 0.18 |
| restart.edge_online | ms | 176 | 131 | 242 | 63% | ±63% |
| restart.foreign_cpu | cores | 0.03 | 0.00 | 0.24 | 748% | ±748% |
| run.core.hwm | MiB | 78.1 | 77.1 | 79.0 | 2% | ±5% |
| run.core.write | MiB | 3595 | 3553 | 3632 | 2% | ±5% |
| run.edge.hwm | MiB | 131 | 123 | 141 | 14% | ±14% |
| run.edge.write | MiB | 13.1 | 13.1 | 13.3 | 1% | ±5% |
| saturate.core.cpu_mean | cores | 1.07 | 1.05 | 1.09 | 3% | ±5% |
| saturate.core.cpu_peak_1s | cores | 1.22 | 1.20 | 1.28 | 7% | ±7% |
| saturate.core.rss_peak | MiB | 77.7 | 76.8 | 78.8 | 3% | ±5% |
| saturate.core.write | MiB | 802 | 765 | 814 | 6% | ±6% |
| saturate.dns.answered_qps | q/s | 23483 | 19881 | 24483 | 20% | ±20% |
| saturate.dns.max | µs | 59155 | 31122 | 132992 | 172% | ±172% |
| saturate.dns.p50 | µs | 2106 | 1988 | 2372 | 18% | ±18% |
| saturate.dns.p90 | µs | 5195 | 5036 | 6365 | 26% | ±26% |
| saturate.dns.p99 | µs | 11853 | 11242 | 14686 | 29% | ±29% |
| saturate.dns.p999 | µs | 21937 | 19204 | 24976 | 26% | ±26% |
| saturate.dns.refused | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| saturate.dns.send_lag_p99 | µs | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| saturate.dns.timeouts | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| saturate.dns.unexpected | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| saturate.edge.cpu_mean | cores | 2.40 | 2.29 | 2.43 | 6% | ±6% |
| saturate.edge.cpu_peak_1s | cores | 2.59 | 2.56 | 2.60 | 2% | ±5% |
| saturate.edge.rss_peak | MiB | 131 | 123 | 141 | 14% | ±14% |
| saturate.edge.write | MiB | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| saturate.foreign_cpu | cores | 0.08 | 0.02 | 0.14 | 144% | ±144% |
| steady.core.cpu_mean | cores | 0.29 | 0.27 | 0.34 | 26% | ±26% |
| steady.core.cpu_peak_1s | cores | 0.51 | 0.40 | 0.77 | 73% | ±73% |
| steady.core.rss_peak | MiB | 166 | 158 | 193 | 21% | ±21% |
| steady.core.write | MiB | 213 | 211 | 214 | 1% | ±5% |
| steady.dns.answered_qps | q/s | 1000 | 1000 | 1000 | 0% | ±5% |
| steady.dns.cold_block.p50 | µs | 188 | 180 | 210 | 16% | ±16% |
| steady.dns.cold_block.p99 | µs | 3716 | 3322 | 5405 | 56% | ±56% |
| steady.dns.exception.p50 | µs | 201 | 191 | 224 | 16% | ±16% |
| steady.dns.exception.p99 | µs | 4016 | 1975 | 8736 | 168% | ±168% |
| steady.dns.hot_block.p50 | µs | 95.0 | 88.0 | 103 | 16% | ±16% |
| steady.dns.hot_block.p99 | µs | 2673 | 2083 | 4007 | 72% | ±72% |
| steady.dns.max | µs | 83916 | 23719 | 96228 | 86% | ±86% |
| steady.dns.miss.p50 | µs | 359 | 325 | 383 | 16% | ±16% |
| steady.dns.miss.p99 | µs | 5233 | 4312 | 6710 | 46% | ±46% |
| steady.dns.p50 | µs | 241 | 215 | 266 | 21% | ±21% |
| steady.dns.p90 | µs | 715 | 685 | 1099 | 58% | ±58% |
| steady.dns.p99 | µs | 4136 | 3412 | 6244 | 68% | ±68% |
| steady.dns.p999 | µs | 35370 | 7533 | 66218 | 166% | ±166% |
| steady.dns.popular.p50 | µs | 239 | 215 | 263 | 20% | ±20% |
| steady.dns.popular.p99 | µs | 4156 | 3390 | 6310 | 70% | ±70% |
| steady.dns.refused | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| steady.dns.send_lag_p99 | µs | 1656 | 929 | 3505 | 156% | ±156% |
| steady.dns.timeouts | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| steady.dns.unexpected | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| steady.edge.cpu_mean | cores | 0.19 | 0.18 | 0.22 | 19% | ±19% |
| steady.edge.cpu_peak_1s | cores | 0.39 | 0.28 | 0.41 | 34% | ±34% |
| steady.edge.rss_peak | MiB | 55.0 | 52.2 | 57.4 | 9% | ±9% |
| steady.edge.write | MiB | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| steady.foreign_cpu | cores | 0.15 | 0.00 | 0.20 | 129% | ±129% |
