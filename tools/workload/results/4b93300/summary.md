# Workload baseline: 4b93300

- harness: picket-workload/2 (rev 005bad1), inputs picket-workload-feedgen/1 seed 1, profile `standard`, 5 run(s)
- build: commit 4b9330009d7f4b4d2674dbaf73d39e1a010d5569; cargo build --release --locked; rustc 1.100.0 (0ef1bc386 2026-11-09); RUSTFLAGS=
- picket-core: `picket-core 0.1.0` sha256 193d905570ebef30
- picket-edge: `picket-edge 0.1.0` sha256 d27f72646f8de565
- machine: 4 × INTEL(R) XEON(R) PLATINUM 8573C (x86_64), 18007 MiB RAM, kernel 6.18.57, cgroup cpu.max 400000 100000, memory.max 17179869184
- inputs:
  - bench-hot (adblock, 150000 rules, 2751984 bytes) sha256 c1a13c1aeb818ee9ed18173bda9cbd86b91254efd89abef2f5c693dceb21cc74
  - bench-cold (plain, 300000 rules, 4710351 bytes) sha256 b1c71b2e6015ae53a2ddd60e8f1c107e99d785eb4752426617be0eecb68beea7
  - bench-allow (adblock, 2000 rules, 40070 bytes) sha256 f6b378bf62af85dbe9cdcaf74f6bbdc038a29af37e7f9fe54fca628613556dbd
- load average (1 min) at each phase's start → end:
  - run-1: control 3.40→2.87 (foreign 0.00); import 2.87→1.73 (foreign 0.04); steady 1.75→1.62 (foreign 0.11); churn 1.62→0.88 (foreign 0.00); restart 0.88→0.82 (foreign 0.15); saturate 0.82→2.07 (foreign 0.08); drain 2.07→1.98 (foreign 0.06)
  - run-2: control 3.04→2.80 (foreign 0.02); import 2.80→1.91 (foreign 0.03); steady 1.69→1.49 (foreign 0.24); churn 1.49→1.73 (foreign 0.00); restart 1.73→1.55 (foreign 0.00); saturate 1.55→3.23 (foreign 0.02); drain 3.23→3.13 (foreign 0.04)
  - run-3: control 2.31→1.95 (foreign 0.04); import 1.95→1.35 (foreign 0.04); steady 1.22→0.86 (foreign 0.00); churn 0.86→0.66 (foreign 0.00); restart 0.66→0.64 (foreign 0.00); saturate 0.64→2.49 (foreign 0.04); drain 2.49→2.26 (foreign 0.07)
  - run-4: control 3.01→2.77 (foreign 0.05); import 2.77→1.70 (foreign 0.05); steady 1.44→1.65 (foreign 0.18); churn 1.65→1.62 (foreign 0.08); restart 1.62→1.61 (foreign 0.11); saturate 1.61→4.67 (foreign 0.03); drain 4.67→4.17 (foreign 0.06)
  - run-5: control 3.35→2.84 (foreign 0.04); import 2.84→1.85 (foreign 0.06); steady 1.79→1.29 (foreign 0.00); churn 1.29→1.01 (foreign 0.00); restart 1.01→0.85 (foreign 0.09); saturate 0.85→3.92 (foreign 0.02); drain 3.92→3.68 (foreign 0.08)

No phase ran with other processes using more than 0.25 cores on average.

| metric | unit | median | min | max | spread | detectable |
|---|---|---:|---:|---:|---:|---:|
| churn.activation.dns.p99 | µs | 4023 | 3587 | 8088 | 112% | ±112% |
| churn.change.apply | ms | 238 | 202 | 264 | 26% | ±26% |
| churn.change.build | ms | 303 | 285 | 378 | 31% | ±31% |
| churn.change.commit | ms | 117 | 102 | 119 | 15% | ±15% |
| churn.change.config | ms | 306 | 304 | 307 | 1% | ±5% |
| churn.change.debounce | ms | 9983 | 9943 | 9999 | 1% | ±5% |
| churn.change.failed | changes | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| churn.change.ingest | ms | 2892 | 2789 | 3171 | 13% | ±13% |
| churn.change.lane_wait | ms | 1.21 | 1.06 | 1.53 | 39% | ±39% |
| churn.change.save | ms | 76.4 | 69.8 | 102 | 42% | ±42% |
| churn.change.total | ms | 14069 | 13953 | 14338 | 3% | ±5% |
| churn.core.cpu_mean | cores | 0.55 | 0.52 | 0.65 | 24% | ±24% |
| churn.core.cpu_peak_1s | cores | 1.40 | 1.26 | 1.50 | 17% | ±17% |
| churn.core.rss_peak | MiB | 183 | 179 | 189 | 5% | ±5% |
| churn.core.write | MiB | 848 | 707 | 870 | 19% | ±19% |
| churn.dns.answered_qps | q/s | 1000 | 1000 | 1000 | 0% | ±5% |
| churn.dns.max | µs | 96081 | 65147 | 164787 | 104% | ±104% |
| churn.dns.p50 | µs | 271 | 234 | 347 | 42% | ±42% |
| churn.dns.p90 | µs | 1074 | 707 | 2687 | 184% | ±184% |
| churn.dns.p99 | µs | 5164 | 3752 | 23493 | 382% | ±382% |
| churn.dns.p999 | µs | 48482 | 9511 | 115600 | 219% | ±219% |
| churn.dns.refused | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| churn.dns.send_lag_p99 | µs | 2099 | 1008 | 47979 | 2238% | ±2238% |
| churn.dns.timeouts | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| churn.dns.unexpected | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| churn.edge.cpu_mean | cores | 0.21 | 0.19 | 0.29 | 44% | ±44% |
| churn.edge.cpu_peak_1s | cores | 0.45 | 0.33 | 0.85 | 116% | ±116% |
| churn.edge.rss_peak | MiB | 93.6 | 89.2 | 103 | 14% | ±14% |
| churn.edge.write | MiB | 1.55 | 1.54 | 1.57 | 3% | ±5% |
| churn.foreign_cpu | cores | 0.00 | 0.00 | 0.08 | 0% | > 0.08 |
| control.dns.p50 | µs | 63.0 | 57.0 | 64.0 | 11% | ±11% |
| control.dns.p99 | µs | 1176 | 693 | 1634 | 80% | ±80% |
| control.dns.p999 | µs | 6029 | 2911 | 12210 | 154% | ±154% |
| control.dns.send_lag_p99 | µs | 1310 | 829 | 20114 | 1472% | ±1472% |
| control.dns.timeouts | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| drain.core.cpu_mean | cores | 1.00 | 0.99 | 1.02 | 3% | ±5% |
| drain.core.cpu_peak_1s | cores | 1.48 | 1.36 | 1.50 | 10% | ±10% |
| drain.core.rss_peak | MiB | 78.1 | 76.8 | 79.1 | 3% | ±5% |
| drain.core.write | MiB | 196 | 180 | 208 | 14% | ±14% |
| drain.edge.cpu_mean | cores | 0.01 | 0.01 | 0.01 | 65% | ±65% |
| drain.edge.cpu_peak_1s | cores | 0.07 | 0.06 | 0.08 | 30% | ±30% |
| drain.edge.rss_peak | MiB | 128 | 122 | 135 | 10% | ±10% |
| drain.edge.write | MiB | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| drain.edge_logs_dropped | records | 248885 | 234443 | 259567 | 10% | ±10% |
| drain.foreign_cpu | cores | 0.06 | 0.04 | 0.08 | 56% | ±56% |
| drain.logged_ratio | ratio | 0.44 | 0.43 | 0.46 | 7% | ±7% |
| drain.secs | s | 1.04 | 1.04 | 1.30 | 26% | ±26% |
| end.core_data | MiB | 458 | 456 | 461 | 1% | ±5% |
| end.edge_data | MiB | 12.7 | 12.7 | 12.7 | 0% | ±5% |
| import.core.cpu_mean | cores | 0.82 | 0.81 | 0.83 | 2% | ±5% |
| import.core.cpu_peak_1s | cores | 1.28 | 1.24 | 1.36 | 9% | ±9% |
| import.core.rss_peak | MiB | 171 | 158 | 173 | 9% | ±9% |
| import.core.write | MiB | 1405 | 1401 | 1407 | 0% | ±5% |
| import.edge.cpu_mean | cores | 0.01 | 0.00 | 0.01 | 95% | ±95% |
| import.edge.cpu_peak_1s | cores | 0.23 | 0.07 | 0.35 | 120% | ±120% |
| import.edge.rss_peak | MiB | 35.6 | 19.9 | 38.5 | 52% | ±52% |
| import.edge.write | MiB | 11.4 | 11.3 | 11.4 | 1% | ±5% |
| import.effective_s | s | 55.1 | 53.4 | 57.2 | 7% | ±7% |
| import.foreign_cpu | cores | 0.04 | 0.03 | 0.06 | 70% | ±70% |
| import.ingested_s.bench-allow | s | 9.87 | 9.53 | 10.2 | 7% | ±7% |
| import.ingested_s.bench-cold | s | 9.87 | 9.43 | 10.1 | 7% | ±7% |
| import.ingested_s.bench-hot | s | 2.98 | 2.77 | 3.17 | 14% | ±14% |
| import.published_s.bench-allow | s | 54.2 | 52.5 | 56.0 | 7% | ±7% |
| import.published_s.bench-block | s | 51.4 | 49.6 | 53.0 | 7% | ±7% |
| restart.core.cpu_mean | cores | 0.20 | 0.19 | 0.25 | 31% | ±31% |
| restart.core.cpu_peak_1s | cores | 0.63 | 0.47 | 0.69 | 35% | ±35% |
| restart.core.rss_peak | MiB | 184 | 179 | 189 | 5% | ±5% |
| restart.core.write | MiB | 95.9 | 87.8 | 98.0 | 11% | ±11% |
| restart.core_start | ms | 107 | 97.9 | 139 | 38% | ±38% |
| restart.core_stop | ms | 253 | 249 | 279 | 12% | ±12% |
| restart.dns.answered_qps | q/s | 1000 | 1000 | 1000 | 0% | ±5% |
| restart.dns.max | µs | 24469 | 10688 | 70652 | 245% | ±245% |
| restart.dns.p50 | µs | 261 | 229 | 326 | 37% | ±37% |
| restart.dns.p90 | µs | 922 | 629 | 2569 | 210% | ±210% |
| restart.dns.p99 | µs | 4583 | 3099 | 15267 | 266% | ±266% |
| restart.dns.p999 | µs | 16500 | 7455 | 42403 | 212% | ±212% |
| restart.dns.refused | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| restart.dns.send_lag_p99 | µs | 1421 | 922 | 33990 | 2327% | ±2327% |
| restart.dns.timeouts | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| restart.dns.unexpected | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| restart.edge.cpu_mean | cores | 0.19 | 0.16 | 0.24 | 41% | ±41% |
| restart.edge.cpu_peak_1s | cores | 0.31 | 0.25 | 0.40 | 48% | ±48% |
| restart.edge.rss_peak | MiB | 95.5 | 89.9 | 105 | 16% | ±16% |
| restart.edge.write | MiB | 0.00 | 0.00 | 0.02 | 0% | > 0.02 |
| restart.edge_online | ms | 149 | 141 | 299 | 106% | ±106% |
| restart.foreign_cpu | cores | 0.09 | 0.00 | 0.15 | 171% | ±171% |
| run.core.hwm | MiB | 78.1 | 76.8 | 79.1 | 3% | ±5% |
| run.core.write | MiB | 3649 | 3420 | 3731 | 9% | ±9% |
| run.edge.hwm | MiB | 128 | 122 | 135 | 10% | ±10% |
| run.edge.write | MiB | 13.1 | 13.1 | 13.1 | 1% | ±5% |
| saturate.core.cpu_mean | cores | 1.07 | 1.07 | 1.10 | 4% | ±5% |
| saturate.core.cpu_peak_1s | cores | 1.20 | 1.18 | 1.25 | 6% | ±6% |
| saturate.core.rss_peak | MiB | 77.2 | 76.7 | 79.0 | 3% | ±5% |
| saturate.core.write | MiB | 853 | 769 | 924 | 18% | ±18% |
| saturate.dns.answered_qps | q/s | 23167 | 22599 | 24049 | 6% | ±6% |
| saturate.dns.max | µs | 58914 | 46732 | 122738 | 129% | ±129% |
| saturate.dns.p50 | µs | 2134 | 2050 | 2176 | 6% | ±6% |
| saturate.dns.p90 | µs | 5312 | 5126 | 5485 | 7% | ±7% |
| saturate.dns.p99 | µs | 10919 | 10651 | 11472 | 8% | ±8% |
| saturate.dns.p999 | µs | 18404 | 17260 | 22253 | 27% | ±27% |
| saturate.dns.refused | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| saturate.dns.send_lag_p99 | µs | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| saturate.dns.timeouts | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| saturate.dns.unexpected | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| saturate.edge.cpu_mean | cores | 2.41 | 2.37 | 2.44 | 3% | ±5% |
| saturate.edge.cpu_peak_1s | cores | 2.57 | 2.56 | 2.69 | 5% | ±5% |
| saturate.edge.rss_peak | MiB | 128 | 120 | 135 | 11% | ±11% |
| saturate.edge.write | MiB | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| saturate.foreign_cpu | cores | 0.03 | 0.02 | 0.08 | 186% | ±186% |
| steady.core.cpu_mean | cores | 0.27 | 0.26 | 0.29 | 9% | ±9% |
| steady.core.cpu_peak_1s | cores | 0.49 | 0.39 | 0.63 | 49% | ±49% |
| steady.core.rss_peak | MiB | 168 | 152 | 173 | 13% | ±13% |
| steady.core.write | MiB | 212 | 211 | 214 | 1% | ±5% |
| steady.dns.answered_qps | q/s | 1000 | 1000 | 1000 | 0% | ±5% |
| steady.dns.cold_block.p50 | µs | 192 | 188 | 211 | 12% | ±12% |
| steady.dns.cold_block.p99 | µs | 3759 | 3337 | 4067 | 19% | ±19% |
| steady.dns.exception.p50 | µs | 207 | 201 | 221 | 10% | ±10% |
| steady.dns.exception.p99 | µs | 3515 | 2638 | 7466 | 137% | ±137% |
| steady.dns.hot_block.p50 | µs | 96.0 | 93.0 | 111 | 19% | ±19% |
| steady.dns.hot_block.p99 | µs | 2571 | 1976 | 5546 | 139% | ±139% |
| steady.dns.max | µs | 63993 | 42430 | 108207 | 103% | ±103% |
| steady.dns.miss.p50 | µs | 360 | 333 | 395 | 17% | ±17% |
| steady.dns.miss.p99 | µs | 4828 | 4611 | 8737 | 85% | ±85% |
| steady.dns.p50 | µs | 241 | 235 | 265 | 12% | ±12% |
| steady.dns.p90 | µs | 760 | 731 | 902 | 22% | ±22% |
| steady.dns.p99 | µs | 4251 | 3795 | 7598 | 89% | ±89% |
| steady.dns.p999 | µs | 19373 | 13778 | 64217 | 260% | ±260% |
| steady.dns.popular.p50 | µs | 239 | 234 | 265 | 13% | ±13% |
| steady.dns.popular.p99 | µs | 4447 | 3759 | 7747 | 90% | ±90% |
| steady.dns.refused | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| steady.dns.send_lag_p99 | µs | 1374 | 1043 | 3089 | 149% | ±149% |
| steady.dns.timeouts | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| steady.dns.unexpected | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| steady.edge.cpu_mean | cores | 0.20 | 0.19 | 0.21 | 6% | ±6% |
| steady.edge.cpu_peak_1s | cores | 0.36 | 0.26 | 0.40 | 39% | ±39% |
| steady.edge.rss_peak | MiB | 53.7 | 49.2 | 55.7 | 12% | ±12% |
| steady.edge.write | MiB | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| steady.foreign_cpu | cores | 0.11 | 0.00 | 0.24 | 215% | ±215% |
