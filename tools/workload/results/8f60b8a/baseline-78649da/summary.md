> **Provisional harness-v3 checkpoint — known delivery-attribution flaw.** V3 reads latest delivery status after all edges answer and can attribute an earlier answer to a later publication. Its config/apply timings and derived comparisons are not accepted v4 baseline evidence. These raw results and historical interpretations are retained unchanged in substance. The standard (5 per build) and fanout (3 per build) campaign with harness v4 is deferred under #272 until the P1 incremental-build fix #275 merges.

# Workload baseline: 78649da

- harness: picket-workload/3 (rev da563269), inputs picket-workload-feedgen/1 seed 1, profile `standard`, 5 run(s)
- build: commit 78649da7a97e74add12aecbd1756d6248168e981; cargo build --release --locked; rustc 1.100.0 (0ef1bc386 2026-11-09); RUSTFLAGS=-C link-arg=-fuse-ld=lld
- picket-core: `picket-core 0.1.0` sha256 26ed0d4d81a3b931
- picket-edge: `picket-edge 0.1.0` sha256 0db45432aaf67aa7
- machine: 4 × INTEL(R) XEON(R) PLATINUM 8573C (x86_64), 18007 MiB RAM, kernel 6.18.64, cgroup cpu.max 400000 100000, memory.max 17179869184
- inputs:
  - bench-hot (adblock, 150000 rules, 2751984 bytes) sha256 c1a13c1aeb818ee9ed18173bda9cbd86b91254efd89abef2f5c693dceb21cc74
  - bench-cold (plain, 300000 rules, 4710351 bytes) sha256 b1c71b2e6015ae53a2ddd60e8f1c107e99d785eb4752426617be0eecb68beea7
  - bench-allow (adblock, 2000 rules, 40070 bytes) sha256 f6b378bf62af85dbe9cdcaf74f6bbdc038a29af37e7f9fe54fca628613556dbd
- load average (1 min) at each phase's start → end:
  - run-1: control 1.89→1.60 (foreign 0.04); import 1.60→1.23 (foreign 0.11); steady 1.26→0.96 (foreign 0.00); churn 0.96→1.39 (foreign 0.00); restart 1.39→1.25 (foreign 0.44); saturate 1.25→9.04 (foreign 0.06); drain 9.04→7.80 (foreign 0.03)
  - run-2: control 3.04→2.79 (foreign 0.02); import 2.73→1.08 (foreign 0.03); steady 0.92→0.84 (foreign 0.00); churn 0.84→1.70 (foreign 0.00); restart 1.57→1.40 (foreign 0.17); saturate 1.40→5.82 (foreign 0.09); drain 5.82→5.44 (foreign 0.05)
  - run-3: control 5.08→4.67 (foreign 0.06); import 4.30→1.12 (foreign 0.03); steady 1.27→0.90 (foreign 0.00); churn 0.90→1.76 (foreign 0.12); restart 1.76→1.78 (foreign 0.29); saturate 1.78→6.26 (foreign 0.04); drain 6.26→5.45 (foreign 0.08)
  - run-4: control 3.51→3.23 (foreign 0.06); import 3.23→1.14 (foreign 0.03); steady 1.05→0.86 (foreign 0.09); churn 0.86→1.01 (foreign 0.00); restart 1.01→1.00 (foreign 0.47); saturate 1.00→3.02 (foreign 0.09); drain 3.02→2.86 (foreign 0.04)
  - run-5: control 2.71→2.57 (foreign 0.54); import 2.53→1.06 (foreign 0.03); steady 0.98→1.53 (foreign 0.50); churn 1.53→1.50 (foreign 0.00); restart 1.50→1.35 (foreign 0.09); saturate 1.35→4.63 (foreign 0.05); drain 4.63→4.07 (foreign 0.04)

**Contended:** 5 phase window(s) ran with other processes using more than 0.25 cores on average: run-1/restart (0.44 cores), run-3/restart (0.29 cores), run-4/restart (0.47 cores), run-5/control (0.54 cores), run-5/steady (0.50 cores). Treat their figures as upper bounds and prefer a rerun on a quiet machine.

| metric | unit | median | min | max | spread | detectable |
|---|---|---:|---:|---:|---:|---:|
| churn.activation.dns.p99 | µs | 4222 | 4011 | 12340 | 197% | ±197% |
| churn.change.apply | ms | 255 | 240 | 297 | 22% | ±22% |
| churn.change.build | ms | 3111 | 2932 | 3720 | 25% | ±25% |
| churn.change.commit | ms | 15.0 | 13.9 | 20.4 | 43% | ±43% |
| churn.change.config | ms | 304 | 303 | 305 | 1% | ±5% |
| churn.change.debounce | ms | 9959 | 9948 | 9978 | 0% | ±5% |
| churn.change.failed | changes | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| churn.change.ingest | ms | 1354 | 1272 | 1451 | 13% | ±13% |
| churn.change.lane_wait | ms | 290 | 235 | 362 | 44% | ±44% |
| churn.change.save | ms | 255 | 252 | 355 | 40% | ±40% |
| churn.change.total | ms | 16129 | 15886 | 16524 | 4% | ±5% |
| churn.core.cpu_mean | cores | 0.75 | 0.71 | 0.80 | 11% | ±11% |
| churn.core.cpu_peak_1s | cores | 1.77 | 1.68 | 1.92 | 13% | ±13% |
| churn.core.rss_peak | MiB | 145 | 129 | 151 | 15% | ±15% |
| churn.core.write | MiB | 635 | 547 | 641 | 15% | ±15% |
| churn.dns.answered_qps | q/s | 1000 | 1000 | 1000 | 0% | ±5% |
| churn.dns.max | µs | 260146 | 30799 | 661053 | 242% | ±242% |
| churn.dns.p50 | µs | 282 | 272 | 322 | 18% | ±18% |
| churn.dns.p90 | µs | 1160 | 1045 | 1411 | 32% | ±32% |
| churn.dns.p99 | µs | 5580 | 4278 | 39870 | 638% | ±638% |
| churn.dns.p999 | µs | 32203 | 15846 | 569857 | 1720% | ±1720% |
| churn.dns.refused | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| churn.dns.send_lag_p99 | µs | 2104 | 1348 | 15236 | 660% | ±660% |
| churn.dns.timeouts | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| churn.dns.unexpected | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| churn.edge.cpu_mean | cores | 0.23 | 0.23 | 0.27 | 17% | ±17% |
| churn.edge.cpu_peak_1s | cores | 0.43 | 0.37 | 0.52 | 36% | ±36% |
| churn.edge.rss_peak | MiB | 97.3 | 92.0 | 108 | 17% | ±17% |
| churn.edge.write | MiB | 1.52 | 1.51 | 1.58 | 5% | ±5% |
| churn.foreign_cpu | cores | 0.00 | 0.00 | 0.12 | 0% | > 0.12 |
| control.dns.p50 | µs | 60.0 | 50.0 | 72.0 | 37% | ±37% |
| control.dns.p99 | µs | 1991 | 707 | 7080 | 320% | ±320% |
| control.dns.p999 | µs | 9035 | 3989 | 45245 | 457% | ±457% |
| control.dns.send_lag_p99 | µs | 1088 | 277 | 2552 | 209% | ±209% |
| control.dns.timeouts | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| drain.core.cpu_mean | cores | 1.03 | 1.03 | 1.03 | 1% | ±5% |
| drain.core.cpu_peak_1s | cores | 1.56 | 1.48 | 1.62 | 9% | ±9% |
| drain.core.rss_peak | MiB | 82.0 | 81.8 | 82.9 | 1% | ±5% |
| drain.core.write | MiB | 159 | 144 | 168 | 15% | ±15% |
| drain.edge.cpu_mean | cores | 0.01 | 0.00 | 0.01 | 32% | ±32% |
| drain.edge.cpu_peak_1s | cores | 0.04 | 0.04 | 0.08 | 100% | ±100% |
| drain.edge.rss_peak | MiB | 131 | 115 | 148 | 26% | ±26% |
| drain.edge.write | MiB | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| drain.edge_logs_dropped | records | 226375 | 204651 | 246066 | 18% | ±18% |
| drain.foreign_cpu | cores | 0.04 | 0.03 | 0.08 | 106% | ±106% |
| drain.logged_ratio | ratio | 0.46 | 0.43 | 0.49 | 12% | ±12% |
| drain.secs | s | 1.04 | 1.04 | 1.05 | 1% | ±5% |
| end.core_data | MiB | 176 | 172 | 178 | 3% | ±5% |
| end.edge_data | MiB | 12.7 | 12.7 | 12.7 | 0% | ±5% |
| import.core.cpu_mean | cores | 0.99 | 0.99 | 0.99 | 1% | ±5% |
| import.core.cpu_peak_1s | cores | 1.69 | 1.53 | 1.90 | 22% | ±22% |
| import.core.rss_peak | MiB | 137 | 116 | 141 | 18% | ±18% |
| import.core.write | MiB | 140 | 139 | 144 | 4% | ±5% |
| import.edge.cpu_mean | cores | 0.00 | 0.00 | 0.00 | 59% | ±59% |
| import.edge.cpu_peak_1s | cores | 0.23 | 0.15 | 0.26 | 48% | ±48% |
| import.edge.rss_peak | MiB | 30.4 | 28.1 | 40.9 | 42% | ±42% |
| import.edge.write | MiB | 11.4 | 11.4 | 11.5 | 1% | ±5% |
| import.effective_s | s | 257 | 253 | 262 | 3% | ±5% |
| import.foreign_cpu | cores | 0.03 | 0.03 | 0.11 | 318% | ±318% |
| import.ingested_s.bench-allow | s | 5.18 | 4.93 | 5.66 | 14% | ±14% |
| import.ingested_s.bench-cold | s | 5.18 | 4.83 | 5.66 | 16% | ±16% |
| import.ingested_s.bench-hot | s | 2.16 | 1.92 | 2.37 | 21% | ±21% |
| import.published_s.bench-allow | s | 256 | 252 | 261 | 3% | ±5% |
| import.published_s.bench-block | s | 255 | 251 | 260 | 3% | ±5% |
| restart.core.cpu_mean | cores | 0.28 | 0.27 | 0.36 | 29% | ±29% |
| restart.core.cpu_peak_1s | cores | 0.68 | 0.53 | 1.03 | 74% | ±74% |
| restart.core.rss_peak | MiB | 146 | 129 | 151 | 15% | ±15% |
| restart.core.write | MiB | 98.4 | 74.6 | 101 | 27% | ±27% |
| restart.core_start | ms | 147 | 144 | 210 | 45% | ±45% |
| restart.core_stop | ms | 245 | 239 | 393 | 63% | ±63% |
| restart.dns.answered_qps | q/s | 1000 | 1000 | 1000 | 0% | ±5% |
| restart.dns.max | µs | 44299 | 13606 | 106001 | 209% | ±209% |
| restart.dns.p50 | µs | 281 | 264 | 320 | 20% | ±20% |
| restart.dns.p90 | µs | 1009 | 711 | 1555 | 84% | ±84% |
| restart.dns.p99 | µs | 4414 | 3808 | 11726 | 179% | ±179% |
| restart.dns.p999 | µs | 9254 | 8383 | 96161 | 949% | ±949% |
| restart.dns.refused | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| restart.dns.send_lag_p99 | µs | 2113 | 935 | 36963 | 1705% | ±1705% |
| restart.dns.timeouts | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| restart.dns.unexpected | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| restart.edge.cpu_mean | cores | 0.20 | 0.19 | 0.24 | 28% | ±28% |
| restart.edge.cpu_peak_1s | cores | 0.36 | 0.30 | 0.59 | 80% | ±80% |
| restart.edge.rss_peak | MiB | 99.8 | 97.9 | 109 | 11% | ±11% |
| restart.edge.write | MiB | 0.00 | 0.00 | 0.21 | 5400% | ±5400% |
| restart.edge_online | ms | 191 | 186 | 284 | 51% | ±51% |
| restart.foreign_cpu | cores | 0.29 | 0.09 | 0.47 | 131% | ±131% |
| run.core.hwm | MiB | 82.0 | 81.8 | 82.9 | 1% | ±5% |
| run.core.write | MiB | 2020 | 1791 | 2088 | 15% | ±15% |
| run.edge.hwm | MiB | 131 | 115 | 148 | 26% | ±26% |
| run.edge.write | MiB | 13.2 | 13.1 | 13.4 | 2% | ±5% |
| saturate.core.cpu_mean | cores | 1.12 | 1.10 | 1.16 | 6% | ±6% |
| saturate.core.cpu_peak_1s | cores | 1.25 | 1.21 | 1.37 | 13% | ±13% |
| saturate.core.rss_peak | MiB | 81.9 | 81.8 | 82.4 | 1% | ±5% |
| saturate.core.write | MiB | 724 | 629 | 785 | 22% | ±22% |
| saturate.dns.answered_qps | q/s | 21173 | 19673 | 22084 | 11% | ±11% |
| saturate.dns.max | µs | 66292 | 45169 | 98875 | 81% | ±81% |
| saturate.dns.p50 | µs | 2356 | 2275 | 2505 | 10% | ±10% |
| saturate.dns.p90 | µs | 5854 | 5597 | 6328 | 12% | ±12% |
| saturate.dns.p99 | µs | 11785 | 10897 | 13035 | 18% | ±18% |
| saturate.dns.p999 | µs | 18911 | 17288 | 20230 | 16% | ±16% |
| saturate.dns.refused | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| saturate.dns.send_lag_p99 | µs | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| saturate.dns.timeouts | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| saturate.dns.unexpected | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| saturate.edge.cpu_mean | cores | 2.40 | 2.35 | 2.45 | 4% | ±5% |
| saturate.edge.cpu_peak_1s | cores | 2.58 | 2.53 | 2.60 | 3% | ±5% |
| saturate.edge.rss_peak | MiB | 130 | 114 | 147 | 25% | ±25% |
| saturate.edge.write | MiB | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| saturate.foreign_cpu | cores | 0.06 | 0.04 | 0.09 | 96% | ±96% |
| steady.core.cpu_mean | cores | 0.37 | 0.35 | 0.40 | 14% | ±14% |
| steady.core.cpu_peak_1s | cores | 0.61 | 0.55 | 1.04 | 79% | ±79% |
| steady.core.rss_peak | MiB | 137 | 116 | 141 | 18% | ±18% |
| steady.core.write | MiB | 212 | 211 | 213 | 1% | ±5% |
| steady.dns.answered_qps | q/s | 1000 | 1000 | 1000 | 0% | ±5% |
| steady.dns.cold_block.p50 | µs | 216 | 206 | 240 | 16% | ±16% |
| steady.dns.cold_block.p99 | µs | 4501 | 3421 | 39679 | 806% | ±806% |
| steady.dns.exception.p50 | µs | 226 | 217 | 258 | 18% | ±18% |
| steady.dns.exception.p99 | µs | 4878 | 2962 | 32481 | 605% | ±605% |
| steady.dns.hot_block.p50 | µs | 106 | 99.0 | 109 | 9% | ±9% |
| steady.dns.hot_block.p99 | µs | 2980 | 2322 | 39058 | 1233% | ±1233% |
| steady.dns.max | µs | 103397 | 33261 | 224826 | 185% | ±185% |
| steady.dns.miss.p50 | µs | 377 | 374 | 457 | 22% | ±22% |
| steady.dns.miss.p99 | µs | 6308 | 4768 | 24874 | 319% | ±319% |
| steady.dns.p50 | µs | 273 | 258 | 312 | 20% | ±20% |
| steady.dns.p90 | µs | 820 | 760 | 1164 | 49% | ±49% |
| steady.dns.p99 | µs | 4933 | 4170 | 31165 | 547% | ±547% |
| steady.dns.p999 | µs | 23374 | 17181 | 120415 | 442% | ±442% |
| steady.dns.popular.p50 | µs | 267 | 256 | 313 | 21% | ±21% |
| steady.dns.popular.p99 | µs | 4925 | 4200 | 28722 | 498% | ±498% |
| steady.dns.refused | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| steady.dns.send_lag_p99 | µs | 1512 | 1088 | 17535 | 1088% | ±1088% |
| steady.dns.timeouts | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| steady.dns.unexpected | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| steady.edge.cpu_mean | cores | 0.22 | 0.21 | 0.25 | 19% | ±19% |
| steady.edge.cpu_peak_1s | cores | 0.47 | 0.30 | 0.61 | 67% | ±67% |
| steady.edge.rss_peak | MiB | 57.7 | 53.1 | 60.4 | 13% | ±13% |
| steady.edge.write | MiB | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| steady.foreign_cpu | cores | 0.00 | 0.00 | 0.50 | 0% | > 0.50 |
