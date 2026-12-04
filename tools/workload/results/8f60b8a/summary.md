> **Provisional harness-v3 checkpoint — known delivery-attribution flaw.** V3 reads latest delivery status after all edges answer and can attribute an earlier answer to a later publication. Its config/apply timings and derived comparisons are not accepted v4 baseline evidence. These raw results and historical interpretations are retained unchanged in substance. The standard (5 per build) and fanout (3 per build) campaign with harness v4 is deferred under #272 until the P1 incremental-build fix #275 merges.

# Workload baseline: 8f60b8a

- harness: picket-workload/3 (rev da563269), inputs picket-workload-feedgen/1 seed 1, profile `standard`, 5 run(s)
- build: commit 8f60b8a9aeb16be06735918c0729054adb9d48d7; cargo build --release --locked; rustc 1.100.0 (0ef1bc386 2026-11-09); RUSTFLAGS=-C link-arg=-fuse-ld=lld
- picket-core: `picket-core 0.1.0` sha256 82d8b4b0a1cd3d86
- picket-edge: `picket-edge 0.1.0` sha256 e075b09ec92e0218
- machine: 4 × INTEL(R) XEON(R) PLATINUM 8573C (x86_64), 18007 MiB RAM, kernel 6.18.64, cgroup cpu.max 400000 100000, memory.max 17179869184
- inputs:
  - bench-hot (adblock, 150000 rules, 2751984 bytes) sha256 c1a13c1aeb818ee9ed18173bda9cbd86b91254efd89abef2f5c693dceb21cc74
  - bench-cold (plain, 300000 rules, 4710351 bytes) sha256 b1c71b2e6015ae53a2ddd60e8f1c107e99d785eb4752426617be0eecb68beea7
  - bench-allow (adblock, 2000 rules, 40070 bytes) sha256 f6b378bf62af85dbe9cdcaf74f6bbdc038a29af37e7f9fe54fca628613556dbd
- load average (1 min) at each phase's start → end:
  - run-1: control 7.80→6.60 (foreign 0.06); import 6.60→3.47 (foreign 0.03); steady 3.84→2.45 (foreign 0.00); churn 2.45→1.94 (foreign 0.00); restart 1.94→1.79 (foreign 0.00); saturate 1.79→4.48 (foreign 0.03); drain 4.48→3.94 (foreign 0.03)
  - run-2: control 3.94→3.63 (foreign 0.08); import 3.50→2.11 (foreign 0.04); steady 1.94→1.81 (foreign 0.06); churn 1.81→1.37 (foreign 0.00); restart 1.37→1.32 (foreign 0.00); saturate 1.22→3.41 (foreign 0.09); drain 3.41→3.22 (foreign 0.03)
  - run-3: control 5.45→4.61 (foreign 0.05); import 4.61→2.81 (foreign 0.04); steady 2.45→2.35 (foreign 0.51); churn 2.35→2.50 (foreign 0.35); restart 2.50→2.27 (foreign 0.00); saturate 2.27→2.90 (foreign 0.05); drain 2.90→2.61 (foreign 0.03)
  - run-4: control 2.61→2.21 (foreign 0.06); import 2.21→1.55 (foreign 0.04); steady 1.68→1.72 (foreign 0.41); churn 1.72→1.87 (foreign 0.13); restart 1.87→1.82 (foreign 0.00); saturate 1.82→4.22 (foreign 0.08); drain 4.22→3.73 (foreign 0.06)
  - run-5: control 3.82→3.52 (foreign 0.03); import 3.52→2.15 (foreign 0.04); steady 2.13→2.16 (foreign 0.20); churn 2.16→1.49 (foreign 0.00); restart 1.49→1.33 (foreign 0.07); saturate 1.33→3.22 (foreign 0.07); drain 3.22→2.87 (foreign 0.07)

**Contended:** 3 phase window(s) ran with other processes using more than 0.25 cores on average: run-3/steady (0.51 cores), run-3/churn (0.35 cores), run-4/steady (0.41 cores). Treat their figures as upper bounds and prefer a rerun on a quiet machine.

| metric | unit | median | min | max | spread | detectable |
|---|---|---:|---:|---:|---:|---:|
| churn.activation.dns.p99 | µs | 4088 | 3129 | 6386 | 80% | ±80% |
| churn.change.apply | ms | 163 | 159 | 176 | 10% | ±10% |
| churn.change.build | ms | 663 | 583 | 808 | 34% | ±34% |
| churn.change.commit | ms | 16.5 | 11.4 | 22.5 | 67% | ±67% |
| churn.change.config | ms | 305 | 304 | 305 | 0% | ±5% |
| churn.change.debounce | ms | 9961 | 9948 | 9991 | 0% | ±5% |
| churn.change.failed | changes | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| churn.change.ingest | ms | 1341 | 1238 | 1471 | 17% | ±17% |
| churn.change.lane_wait | ms | 0.76 | 0.46 | 1.17 | 94% | ±94% |
| churn.change.save | ms | 271 | 252 | 313 | 23% | ±23% |
| churn.change.total | ms | 12759 | 12620 | 12974 | 3% | ±5% |
| churn.core.cpu_mean | cores | 0.66 | 0.62 | 0.69 | 10% | ±10% |
| churn.core.cpu_peak_1s | cores | 1.71 | 1.66 | 1.76 | 6% | ±6% |
| churn.core.rss_peak | MiB | 130 | 128 | 139 | 9% | ±9% |
| churn.core.write | MiB | 520 | 512 | 531 | 4% | ±5% |
| churn.dns.answered_qps | q/s | 1000 | 1000 | 1000 | 0% | ±5% |
| churn.dns.max | µs | 82659 | 68993 | 109433 | 49% | ±49% |
| churn.dns.p50 | µs | 278 | 271 | 315 | 16% | ±16% |
| churn.dns.p90 | µs | 1102 | 969 | 1233 | 24% | ±24% |
| churn.dns.p99 | µs | 4989 | 4545 | 8216 | 74% | ±74% |
| churn.dns.p999 | µs | 27109 | 20639 | 36431 | 58% | ±58% |
| churn.dns.refused | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| churn.dns.send_lag_p99 | µs | 1325 | 1195 | 3008 | 137% | ±137% |
| churn.dns.timeouts | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| churn.dns.unexpected | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| churn.edge.cpu_mean | cores | 0.22 | 0.22 | 0.26 | 14% | ±14% |
| churn.edge.cpu_peak_1s | cores | 0.32 | 0.28 | 0.38 | 31% | ±31% |
| churn.edge.rss_peak | MiB | 64.3 | 60.9 | 67.0 | 10% | ±10% |
| churn.edge.write | MiB | 0.14 | 0.11 | 0.18 | 50% | ±50% |
| churn.foreign_cpu | cores | 0.00 | 0.00 | 0.35 | 0% | > 0.35 |
| control.dns.p50 | µs | 65.0 | 56.0 | 80.0 | 37% | ±37% |
| control.dns.p99 | µs | 1754 | 998 | 9013 | 457% | ±457% |
| control.dns.p999 | µs | 9458 | 6333 | 77582 | 753% | ±753% |
| control.dns.send_lag_p99 | µs | 2844 | 411 | 20747 | 715% | ±715% |
| control.dns.timeouts | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| drain.core.cpu_mean | cores | 1.04 | 1.03 | 1.07 | 3% | ±5% |
| drain.core.cpu_peak_1s | cores | 1.58 | 1.57 | 1.72 | 9% | ±9% |
| drain.core.rss_peak | MiB | 88.1 | 85.4 | 90.8 | 6% | ±6% |
| drain.core.write | MiB | 143 | 137 | 149 | 8% | ±8% |
| drain.edge.cpu_mean | cores | 0.00 | 0.00 | 0.01 | 74% | ±74% |
| drain.edge.cpu_peak_1s | cores | 0.04 | 0.04 | 0.07 | 67% | ±67% |
| drain.edge.rss_peak | MiB | 98.9 | 94.2 | 109 | 15% | ±15% |
| drain.edge.write | MiB | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| drain.edge_logs_dropped | records | 217419 | 181780 | 221368 | 18% | ±18% |
| drain.foreign_cpu | cores | 0.03 | 0.03 | 0.07 | 112% | ±112% |
| drain.logged_ratio | ratio | 0.46 | 0.45 | 0.50 | 12% | ±12% |
| drain.secs | s | 1.06 | 1.05 | 1.32 | 25% | ±25% |
| end.core_data | MiB | 161 | 155 | 168 | 8% | ±8% |
| end.edge_data | MiB | 4.71 | 4.71 | 4.71 | 0% | ±5% |
| import.core.cpu_mean | cores | 0.81 | 0.81 | 0.82 | 1% | ±5% |
| import.core.cpu_peak_1s | cores | 1.56 | 1.48 | 1.68 | 13% | ±13% |
| import.core.rss_peak | MiB | 108 | 102 | 113 | 10% | ±10% |
| import.core.write | MiB | 136 | 134 | 137 | 2% | ±5% |
| import.edge.cpu_mean | cores | 0.00 | 0.00 | 0.00 | 92% | ±92% |
| import.edge.cpu_peak_1s | cores | 0.05 | 0.02 | 0.09 | 140% | ±140% |
| import.edge.rss_peak | MiB | 23.5 | 22.5 | 24.2 | 8% | ±8% |
| import.edge.write | MiB | 4.68 | 4.32 | 4.71 | 8% | ±8% |
| import.effective_s | s | 44.6 | 43.9 | 46.1 | 5% | ±5% |
| import.foreign_cpu | cores | 0.04 | 0.03 | 0.04 | 27% | ±27% |
| import.ingested_s.bench-allow | s | 5.00 | 4.78 | 5.16 | 8% | ±8% |
| import.ingested_s.bench-cold | s | 5.00 | 4.68 | 5.16 | 10% | ±10% |
| import.ingested_s.bench-hot | s | 1.96 | 1.85 | 2.14 | 15% | ±15% |
| import.published_s.bench-allow | s | 43.8 | 43.1 | 45.2 | 5% | ±5% |
| import.published_s.bench-block | s | 42.9 | 42.3 | 44.3 | 5% | ±5% |
| restart.core.cpu_mean | cores | 0.30 | 0.27 | 0.31 | 11% | ±11% |
| restart.core.cpu_peak_1s | cores | 0.67 | 0.54 | 0.85 | 47% | ±47% |
| restart.core.rss_peak | MiB | 130 | 128 | 140 | 9% | ±9% |
| restart.core.write | MiB | 96.8 | 94.1 | 102 | 8% | ±8% |
| restart.core_start | ms | 139 | 87.9 | 155 | 48% | ±48% |
| restart.core_stop | ms | 256 | 244 | 317 | 28% | ±28% |
| restart.dns.answered_qps | q/s | 1000 | 1000 | 1000 | 0% | ±5% |
| restart.dns.max | µs | 34539 | 11897 | 83872 | 208% | ±208% |
| restart.dns.p50 | µs | 275 | 228 | 314 | 31% | ±31% |
| restart.dns.p90 | µs | 922 | 648 | 1310 | 72% | ±72% |
| restart.dns.p99 | µs | 5139 | 3983 | 6074 | 41% | ±41% |
| restart.dns.p999 | µs | 13400 | 7716 | 26690 | 142% | ±142% |
| restart.dns.refused | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| restart.dns.send_lag_p99 | µs | 1233 | 879 | 5712 | 392% | ±392% |
| restart.dns.timeouts | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| restart.dns.unexpected | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| restart.edge.cpu_mean | cores | 0.21 | 0.17 | 0.23 | 28% | ±28% |
| restart.edge.cpu_peak_1s | cores | 0.31 | 0.28 | 0.46 | 59% | ±59% |
| restart.edge.rss_peak | MiB | 66.2 | 61.5 | 71.7 | 15% | ±15% |
| restart.edge.write | MiB | 0.02 | 0.00 | 0.22 | 1375% | ±1375% |
| restart.edge_online | ms | 180 | 144 | 200 | 32% | ±32% |
| restart.foreign_cpu | cores | 0.00 | 0.00 | 0.07 | 0% | > 0.07 |
| run.core.hwm | MiB | 88.1 | 85.4 | 90.8 | 6% | ±6% |
| run.core.write | MiB | 1906 | 1831 | 2001 | 9% | ±9% |
| run.edge.hwm | MiB | 98.9 | 94.2 | 109 | 15% | ±15% |
| run.edge.write | MiB | 5.04 | 4.97 | 5.20 | 4% | ±5% |
| saturate.core.cpu_mean | cores | 1.16 | 1.08 | 1.19 | 9% | ±9% |
| saturate.core.cpu_peak_1s | cores | 1.31 | 1.22 | 1.40 | 13% | ±13% |
| saturate.core.rss_peak | MiB | 87.8 | 85.1 | 90.2 | 6% | ±6% |
| saturate.core.write | MiB | 757 | 665 | 847 | 24% | ±24% |
| saturate.dns.answered_qps | q/s | 20029 | 18247 | 20843 | 13% | ±13% |
| saturate.dns.max | µs | 61772 | 40353 | 102860 | 101% | ±101% |
| saturate.dns.p50 | µs | 2366 | 2257 | 2614 | 15% | ±15% |
| saturate.dns.p90 | µs | 6510 | 6229 | 7212 | 15% | ±15% |
| saturate.dns.p99 | µs | 13151 | 11944 | 14074 | 16% | ±16% |
| saturate.dns.p999 | µs | 21379 | 19132 | 23747 | 22% | ±22% |
| saturate.dns.refused | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| saturate.dns.send_lag_p99 | µs | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| saturate.dns.timeouts | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| saturate.dns.unexpected | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| saturate.edge.cpu_mean | cores | 2.38 | 2.28 | 2.45 | 7% | ±7% |
| saturate.edge.cpu_peak_1s | cores | 2.53 | 2.51 | 2.66 | 6% | ±6% |
| saturate.edge.rss_peak | MiB | 98.7 | 92.6 | 108 | 16% | ±16% |
| saturate.edge.write | MiB | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| saturate.foreign_cpu | cores | 0.07 | 0.03 | 0.09 | 78% | ±78% |
| steady.core.cpu_mean | cores | 0.42 | 0.38 | 0.44 | 15% | ±15% |
| steady.core.cpu_peak_1s | cores | 0.73 | 0.60 | 1.02 | 58% | ±58% |
| steady.core.rss_peak | MiB | 104 | 99.6 | 113 | 13% | ±13% |
| steady.core.write | MiB | 210 | 208 | 212 | 2% | ±5% |
| steady.dns.answered_qps | q/s | 1000 | 1000 | 1000 | 0% | ±5% |
| steady.dns.cold_block.p50 | µs | 214 | 208 | 234 | 12% | ±12% |
| steady.dns.cold_block.p99 | µs | 6440 | 4191 | 9998 | 90% | ±90% |
| steady.dns.exception.p50 | µs | 266 | 240 | 277 | 14% | ±14% |
| steady.dns.exception.p99 | µs | 4714 | 1636 | 25974 | 516% | ±516% |
| steady.dns.hot_block.p50 | µs | 105 | 103 | 116 | 12% | ±12% |
| steady.dns.hot_block.p99 | µs | 3241 | 2905 | 15416 | 386% | ±386% |
| steady.dns.max | µs | 86264 | 47501 | 169895 | 142% | ±142% |
| steady.dns.miss.p50 | µs | 409 | 382 | 413 | 8% | ±8% |
| steady.dns.miss.p99 | µs | 6999 | 4277 | 25036 | 297% | ±297% |
| steady.dns.p50 | µs | 283 | 268 | 293 | 9% | ±9% |
| steady.dns.p90 | µs | 999 | 678 | 1130 | 45% | ±45% |
| steady.dns.p99 | µs | 5452 | 3949 | 18280 | 263% | ±263% |
| steady.dns.p999 | µs | 29079 | 11925 | 94615 | 284% | ±284% |
| steady.dns.popular.p50 | µs | 282 | 266 | 291 | 9% | ±9% |
| steady.dns.popular.p99 | µs | 5384 | 4097 | 18214 | 262% | ±262% |
| steady.dns.refused | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| steady.dns.send_lag_p99 | µs | 1584 | 1230 | 17082 | 1001% | ±1001% |
| steady.dns.timeouts | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| steady.dns.unexpected | queries | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| steady.edge.cpu_mean | cores | 0.23 | 0.21 | 0.25 | 18% | ±18% |
| steady.edge.cpu_peak_1s | cores | 0.44 | 0.31 | 0.58 | 61% | ±61% |
| steady.edge.rss_peak | MiB | 49.3 | 46.6 | 49.9 | 7% | ±7% |
| steady.edge.write | MiB | 0.00 | 0.00 | 0.00 | 0% | > 0.00 |
| steady.foreign_cpu | cores | 0.20 | 0.00 | 0.51 | 257% | ±257% |
