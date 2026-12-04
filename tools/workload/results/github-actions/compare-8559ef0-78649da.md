# 8559ef0 → 78649da

Base: 8559ef0 (5 runs, profile standard); new: 78649da (5 runs, profile standard).

14 regression(s), 13 improvement(s) beyond noise.

With 5 runs a side, two sets of runs of one build separate completely by chance with probability 0.8% per metric: up to 0.9 of the 111 metrics compared, before the noise band filters them. Treat a lone call as a candidate and rerun with more repeats (5 a side: 0.8%).

| metric | unit | base median [range] | new median [range] | Δ | noise band | verdict |
|---|---|---:|---:|---:|---:|---|
| churn.activation.dns.p99 | µs | 435 [392–537] | 344 [308–403] | -20.9% | ±33% | within noise |
| churn.change.apply | ms | 167 [154–172] | 157 [154–166] | -5.8% | ±11% | within noise |
| churn.change.build | ms | 166 [163–167] | 1857 [1822–1920] | +1022.0% | ±5% | **regression** |
| churn.change.commit | ms | 52.3 [50.3–52.9] | 7.97 [7.11–9.60] | -84.8% | ±31% | improvement |
| churn.change.config | ms | 303 [302–303] | 303 [302–303] | -0.1% | ±5% | within noise |
| churn.change.debounce | ms | 9977 [9953–9986] | 9980 [9963–9995] | +0.0% | ±5% | within noise |
| churn.change.failed | changes | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| churn.change.ingest | ms | 1857 [1810–1867] | 808 [796–859] | -56.5% | ±8% | improvement |
| churn.change.lane_wait | ms | 0.21 [0.12–0.48] | 180 [172–184] | +83702.8% | ±169% | **regression** |
| churn.change.save | ms | 29.3 [29.0–30.2] | 153 [151–164] | +421.3% | ±8% | **regression** |
| churn.change.total | ms | 12537 [12504–12581] | 13836 [13754–13886] | +10.4% | ±5% | **regression** |
| churn.core.cpu_mean | cores | 0.35 [0.35–0.36] | 0.47 [0.45–0.47] | +33.7% | ±5% | **regression** |
| churn.core.cpu_peak_1s | cores | 1.23 [1.22–1.31] | 1.41 [1.38–1.43] | +14.6% | ±7% | **regression** |
| churn.core.rss_peak | MiB | 191 [180–196] | 142 [136–152] | -25.8% | ±11% | improvement |
| churn.core.write | MiB | 815 [813–819] | 552 [545–557] | -32.3% | ±5% | improvement |
| churn.dns.answered_qps | q/s | 1000 [1000–1000] | 1000 [1000–1000] | -0.0% | ±5% | info |
| churn.dns.max | µs | 4875 [3888–5508] | 4853 [3702–5646] | -0.5% | ±40% | info |
| churn.dns.p50 | µs | 116 [112–117] | 122 [113–126] | +5.2% | ±11% | within noise |
| churn.dns.p90 | µs | 196 [191–199] | 209 [193–215] | +6.6% | ±11% | within noise |
| churn.dns.p99 | µs | 458 [413–478] | 493 [455–530] | +7.6% | ±15% | within noise |
| churn.dns.p999 | µs | 1873 [1829–2012] | 1710 [1649–1906] | -8.7% | ±15% | within noise |
| churn.dns.refused | queries | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| churn.dns.send_lag_p99 | µs | 72.0 [70.0–72.0] | 73.0 [72.0–73.0] | +1.4% | ±5% | info |
| churn.dns.timeouts | queries | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| churn.dns.unexpected | queries | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| churn.edge.cpu_mean | cores | 0.11 [0.11–0.11] | 0.12 [0.11–0.12] | +7.2% | ±10% | within noise |
| churn.edge.cpu_peak_1s | cores | 0.16 [0.15–0.17] | 0.17 [0.16–0.17] | +6.2% | ±12% | within noise |
| churn.edge.rss_peak | MiB | 73.6 [61.7–76.9] | 74.6 [68.9–78.7] | +1.3% | ±21% | within noise |
| churn.edge.write | MiB | 1.51 [1.51–1.51] | 1.51 [1.51–1.51] | +0.0% | ±5% | within noise |
| churn.foreign_cpu | cores | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | info |
| control.dns.p50 | µs | 39.0 [29.0–58.0] | 41.0 [39.0–45.0] | +5.1% | ±74% | info |
| control.dns.p99 | µs | 201 [198–331] | 218 [195–257] | +8.5% | ±66% | info |
| control.dns.p999 | µs | 244 [224–391] | 251 [242–318] | +2.9% | ±68% | info |
| control.dns.send_lag_p99 | µs | 65.0 [65.0–69.0] | 68.0 [65.0–69.0] | +4.6% | ±6% | info |
| control.dns.timeouts | queries | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | info |
| drain.core.cpu_mean | cores | 1.02 [1.01–1.03] | 1.03 [1.03–1.04] | +0.7% | ±5% | within noise |
| drain.core.cpu_peak_1s | cores | 1.56 [1.40–1.64] | 1.60 [1.52–1.72] | +2.6% | ±15% | within noise |
| drain.core.rss_peak | MiB | 85.7 [85.1–85.9] | 84.1 [82.4–85.6] | -1.8% | ±5% | within noise |
| drain.core.write | MiB | 262 [244–275] | 216 [192–235] | -17.5% | ±20% | within noise |
| drain.edge.cpu_mean | cores | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +36.8% | ±43% | within noise |
| drain.edge.cpu_peak_1s | cores | 0.04 [0.02–0.06] | 0.06 [0.04–0.06] | +50.0% | ±100% | within noise |
| drain.edge.rss_peak | MiB | 127 [117–132] | 136 [126–149] | +7.5% | ±17% | within noise |
| drain.edge.write | MiB | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| drain.edge_logs_dropped | records | 554127 [549291–591905] | 540016 [531827–556932] | -2.5% | ±8% | within noise |
| drain.foreign_cpu | cores | 0.01 [0.00–0.01] | 0.01 [0.01–0.01] | -14.1% | ±52% | info |
| drain.logged_ratio | ratio | 0.31 [0.30–0.32] | 0.31 [0.30–0.33] | -1.5% | ±11% | info |
| drain.secs | s | 0.77 [0.51–0.77] | 0.77 [0.51–0.77] | +0.7% | ±34% | within noise |
| end.core_data | MiB | 492 [488–497] | 205 [201–216] | -58.3% | ±7% | improvement |
| end.edge_data | MiB | 12.7 [12.7–12.7] | 12.7 [12.7–12.7] | +0.0% | ±5% | within noise |
| import.core.cpu_mean | cores | 0.75 [0.74–0.75] | 0.96 [0.96–0.96] | +28.7% | ±5% | **regression** |
| import.core.cpu_peak_1s | cores | 1.26 [1.22–1.28] | 1.60 [1.60–1.64] | +27.0% | ±5% | **regression** |
| import.core.rss_peak | MiB | 162 [156–173] | 129 [125–142] | -20.1% | ±14% | improvement |
| import.core.write | MiB | 1405 [1402–1407] | 138 [137–138] | -90.2% | ±5% | improvement |
| import.edge.cpu_mean | cores | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | -47.1% | ±103% | within noise |
| import.edge.cpu_peak_1s | cores | 0.06 [0.02–0.10] | 0.11 [0.10–0.13] | +83.3% | ±133% | within noise |
| import.edge.rss_peak | MiB | 29.4 [21.9–35.7] | 36.1 [30.6–49.2] | +22.7% | ±51% | within noise |
| import.edge.write | MiB | 11.3 [10.6–11.3] | 11.4 [11.4–11.4] | +0.0% | ±7% | within noise |
| import.effective_s | s | 38.4 [37.9–38.6] | 167 [166–167] | +334.3% | ±5% | **regression** |
| import.foreign_cpu | cores | 0.01 [0.01–0.13] | 0.01 [0.00–0.03] | -18.2% | ±1765% | info |
| import.ingested_s.bench-allow | s | 5.83 [5.68–5.95] | 3.12 [3.01–3.13] | -46.5% | ±5% | improvement |
| import.ingested_s.bench-cold | s | 5.83 [5.69–5.93] | 3.01 [3.01–3.13] | -48.3% | ±5% | improvement |
| import.ingested_s.bench-hot | s | 1.84 [1.71–1.84] | 1.27 [1.17–1.29] | -30.6% | ±10% | improvement |
| import.published_s.bench-allow | s | 37.7 [37.1–37.8] | 166 [165–167] | +341.2% | ±5% | **regression** |
| import.published_s.bench-block | s | 36.1 [35.5–36.2] | 166 [164–166] | +359.0% | ±5% | **regression** |
| restart.core.cpu_mean | cores | 0.12 [0.11–0.12] | 0.16 [0.16–0.18] | +40.1% | ±16% | **regression** |
| restart.core.cpu_peak_1s | cores | 0.28 [0.24–0.36] | 0.37 [0.31–0.50] | +32.3% | ±51% | within noise |
| restart.core.rss_peak | MiB | 191 [180–196] | 142 [136–152] | -25.9% | ±11% | improvement |
| restart.core.write | MiB | 94.5 [92.6–95.0] | 96.9 [93.5–98.9] | +2.6% | ±6% | within noise |
| restart.core_start | ms | 75.1 [55.5–75.4] | 75.3 [74.8–75.9] | +0.3% | ±26% | within noise |
| restart.core_stop | ms | 231 [231–246] | 229 [227–267] | -1.1% | ±17% | within noise |
| restart.dns.answered_qps | q/s | 1000 [1000–1000] | 1000 [1000–1000] | -0.0% | ±5% | info |
| restart.dns.max | µs | 2107 [1961–4067] | 2980 [2497–4587] | +41.4% | ±100% | info |
| restart.dns.p50 | µs | 117 [109–122] | 124 [115–127] | +6.0% | ±11% | within noise |
| restart.dns.p90 | µs | 191 [183–197] | 203 [187–214] | +6.3% | ±13% | within noise |
| restart.dns.p99 | µs | 305 [280–328] | 320 [294–441] | +4.9% | ±46% | within noise |
| restart.dns.p999 | µs | 1167 [861–1324] | 1089 [1052–1651] | -6.7% | ±55% | within noise |
| restart.dns.refused | queries | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| restart.dns.send_lag_p99 | µs | 71.0 [44.0–72.0] | 72.0 [71.0–73.0] | +1.4% | ±39% | info |
| restart.dns.timeouts | queries | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| restart.dns.unexpected | queries | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| restart.edge.cpu_mean | cores | 0.09 [0.09–0.10] | 0.10 [0.09–0.10] | +8.6% | ±12% | within noise |
| restart.edge.cpu_peak_1s | cores | 0.12 [0.12–0.14] | 0.14 [0.13–0.15] | +16.7% | ±17% | within noise |
| restart.edge.rss_peak | MiB | 74.8 [60.2–77.5] | 77.1 [69.4–79.5] | +3.1% | ±23% | within noise |
| restart.edge.write | MiB | 0.00 [0.00–0.14] | 0.12 [0.00–0.16] | +3100.0% | ±3500% | within noise |
| restart.edge_online | ms | 99.4 [79.9–99.8] | 100 [98.9–102] | +0.7% | ±20% | within noise |
| restart.foreign_cpu | cores | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | info |
| run.core.hwm | MiB | 85.7 [85.1–85.9] | 84.1 [82.4–85.6] | -1.8% | ±5% | within noise |
| run.core.write | MiB | 4334 [4266–4429] | 2603 [2530–2806] | -39.9% | ±11% | improvement |
| run.edge.hwm | MiB | 127 [117–132] | 136 [126–149] | +7.5% | ±17% | within noise |
| run.edge.write | MiB | 13.0 [13.0–13.2] | 13.1 [13.0–13.2] | +1.0% | ±5% | within noise |
| saturate.core.cpu_mean | cores | 1.17 [1.14–1.18] | 1.20 [1.14–1.21] | +1.8% | ±6% | within noise |
| saturate.core.cpu_peak_1s | cores | 1.26 [1.24–1.27] | 1.33 [1.27–1.35] | +5.6% | ±6% | within noise |
| saturate.core.rss_peak | MiB | 81.6 [81.1–83.6] | 83.8 [82.2–85.6] | +2.6% | ±5% | within noise |
| saturate.core.write | MiB | 1456 [1398–1567] | 1325 [1251–1525] | -9.0% | ±21% | within noise |
| saturate.dns.answered_qps | q/s | 47897 [47307–50010] | 46516 [45726–46981] | -2.9% | ±6% | within noise |
| saturate.dns.max | µs | 9843 [9519–12496] | 10616 [9500–12290] | +7.9% | ±30% | info |
| saturate.dns.p50 | µs | 1117 [1074–1136] | 1163 [1147–1177] | +4.1% | ±6% | info |
| saturate.dns.p90 | µs | 2519 [2412–2557] | 2579 [2568–2641] | +2.4% | ±6% | info |
| saturate.dns.p99 | µs | 4022 [3800–4056] | 4026 [4017–4168] | +0.1% | ±6% | info |
| saturate.dns.p999 | µs | 5593 [5217–5642] | 5527 [5465–5628] | -1.2% | ±8% | info |
| saturate.dns.refused | queries | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| saturate.dns.send_lag_p99 | µs | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | info |
| saturate.dns.timeouts | queries | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| saturate.dns.unexpected | queries | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| saturate.edge.cpu_mean | cores | 2.23 [2.21–2.25] | 2.21 [2.20–2.28] | -0.7% | ±5% | within noise |
| saturate.edge.cpu_peak_1s | cores | 2.37 [2.33–2.44] | 2.36 [2.35–2.48] | -0.4% | ±5% | within noise |
| saturate.edge.rss_peak | MiB | 126 [116–132] | 135 [126–149] | +7.2% | ±17% | within noise |
| saturate.edge.write | MiB | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| saturate.foreign_cpu | cores | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | info |
| steady.core.cpu_mean | cores | 0.17 [0.17–0.17] | 0.22 [0.21–0.22] | +28.7% | ±5% | **regression** |
| steady.core.cpu_peak_1s | cores | 0.23 [0.22–0.23] | 0.28 [0.28–0.29] | +21.7% | ±5% | **regression** |
| steady.core.rss_peak | MiB | 162 [156–172] | 129 [125–142] | -19.9% | ±14% | improvement |
| steady.core.write | MiB | 213 [212–215] | 210 [208–211] | -1.1% | ±5% | within noise |
| steady.dns.answered_qps | q/s | 1000 [1000–1000] | 1000 [1000–1000] | -0.0% | ±5% | info |
| steady.dns.cold_block.p50 | µs | 92.0 [86.0–94.0] | 96.0 [85.0–105] | +4.3% | ±21% | within noise |
| steady.dns.cold_block.p99 | µs | 277 [257–294] | 283 [188–327] | +2.2% | ±49% | within noise |
| steady.dns.exception.p50 | µs | 110 [106–117] | 116 [105–128] | +5.5% | ±20% | within noise |
| steady.dns.exception.p99 | µs | 311 [216–317] | 339 [247–494] | +9.0% | ±73% | within noise |
| steady.dns.hot_block.p50 | µs | 54.0 [50.0–54.0] | 56.0 [50.0–63.0] | +3.7% | ±23% | within noise |
| steady.dns.hot_block.p99 | µs | 190 [159–203] | 176 [134–195] | -7.4% | ±35% | within noise |
| steady.dns.max | µs | 3756 [3077–5708] | 3767 [2766–4732] | +0.3% | ±70% | info |
| steady.dns.miss.p50 | µs | 174 [166–180] | 183 [168–196] | +5.2% | ±15% | within noise |
| steady.dns.miss.p99 | µs | 430 [408–473] | 428 [378–466] | -0.5% | ±21% | within noise |
| steady.dns.p50 | µs | 118 [113–120] | 123 [115–132] | +4.2% | ±14% | within noise |
| steady.dns.p90 | µs | 193 [187–198] | 201 [189–215] | +4.1% | ±13% | within noise |
| steady.dns.p99 | µs | 327 [291–336] | 321 [291–331] | -1.8% | ±14% | within noise |
| steady.dns.p999 | µs | 1319 [1217–1411] | 1209 [1202–1755] | -8.3% | ±46% | within noise |
| steady.dns.popular.p50 | µs | 118 [113–121] | 124 [116–132] | +5.1% | ±13% | within noise |
| steady.dns.popular.p99 | µs | 320 [290–336] | 319 [288–325] | -0.3% | ±14% | within noise |
| steady.dns.refused | queries | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| steady.dns.send_lag_p99 | µs | 73.0 [72.0–73.0] | 72.0 [72.0–72.0] | -1.4% | ±5% | info |
| steady.dns.timeouts | queries | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| steady.dns.unexpected | queries | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| steady.edge.cpu_mean | cores | 0.11 [0.10–0.11] | 0.12 [0.11–0.12] | +7.0% | ±14% | within noise |
| steady.edge.cpu_peak_1s | cores | 0.13 [0.13–0.14] | 0.14 [0.13–0.15] | +7.7% | ±14% | within noise |
| steady.edge.rss_peak | MiB | 46.7 [43.9–51.8] | 48.5 [46.8–50.6] | +4.0% | ±17% | within noise |
| steady.edge.write | MiB | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| steady.foreign_cpu | cores | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | info |
