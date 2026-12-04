> **Provisional harness-v3 checkpoint — known delivery-attribution flaw.** V3 reads latest delivery status after all edges answer and can attribute an earlier answer to a later publication. Its config/apply timings and derived comparisons are not accepted v4 baseline evidence. These raw results and historical interpretations are retained unchanged in substance. The standard (5 per build) and fanout (3 per build) campaign with harness v4 is deferred under #272 until the P1 incremental-build fix #275 merges.

# 78649da → 8f60b8a

Base: 78649da (5 runs, profile standard); new: 8f60b8a (5 runs, profile standard).

**78649da:** 5 phase window(s) ran with other processes using CPU: run-1/restart (0.44 cores), run-3/restart (0.29 cores), run-4/restart (0.47 cores), run-5/control (0.54 cores), run-5/steady (0.50 cores)

**8f60b8a:** 3 phase window(s) ran with other processes using CPU: run-3/steady (0.51 cores), run-3/churn (0.35 cores), run-4/steady (0.41 cores)

3 regression(s), 19 improvement(s) beyond noise.

With 5 runs a side, two sets of runs of one build separate completely by chance with probability 0.8% per metric: up to 0.9 of the 111 metrics compared, before the noise band filters them. Treat a lone call as a candidate and rerun with more repeats (5 a side: 0.8%).

| metric | unit | base median [range] | new median [range] | Δ | noise band | verdict |
|---|---|---:|---:|---:|---:|---|
| churn.activation.dns.p99 | µs | 4222 [4011–12340] | 4088 [3129–6386] | -3.2% | ±197% | within noise |
| churn.change.apply | ms | 255 [240–297] | 163 [159–176] | -36.0% | ±22% | improvement |
| churn.change.build | ms | 3111 [2932–3720] | 663 [583–808] | -78.7% | ±34% | improvement |
| churn.change.commit | ms | 15.0 [13.9–20.4] | 16.5 [11.4–22.5] | +9.9% | ±67% | within noise |
| churn.change.config | ms | 304 [303–305] | 305 [304–305] | +0.2% | ±5% | within noise |
| churn.change.debounce | ms | 9959 [9948–9978] | 9961 [9948–9991] | +0.0% | ±5% | within noise |
| churn.change.failed | changes | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| churn.change.ingest | ms | 1354 [1272–1451] | 1341 [1238–1471] | -1.0% | ±17% | within noise |
| churn.change.lane_wait | ms | 290 [235–362] | 0.76 [0.46–1.17] | -99.7% | ±94% | improvement |
| churn.change.save | ms | 255 [252–355] | 271 [252–313] | +6.5% | ±40% | within noise |
| churn.change.total | ms | 16129 [15886–16524] | 12759 [12620–12974] | -20.9% | ±5% | improvement |
| churn.core.cpu_mean | cores | 0.75 [0.71–0.80] | 0.66 [0.62–0.69] | -11.2% | ±11% | within noise |
| churn.core.cpu_peak_1s | cores | 1.77 [1.68–1.92] | 1.71 [1.66–1.76] | -3.3% | ±13% | within noise |
| churn.core.rss_peak | MiB | 145 [129–151] | 130 [128–139] | -10.4% | ±15% | within noise |
| churn.core.write | MiB | 635 [547–641] | 520 [512–531] | -18.1% | ±15% | improvement |
| churn.dns.answered_qps | q/s | 1000 [1000–1000] | 1000 [1000–1000] | +0.0% | ±5% | info |
| churn.dns.max | µs | 260146 [30799–661053] | 82659 [68993–109433] | -68.2% | ±242% | info |
| churn.dns.p50 | µs | 282 [272–322] | 278 [271–315] | -1.4% | ±18% | within noise |
| churn.dns.p90 | µs | 1160 [1045–1411] | 1102 [969–1233] | -5.0% | ±32% | within noise |
| churn.dns.p99 | µs | 5580 [4278–39870] | 4989 [4545–8216] | -10.6% | ±638% | within noise |
| churn.dns.p999 | µs | 32203 [15846–569857] | 27109 [20639–36431] | -15.8% | ±1720% | within noise |
| churn.dns.refused | queries | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| churn.dns.send_lag_p99 | µs | 2104 [1348–15236] | 1325 [1195–3008] | -37.0% | ±660% | info |
| churn.dns.timeouts | queries | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| churn.dns.unexpected | queries | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| churn.edge.cpu_mean | cores | 0.23 [0.23–0.27] | 0.22 [0.22–0.26] | -3.4% | ±17% | within noise |
| churn.edge.cpu_peak_1s | cores | 0.43 [0.37–0.52] | 0.32 [0.28–0.38] | -25.3% | ±36% | within noise |
| churn.edge.rss_peak | MiB | 97.3 [92.0–108] | 64.3 [60.9–67.0] | -33.9% | ±17% | improvement |
| churn.edge.write | MiB | 1.52 [1.51–1.58] | 0.14 [0.11–0.18] | -90.7% | ±50% | improvement |
| churn.foreign_cpu | cores | 0.00 [0.00–0.12] | 0.00 [0.00–0.35] | +0.0% | ±5% | info |
| control.dns.p50 | µs | 60.0 [50.0–72.0] | 65.0 [56.0–80.0] | +8.3% | ±37% | info |
| control.dns.p99 | µs | 1991 [707–7080] | 1754 [998–9013] | -11.9% | ±457% | info |
| control.dns.p999 | µs | 9035 [3989–45245] | 9458 [6333–77582] | +4.7% | ±753% | info |
| control.dns.send_lag_p99 | µs | 1088 [277–2552] | 2844 [411–20747] | +161.4% | ±715% | info |
| control.dns.timeouts | queries | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | info |
| drain.core.cpu_mean | cores | 1.03 [1.03–1.03] | 1.04 [1.03–1.07] | +0.9% | ±5% | within noise |
| drain.core.cpu_peak_1s | cores | 1.56 [1.48–1.62] | 1.58 [1.57–1.72] | +1.1% | ±9% | within noise |
| drain.core.rss_peak | MiB | 82.0 [81.8–82.9] | 88.1 [85.4–90.8] | +7.4% | ±6% | **regression** |
| drain.core.write | MiB | 159 [144–168] | 143 [137–149] | -10.4% | ±15% | within noise |
| drain.edge.cpu_mean | cores | 0.01 [0.00–0.01] | 0.00 [0.00–0.01] | -3.0% | ±74% | within noise |
| drain.edge.cpu_peak_1s | cores | 0.04 [0.04–0.08] | 0.04 [0.04–0.07] | +0.0% | ±100% | within noise |
| drain.edge.rss_peak | MiB | 131 [115–148] | 98.9 [94.2–109] | -24.6% | ±26% | within noise |
| drain.edge.write | MiB | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| drain.edge_logs_dropped | records | 226375 [204651–246066] | 217419 [181780–221368] | -4.0% | ±18% | within noise |
| drain.foreign_cpu | cores | 0.04 [0.03–0.08] | 0.03 [0.03–0.07] | -20.3% | ±112% | info |
| drain.logged_ratio | ratio | 0.46 [0.43–0.49] | 0.46 [0.45–0.50] | -0.7% | ±12% | info |
| drain.secs | s | 1.04 [1.04–1.05] | 1.06 [1.05–1.32] | +1.8% | ±25% | within noise |
| end.core_data | MiB | 176 [172–178] | 161 [155–168] | -8.4% | ±8% | improvement |
| end.edge_data | MiB | 12.7 [12.7–12.7] | 4.71 [4.71–4.71] | -63.0% | ±5% | improvement |
| import.core.cpu_mean | cores | 0.99 [0.99–0.99] | 0.81 [0.81–0.82] | -17.6% | ±5% | improvement |
| import.core.cpu_peak_1s | cores | 1.69 [1.53–1.90] | 1.56 [1.48–1.68] | -7.9% | ±22% | within noise |
| import.core.rss_peak | MiB | 137 [116–141] | 108 [102–113] | -21.4% | ±18% | improvement |
| import.core.write | MiB | 140 [139–144] | 136 [134–137] | -2.6% | ±5% | within noise |
| import.edge.cpu_mean | cores | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +4.1% | ±92% | within noise |
| import.edge.cpu_peak_1s | cores | 0.23 [0.15–0.26] | 0.05 [0.02–0.09] | -78.3% | ±140% | within noise |
| import.edge.rss_peak | MiB | 30.4 [28.1–40.9] | 23.5 [22.5–24.2] | -22.7% | ±42% | within noise |
| import.edge.write | MiB | 11.4 [11.4–11.5] | 4.68 [4.32–4.71] | -58.9% | ±8% | improvement |
| import.effective_s | s | 257 [253–262] | 44.6 [43.9–46.1] | -82.6% | ±5% | improvement |
| import.foreign_cpu | cores | 0.03 [0.03–0.11] | 0.04 [0.03–0.04] | +31.8% | ±318% | info |
| import.ingested_s.bench-allow | s | 5.18 [4.93–5.66] | 5.00 [4.78–5.16] | -3.4% | ±14% | within noise |
| import.ingested_s.bench-cold | s | 5.18 [4.83–5.66] | 5.00 [4.68–5.16] | -3.4% | ±16% | within noise |
| import.ingested_s.bench-hot | s | 2.16 [1.92–2.37] | 1.96 [1.85–2.14] | -9.1% | ±21% | within noise |
| import.published_s.bench-allow | s | 256 [252–261] | 43.8 [43.1–45.2] | -82.9% | ±5% | improvement |
| import.published_s.bench-block | s | 255 [251–260] | 42.9 [42.3–44.3] | -83.1% | ±5% | improvement |
| restart.core.cpu_mean | cores | 0.28 [0.27–0.36] | 0.30 [0.27–0.31] | +6.6% | ±29% | within noise |
| restart.core.cpu_peak_1s | cores | 0.68 [0.53–1.03] | 0.67 [0.54–0.85] | -1.5% | ±74% | within noise |
| restart.core.rss_peak | MiB | 146 [129–151] | 130 [128–140] | -10.4% | ±15% | within noise |
| restart.core.write | MiB | 98.4 [74.6–101] | 96.8 [94.1–102] | -1.6% | ±27% | within noise |
| restart.core_start | ms | 147 [144–210] | 139 [87.9–155] | -5.3% | ±48% | within noise |
| restart.core_stop | ms | 245 [239–393] | 256 [244–317] | +4.4% | ±63% | within noise |
| restart.dns.answered_qps | q/s | 1000 [1000–1000] | 1000 [1000–1000] | +0.0% | ±5% | info |
| restart.dns.max | µs | 44299 [13606–106001] | 34539 [11897–83872] | -22.0% | ±209% | info |
| restart.dns.p50 | µs | 281 [264–320] | 275 [228–314] | -2.1% | ±31% | within noise |
| restart.dns.p90 | µs | 1009 [711–1555] | 922 [648–1310] | -8.6% | ±84% | within noise |
| restart.dns.p99 | µs | 4414 [3808–11726] | 5139 [3983–6074] | +16.4% | ±179% | within noise |
| restart.dns.p999 | µs | 9254 [8383–96161] | 13400 [7716–26690] | +44.8% | ±949% | within noise |
| restart.dns.refused | queries | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| restart.dns.send_lag_p99 | µs | 2113 [935–36963] | 1233 [879–5712] | -41.6% | ±1705% | info |
| restart.dns.timeouts | queries | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| restart.dns.unexpected | queries | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| restart.edge.cpu_mean | cores | 0.20 [0.19–0.24] | 0.21 [0.17–0.23] | +3.4% | ±28% | within noise |
| restart.edge.cpu_peak_1s | cores | 0.36 [0.30–0.59] | 0.31 [0.28–0.46] | -14.9% | ±80% | within noise |
| restart.edge.rss_peak | MiB | 99.8 [97.9–109] | 66.2 [61.5–71.7] | -33.7% | ±15% | improvement |
| restart.edge.write | MiB | 0.00 [0.00–0.21] | 0.02 [0.00–0.22] | +300.0% | ±5400% | within noise |
| restart.edge_online | ms | 191 [186–284] | 180 [144–200] | -5.7% | ±51% | within noise |
| restart.foreign_cpu | cores | 0.29 [0.09–0.47] | 0.00 [0.00–0.07] | -100.0% | ±131% | info |
| run.core.hwm | MiB | 82.0 [81.8–82.9] | 88.1 [85.4–90.8] | +7.4% | ±6% | **regression** |
| run.core.write | MiB | 2020 [1791–2088] | 1906 [1831–2001] | -5.7% | ±15% | within noise |
| run.edge.hwm | MiB | 131 [115–148] | 98.9 [94.2–109] | -24.6% | ±26% | within noise |
| run.edge.write | MiB | 13.2 [13.1–13.4] | 5.04 [4.97–5.20] | -61.7% | ±5% | improvement |
| saturate.core.cpu_mean | cores | 1.12 [1.10–1.16] | 1.16 [1.08–1.19] | +3.6% | ±9% | within noise |
| saturate.core.cpu_peak_1s | cores | 1.25 [1.21–1.37] | 1.31 [1.22–1.40] | +4.8% | ±13% | within noise |
| saturate.core.rss_peak | MiB | 81.9 [81.8–82.4] | 87.8 [85.1–90.2] | +7.1% | ±6% | **regression** |
| saturate.core.write | MiB | 724 [629–785] | 757 [665–847] | +4.6% | ±24% | within noise |
| saturate.dns.answered_qps | q/s | 21173 [19673–22084] | 20029 [18247–20843] | -5.4% | ±13% | within noise |
| saturate.dns.max | µs | 66292 [45169–98875] | 61772 [40353–102860] | -6.8% | ±101% | info |
| saturate.dns.p50 | µs | 2356 [2275–2505] | 2366 [2257–2614] | +0.4% | ±15% | info |
| saturate.dns.p90 | µs | 5854 [5597–6328] | 6510 [6229–7212] | +11.2% | ±15% | info |
| saturate.dns.p99 | µs | 11785 [10897–13035] | 13151 [11944–14074] | +11.6% | ±18% | info |
| saturate.dns.p999 | µs | 18911 [17288–20230] | 21379 [19132–23747] | +13.1% | ±22% | info |
| saturate.dns.refused | queries | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| saturate.dns.send_lag_p99 | µs | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | info |
| saturate.dns.timeouts | queries | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| saturate.dns.unexpected | queries | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| saturate.edge.cpu_mean | cores | 2.40 [2.35–2.45] | 2.38 [2.28–2.45] | -1.0% | ±7% | within noise |
| saturate.edge.cpu_peak_1s | cores | 2.58 [2.53–2.60] | 2.53 [2.51–2.66] | -1.8% | ±6% | within noise |
| saturate.edge.rss_peak | MiB | 130 [114–147] | 98.7 [92.6–108] | -24.2% | ±25% | within noise |
| saturate.edge.write | MiB | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| saturate.foreign_cpu | cores | 0.06 [0.04–0.09] | 0.07 [0.03–0.09] | +26.5% | ±96% | info |
| steady.core.cpu_mean | cores | 0.37 [0.35–0.40] | 0.42 [0.38–0.44] | +11.9% | ±15% | within noise |
| steady.core.cpu_peak_1s | cores | 0.61 [0.55–1.04] | 0.73 [0.60–1.02] | +19.6% | ±79% | within noise |
| steady.core.rss_peak | MiB | 137 [116–141] | 104 [99.6–113] | -23.9% | ±18% | improvement |
| steady.core.write | MiB | 212 [211–213] | 210 [208–212] | -0.9% | ±5% | within noise |
| steady.dns.answered_qps | q/s | 1000 [1000–1000] | 1000 [1000–1000] | -0.0% | ±5% | info |
| steady.dns.cold_block.p50 | µs | 216 [206–240] | 214 [208–234] | -0.9% | ±16% | within noise |
| steady.dns.cold_block.p99 | µs | 4501 [3421–39679] | 6440 [4191–9998] | +43.1% | ±806% | within noise |
| steady.dns.exception.p50 | µs | 226 [217–258] | 266 [240–277] | +17.7% | ±18% | within noise |
| steady.dns.exception.p99 | µs | 4878 [2962–32481] | 4714 [1636–25974] | -3.4% | ±605% | within noise |
| steady.dns.hot_block.p50 | µs | 106 [99.0–109] | 105 [103–116] | -0.9% | ±12% | within noise |
| steady.dns.hot_block.p99 | µs | 2980 [2322–39058] | 3241 [2905–15416] | +8.8% | ±1233% | within noise |
| steady.dns.max | µs | 103397 [33261–224826] | 86264 [47501–169895] | -16.6% | ±185% | info |
| steady.dns.miss.p50 | µs | 377 [374–457] | 409 [382–413] | +8.5% | ±22% | within noise |
| steady.dns.miss.p99 | µs | 6308 [4768–24874] | 6999 [4277–25036] | +11.0% | ±319% | within noise |
| steady.dns.p50 | µs | 273 [258–312] | 283 [268–293] | +3.7% | ±20% | within noise |
| steady.dns.p90 | µs | 820 [760–1164] | 999 [678–1130] | +21.8% | ±49% | within noise |
| steady.dns.p99 | µs | 4933 [4170–31165] | 5452 [3949–18280] | +10.5% | ±547% | within noise |
| steady.dns.p999 | µs | 23374 [17181–120415] | 29079 [11925–94615] | +24.4% | ±442% | within noise |
| steady.dns.popular.p50 | µs | 267 [256–313] | 282 [266–291] | +5.6% | ±21% | within noise |
| steady.dns.popular.p99 | µs | 4925 [4200–28722] | 5384 [4097–18214] | +9.3% | ±498% | within noise |
| steady.dns.refused | queries | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| steady.dns.send_lag_p99 | µs | 1512 [1088–17535] | 1584 [1230–17082] | +4.8% | ±1088% | info |
| steady.dns.timeouts | queries | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| steady.dns.unexpected | queries | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| steady.edge.cpu_mean | cores | 0.22 [0.21–0.25] | 0.23 [0.21–0.25] | +6.8% | ±19% | within noise |
| steady.edge.cpu_peak_1s | cores | 0.47 [0.30–0.61] | 0.44 [0.31–0.58] | -6.2% | ±67% | within noise |
| steady.edge.rss_peak | MiB | 57.7 [53.1–60.4] | 49.3 [46.6–49.9] | -14.5% | ±13% | improvement |
| steady.edge.write | MiB | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| steady.foreign_cpu | cores | 0.00 [0.00–0.50] | 0.20 [0.00–0.51] | from 0 | ±257% | info |
