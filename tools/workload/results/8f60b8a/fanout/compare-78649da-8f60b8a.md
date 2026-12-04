> **Provisional harness-v3 checkpoint — known delivery-attribution flaw.** V3 reads latest delivery status after all edges answer and can attribute an earlier answer to a later publication. Its config/apply timings and derived comparisons are not accepted v4 baseline evidence. These raw results and historical interpretations are retained unchanged in substance. The standard (5 per build) and fanout (3 per build) campaign with harness v4 is deferred under #272 until the P1 incremental-build fix #275 merges.

# 78649da → 8f60b8a

Base: 78649da (3 runs, profile fanout); new: 8f60b8a (3 runs, profile fanout).

**78649da:** 1 phase window(s) ran with other processes using CPU: run-3/churn (0.60 cores)

**8f60b8a:** 3 phase window(s) ran with other processes using CPU: run-1/steady (0.43 cores), run-1/churn (0.51 cores), run-2/churn (0.69 cores)

11 regression(s), 26 improvement(s) beyond noise.

With 3 runs a side, two sets of runs of one build separate completely by chance with probability 10.0% per metric: up to 14.2 of the 142 metrics compared, before the noise band filters them. Treat a lone call as a candidate and rerun with more repeats (5 a side: 0.8%).

| metric | unit | base median [range] | new median [range] | Δ | noise band | verdict |
|---|---|---:|---:|---:|---:|---|
| churn.activation.dns.p99 | µs | 3573 [2927–3598] | 3976 [2492–4284] | +11.3% | ±45% | within noise |
| churn.change.apply | ms | 174 [87.5–194] | 161 [154–174] | -7.3% | ±61% | within noise |
| churn.change.apply_last | ms | 184 [176–195] | 174 [171–178] | -5.1% | ±10% | within noise |
| churn.change.apply_spread | ms | 47.2 [22.1–93.3] | 47.5 [24.6–89.2] | +0.6% | ±151% | within noise |
| churn.change.build | ms | 609 [606–665] | 111 [111–112] | -81.7% | ±10% | improvement |
| churn.change.commit | ms | 9.97 [9.82–11.2] | 10.2 [10.2–11.7] | +2.4% | ±15% | within noise |
| churn.change.config | ms | 305 [304–305] | 305 [305–306] | +0.2% | ±5% | within noise |
| churn.change.config_last | ms | 305 [304–305] | 305 [305–306] | +0.2% | ±5% | within noise |
| churn.change.debounce | ms | 9957 [9946–9964] | 9982 [9977–9985] | +0.3% | ±5% | within noise |
| churn.change.failed | changes | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| churn.change.fanout_core_cpu | ms | 430 [420–520] | 340 [310–420] | -20.9% | ±32% | within noise |
| churn.change.fanout_core_excess | ms | 369 [342–452] | 270 [201–348] | -26.9% | ±54% | within noise |
| churn.change.ingest | ms | 225 [222–229] | 179 [179–179] | -20.4% | ±5% | improvement |
| churn.change.lane_wait | ms | 109 [103–122] | 0.88 [0.70–1.11] | -99.2% | ±45% | improvement |
| churn.change.save | ms | 40.5 [37.5–42.9] | 39.5 [38.2–43.4] | -2.5% | ±13% | within noise |
| churn.change.total | ms | 11442 [11429–11616] | 10809 [10803–10810] | -5.5% | ±5% | improvement |
| churn.core.cpu_mean | cores | 0.28 [0.26–0.29] | 0.27 [0.26–0.27] | -4.1% | ±12% | within noise |
| churn.core.cpu_peak_1s | cores | 1.06 [1.00–1.17] | 0.53 [0.52–0.58] | -50.0% | ±16% | improvement |
| churn.core.rss_peak | MiB | 81.0 [80.6–81.4] | 88.4 [86.8–88.8] | +9.1% | ±5% | **regression** |
| churn.core.write | MiB | 130 [130–132] | 124 [123–125] | -5.3% | ±5% | improvement |
| churn.dns.answered_qps | q/s | 500 [500–500] | 500 [500–500] | +0.0% | ±5% | info |
| churn.dns.max | µs | 41746 [14569–112507] | 56240 [33173–106528] | +34.7% | ±235% | info |
| churn.dns.p50 | µs | 301 [287–303] | 300 [284–303] | -0.3% | ±6% | within noise |
| churn.dns.p90 | µs | 749 [690–986] | 747 [734–853] | -0.3% | ±40% | within noise |
| churn.dns.p99 | µs | 3573 [3372–4619] | 4251 [4212–6936] | +19.0% | ±64% | within noise |
| churn.dns.p999 | µs | 14760 [7420–15993] | 21432 [14102–56963] | +45.2% | ±200% | within noise |
| churn.dns.refused | queries | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| churn.dns.send_lag_p99 | µs | 795 [636–2135] | 1010 [990–4725] | +27.0% | ±370% | info |
| churn.dns.timeouts | queries | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| churn.dns.unexpected | queries | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| churn.edge-2.cpu_mean | cores | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | -6.4% | ±22% | within noise |
| churn.edge-2.cpu_peak_1s | cores | 0.04 [0.03–0.04] | 0.03 [0.02–0.03] | -24.7% | ±33% | within noise |
| churn.edge-2.rss_peak | MiB | 26.6 [25.9–27.4] | 24.6 [24.6–24.7] | -7.4% | ±6% | improvement |
| churn.edge-2.write | MiB | 0.15 [0.12–0.16] | 0.09 [0.05–0.10] | -43.6% | ±59% | within noise |
| churn.edge-3.cpu_mean | cores | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | -27.2% | ±19% | improvement |
| churn.edge-3.cpu_peak_1s | cores | 0.03 [0.03–0.04] | 0.02 [0.02–0.03] | -33.3% | ±33% | improvement |
| churn.edge-3.rss_peak | MiB | 26.3 [25.1–26.4] | 24.1 [23.9–24.3] | -8.6% | ±5% | improvement |
| churn.edge-3.write | MiB | 0.15 [0.12–0.16] | 0.09 [0.05–0.10] | -36.8% | ±50% | within noise |
| churn.edge.cpu_mean | cores | 0.13 [0.12–0.14] | 0.13 [0.13–0.14] | +4.4% | ±15% | within noise |
| churn.edge.cpu_peak_1s | cores | 0.18 [0.18–0.26] | 0.24 [0.24–0.62] | +35.5% | ±155% | within noise |
| churn.edge.rss_peak | MiB | 40.5 [40.1–45.7] | 42.3 [42.1–43.0] | +4.4% | ±14% | within noise |
| churn.edge.write | MiB | 0.15 [0.12–0.16] | 0.08 [0.05–0.09] | -48.7% | ±55% | within noise |
| churn.foreign_cpu | cores | 0.04 [0.03–0.60] | 0.51 [0.24–0.69] | +1253.5% | ±1527% | info |
| control.dns.p50 | µs | 77.0 [70.0–78.0] | 76.0 [76.0–78.0] | -1.3% | ±10% | info |
| control.dns.p99 | µs | 2027 [1556–2465] | 739 [715–1271] | -63.5% | ±75% | info |
| control.dns.p999 | µs | 10174 [8940–22264] | 4116 [2253–6403] | -59.5% | ±131% | info |
| control.dns.send_lag_p99 | µs | 1129 [791–1396] | 387 [352–599] | -65.7% | ±64% | info |
| control.dns.timeouts | queries | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | info |
| drain.core.cpu_mean | cores | 1.04 [1.03–1.07] | 1.02 [1.02–1.02] | -2.2% | ±5% | within noise |
| drain.core.cpu_peak_1s | cores | 1.57 [1.50–1.67] | 1.60 [1.56–1.64] | +2.2% | ±11% | within noise |
| drain.core.rss_peak | MiB | 83.6 [83.1–83.8] | 90.7 [90.6–90.9] | +8.5% | ±5% | **regression** |
| drain.core.write | MiB | 107 [105–118] | 119 [112–125] | +11.3% | ±13% | within noise |
| drain.edge-2.cpu_mean | cores | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| drain.edge-2.cpu_peak_1s | cores | 0.00 [0.00–0.01] | 0.00 [0.00–0.01] | +0.0% | ±5% | within noise |
| drain.edge-2.rss_peak | MiB | 26.6 [25.9–27.4] | 24.6 [24.6–24.7] | -7.4% | ±6% | improvement |
| drain.edge-2.write | MiB | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| drain.edge-3.cpu_mean | cores | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | -100.0% | ±114% | within noise |
| drain.edge-3.cpu_peak_1s | cores | 0.01 [0.00–0.01] | 0.00 [0.00–0.02] | -100.0% | ±134% | within noise |
| drain.edge-3.rss_peak | MiB | 26.3 [25.1–26.4] | 24.1 [23.9–24.3] | -8.6% | ±5% | improvement |
| drain.edge-3.write | MiB | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| drain.edge.cpu_mean | cores | 0.01 [0.01–0.01] | 0.00 [0.00–0.01] | -32.5% | ±49% | within noise |
| drain.edge.cpu_peak_1s | cores | 0.05 [0.04–0.08] | 0.06 [0.06–0.08] | +12.0% | ±75% | within noise |
| drain.edge.rss_peak | MiB | 67.6 [66.5–71.0] | 66.0 [63.7–69.6] | -2.4% | ±9% | within noise |
| drain.edge.write | MiB | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| drain.edge_logs_dropped | records | 70394 [62302–72913] | 68141 [65523–76676] | -3.2% | ±16% | within noise |
| drain.foreign_cpu | cores | 0.05 [0.04–0.06] | 0.06 [0.05–0.07] | +9.9% | ±38% | info |
| drain.logged_ratio | ratio | 0.48 [0.47–0.53] | 0.50 [0.46–0.51] | +5.2% | ±13% | info |
| drain.secs | s | 1.06 [0.82–1.08] | 1.07 [0.80–1.07] | +0.4% | ±26% | within noise |
| end.core_data | MiB | 62.3 [62.0–65.9] | 64.2 [61.6–64.6] | +3.1% | ±6% | within noise |
| end.edge_data | MiB | 1.40 [1.40–1.40] | 0.58 [0.58–0.58] | -58.4% | ±5% | improvement |
| import.core.cpu_mean | cores | 0.80 [0.80–0.81] | 0.36 [0.35–0.36] | -55.5% | ±5% | improvement |
| import.core.cpu_peak_1s | cores | 1.16 [1.13–1.18] | 1.06 [1.06–1.06] | -8.6% | ±5% | improvement |
| import.core.rss_peak | MiB | 70.8 [70.8–70.8] | 73.2 [72.5–75.0] | +3.4% | ±5% | within noise |
| import.core.write | MiB | 20.0 [19.1–21.2] | 17.3 [16.4–18.1] | -13.8% | ±10% | improvement |
| import.edge-2.cpu_mean | cores | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +117.8% | ±55% | **regression** |
| import.edge-2.cpu_peak_1s | cores | 0.02 [0.02–0.07] | 0.04 [0.02–0.05] | +100.0% | ±233% | within noise |
| import.edge-2.rss_peak | MiB | 20.9 [20.8–21.3] | 22.6 [21.9–22.6] | +8.5% | ±5% | **regression** |
| import.edge-2.write | MiB | 1.41 [1.36–1.49] | 0.57 [0.03–0.60] | -59.4% | ±99% | within noise |
| import.edge-3.cpu_mean | cores | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +93.8% | ±41% | **regression** |
| import.edge-3.cpu_peak_1s | cores | 0.04 [0.03–0.05] | 0.04 [0.02–0.04] | -0.1% | ±58% | within noise |
| import.edge-3.rss_peak | MiB | 22.7 [20.8–23.0] | 22.6 [21.6–23.0] | -0.1% | ±10% | within noise |
| import.edge-3.write | MiB | 1.41 [1.37–1.48] | 0.58 [0.04–0.60] | -58.8% | ±96% | within noise |
| import.edge.cpu_mean | cores | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +55.0% | ±28% | **regression** |
| import.edge.cpu_peak_1s | cores | 0.05 [0.03–0.07] | 0.04 [0.02–0.05] | -20.0% | ±83% | within noise |
| import.edge.rss_peak | MiB | 21.8 [20.5–23.6] | 22.4 [21.2–22.8] | +3.0% | ±14% | within noise |
| import.edge.write | MiB | 1.43 [1.37–1.48] | 0.58 [0.04–0.60] | -59.5% | ±97% | within noise |
| import.effective_s | s | 46.5 [45.6–46.9] | 15.4 [15.2–15.4] | -66.8% | ±5% | improvement |
| import.foreign_cpu | cores | 0.04 [0.03–0.04] | 0.05 [0.05–0.06] | +38.0% | ±26% | info |
| import.ingested_s.bench-allow | s | 0.67 [0.64–0.68] | 0.66 [0.64–0.66] | -1.2% | ±5% | within noise |
| import.ingested_s.bench-cold | s | 0.67 [0.65–0.68] | 0.66 [0.64–0.66] | -1.2% | ±6% | within noise |
| import.ingested_s.bench-hot | s | 0.35 [0.33–0.37] | 0.33 [0.24–0.34] | -5.5% | ±31% | within noise |
| import.published_s.bench-allow | s | 45.9 [45.0–46.3] | 14.7 [14.5–14.7] | -68.1% | ±5% | improvement |
| import.published_s.bench-block | s | 45.7 [44.8–46.0] | 14.5 [14.3–14.6] | -68.2% | ±5% | improvement |
| run.core.hwm | MiB | 83.6 [83.1–83.8] | 90.7 [90.6–90.9] | +8.5% | ±5% | **regression** |
| run.core.write | MiB | 427 [422–462] | 459 [435–465] | +7.5% | ±9% | within noise |
| run.edge-2.hwm | MiB | 26.6 [25.9–27.4] | 24.6 [24.6–24.7] | -7.4% | ±6% | improvement |
| run.edge-2.write | MiB | 1.75 [1.73–1.76] | 0.81 [0.77–0.85] | -53.5% | ±10% | improvement |
| run.edge-3.hwm | MiB | 26.3 [25.1–26.4] | 24.1 [24.1–24.4] | -8.5% | ±5% | improvement |
| run.edge-3.write | MiB | 1.75 [1.73–1.76] | 0.82 [0.78–0.83] | -53.2% | ±6% | improvement |
| run.edge.hwm | MiB | 67.6 [66.2–70.5] | 65.5 [63.8–69.9] | -3.1% | ±9% | within noise |
| run.edge.write | MiB | 1.73 [1.72–1.77] | 0.80 [0.77–0.83] | -53.8% | ±8% | improvement |
| saturate.core.cpu_mean | cores | 1.15 [1.11–1.23] | 1.18 [1.14–1.26] | +3.3% | ±10% | within noise |
| saturate.core.cpu_peak_1s | cores | 1.27 [1.22–1.30] | 1.28 [1.27–1.32] | +0.6% | ±6% | within noise |
| saturate.core.rss_peak | MiB | 83.0 [83.0–83.1] | 90.3 [90.0–90.9] | +8.8% | ±5% | **regression** |
| saturate.core.write | MiB | 128 [128–165] | 149 [130–155] | +15.9% | ±29% | within noise |
| saturate.dns.answered_qps | q/s | 21312 [20958–21790] | 21926 [21161–22770] | +2.9% | ±7% | within noise |
| saturate.dns.max | µs | 26911 [26077–81589] | 24956 [20824–28034] | -7.3% | ±206% | info |
| saturate.dns.p50 | µs | 1099 [1063–1107] | 1021 [968–1037] | -7.1% | ±7% | info |
| saturate.dns.p90 | µs | 2865 [2770–2911] | 2945 [2821–3127] | +2.8% | ±10% | info |
| saturate.dns.p99 | µs | 7267 [6916–7360] | 7560 [7218–7665] | +4.0% | ±6% | info |
| saturate.dns.p999 | µs | 15934 [15340–16046] | 14286 [14226–14399] | -10.3% | ±5% | info |
| saturate.dns.refused | queries | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| saturate.dns.send_lag_p99 | µs | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | info |
| saturate.dns.timeouts | queries | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| saturate.dns.unexpected | queries | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| saturate.edge-2.cpu_mean | cores | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| saturate.edge-2.cpu_peak_1s | cores | 0.00 [0.00–0.01] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| saturate.edge-2.rss_peak | MiB | 26.6 [25.9–27.4] | 24.6 [24.6–24.7] | -7.4% | ±6% | improvement |
| saturate.edge-2.write | MiB | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| saturate.edge-3.cpu_mean | cores | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| saturate.edge-3.cpu_peak_1s | cores | 0.00 [0.00–0.00] | 0.00 [0.00–0.01] | +0.0% | ±5% | within noise |
| saturate.edge-3.rss_peak | MiB | 26.3 [25.1–26.4] | 24.1 [23.9–24.3] | -8.6% | ±5% | improvement |
| saturate.edge-3.write | MiB | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| saturate.edge.cpu_mean | cores | 2.43 [2.36–2.47] | 2.37 [2.31–2.47] | -2.4% | ±7% | within noise |
| saturate.edge.cpu_peak_1s | cores | 2.57 [2.48–2.58] | 2.48 [2.40–2.66] | -3.5% | ±10% | within noise |
| saturate.edge.rss_peak | MiB | 66.4 [65.4–70.7] | 66.0 [63.0–69.7] | -0.7% | ±10% | within noise |
| saturate.edge.write | MiB | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| saturate.foreign_cpu | cores | 0.04 [0.03–0.06] | 0.02 [0.00–0.04] | -50.0% | ±210% | info |
| steady.core.cpu_mean | cores | 0.09 [0.08–0.10] | 0.10 [0.09–0.15] | +5.6% | ±54% | within noise |
| steady.core.cpu_peak_1s | cores | 0.16 [0.11–0.17] | 0.21 [0.15–0.37] | +33.2% | ±103% | within noise |
| steady.core.rss_peak | MiB | 70.8 [70.8–73.7] | 75.8 [72.8–76.4] | +7.0% | ±5% | within noise |
| steady.core.write | MiB | 15.1 [14.6–15.4] | 14.6 [14.4–14.6] | -3.6% | ±5% | within noise |
| steady.dns.answered_qps | q/s | 500 [500–500] | 500 [500–500] | +0.0% | ±5% | info |
| steady.dns.cold_block.p50 | µs | 223 [215–311] | 230 [219–322] | +3.1% | ±45% | within noise |
| steady.dns.cold_block.p99 | µs | 3413 [3266–8421] | 3813 [1251–30815] | +11.7% | ±775% | within noise |
| steady.dns.exception.p50 | µs | 229 [222–321] | 272 [266–339] | +18.8% | ±43% | within noise |
| steady.dns.exception.p99 | µs | 8762 [4715–19440] | 14243 [2507–25687] | +62.6% | ±168% | within noise |
| steady.dns.hot_block.p50 | µs | 125 [110–126] | 113 [106–170] | -9.6% | ±57% | within noise |
| steady.dns.hot_block.p99 | µs | 3242 [2414–6906] | 4203 [1991–4372] | +29.6% | ±139% | within noise |
| steady.dns.max | µs | 43571 [38973–79512] | 19313 [14243–70020] | -55.7% | ±289% | info |
| steady.dns.miss.p50 | µs | 397 [340–518] | 433 [405–495] | +9.1% | ±45% | within noise |
| steady.dns.miss.p99 | µs | 6030 [5213–8850] | 6665 [4500–18609] | +10.5% | ±212% | within noise |
| steady.dns.p50 | µs | 283 [263–382] | 297 [292–376] | +4.9% | ±42% | within noise |
| steady.dns.p90 | µs | 696 [516–1019] | 827 [616–1291] | +18.8% | ±82% | within noise |
| steady.dns.p99 | µs | 6361 [3725–7432] | 5434 [4124–18297] | -14.6% | ±261% | within noise |
| steady.dns.p999 | µs | 28912 [28249–48008] | 14545 [8705–63879] | -49.7% | ±379% | within noise |
| steady.dns.popular.p50 | µs | 284 [265–378] | 294 [292–381] | +3.5% | ±40% | within noise |
| steady.dns.popular.p99 | µs | 5608 [3764–9771] | 5531 [4216–18297] | -1.4% | ±255% | within noise |
| steady.dns.refused | queries | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| steady.dns.send_lag_p99 | µs | 1198 [1026–1370] | 1339 [746–1575] | +11.8% | ±62% | info |
| steady.dns.timeouts | queries | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| steady.dns.unexpected | queries | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| steady.edge-2.cpu_mean | cores | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | from 0 | ±100% | within noise |
| steady.edge-2.cpu_peak_1s | cores | 0.00 [0.00–0.01] | 0.01 [0.00–0.01] | from 0 | ±133% | within noise |
| steady.edge-2.rss_peak | MiB | 21.7 [21.5–22.2] | 23.0 [22.9–23.2] | +5.8% | ±5% | **regression** |
| steady.edge-2.write | MiB | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| steady.edge-3.cpu_mean | cores | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | from 0 | ±5% | **regression** |
| steady.edge-3.cpu_peak_1s | cores | 0.00 [0.00–0.01] | 0.02 [0.01–0.02] | from 0 | ±35% | **regression** |
| steady.edge-3.rss_peak | MiB | 22.0 [21.9–22.1] | 22.8 [22.8–23.2] | +3.8% | ±5% | within noise |
| steady.edge-3.write | MiB | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| steady.edge.cpu_mean | cores | 0.10 [0.08–0.14] | 0.12 [0.11–0.15] | +20.0% | ±62% | within noise |
| steady.edge.cpu_peak_1s | cores | 0.19 [0.12–0.32] | 0.21 [0.17–0.27] | +10.5% | ±105% | within noise |
| steady.edge.rss_peak | MiB | 28.2 [27.0–28.3] | 28.5 [28.0–28.9] | +1.0% | ±5% | within noise |
| steady.edge.write | MiB | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| steady.foreign_cpu | cores | 0.00 [0.00–0.01] | 0.07 [0.05–0.43] | from 0 | ±511% | info |
