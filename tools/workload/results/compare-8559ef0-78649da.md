# 8559ef0 → 78649da

Base: 8559ef0 (5 runs, profile standard); new: 78649da (5 runs, profile standard).

10 regression(s), 14 improvement(s) beyond noise.

With 5 runs a side, two sets of runs of one build separate completely by chance with probability 0.8% per metric: up to 0.9 of the 111 metrics compared, before the noise band filters them. Treat a lone call as a candidate and rerun with more repeats (5 a side: 0.8%).

| metric | unit | base median [range] | new median [range] | Δ | noise band | verdict |
|---|---|---:|---:|---:|---:|---|
| churn.activation.dns.p99 | µs | 3797 [3360–5437] | 4343 [3698–6959] | +14.4% | ±75% | within noise |
| churn.change.apply | ms | 264 [205–314] | 279 [240–303] | +6.0% | ±41% | within noise |
| churn.change.build | ms | 296 [254–512] | 3140 [2716–3410] | +961.3% | ±87% | **regression** |
| churn.change.commit | ms | 110 [108–116] | 13.4 [13.1–19.5] | -87.8% | ±48% | improvement |
| churn.change.config | ms | 304 [303–305] | 304 [303–306] | +0.0% | ±5% | within noise |
| churn.change.debounce | ms | 9972 [9950–9976] | 9974 [9950–9988] | +0.0% | ±5% | within noise |
| churn.change.failed | changes | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| churn.change.ingest | ms | 3091 [2806–3225] | 1292 [1236–1409] | -58.2% | ±14% | improvement |
| churn.change.lane_wait | ms | 1.35 [1.08–3.19] | 271 [248–292] | +19957.4% | ±156% | **regression** |
| churn.change.save | ms | 75.3 [69.8–86.8] | 251 [244–332] | +233.7% | ±35% | **regression** |
| churn.change.total | ms | 14214 [13753–14519] | 16028 [15558–16396] | +12.8% | ±5% | **regression** |
| churn.core.cpu_mean | cores | 0.56 [0.52–0.59] | 0.70 [0.67–0.78] | +23.3% | ±15% | **regression** |
| churn.core.cpu_peak_1s | cores | 1.30 [1.26–1.60] | 1.74 [1.57–1.89] | +33.5% | ±26% | within noise |
| churn.core.rss_peak | MiB | 186 [184–201] | 136 [129–156] | -26.8% | ±20% | improvement |
| churn.core.write | MiB | 841 [826–866] | 621 [616–643] | -26.1% | ±5% | improvement |
| churn.dns.answered_qps | q/s | 1000 [1000–1000] | 1000 [1000–1000] | -0.0% | ±5% | info |
| churn.dns.max | µs | 98674 [51626–101517] | 107691 [89426–164612] | +9.1% | ±70% | info |
| churn.dns.p50 | µs | 267 [235–293] | 277 [246–329] | +3.7% | ±30% | within noise |
| churn.dns.p90 | µs | 989 [796–1426] | 1146 [833–2161] | +15.9% | ±116% | within noise |
| churn.dns.p99 | µs | 4248 [4081–6855] | 5689 [4903–18471] | +33.9% | ±238% | within noise |
| churn.dns.p999 | µs | 11127 [8628–32112] | 42042 [21790–98041] | +277.8% | ±211% | within noise |
| churn.dns.refused | queries | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| churn.dns.send_lag_p99 | µs | 1781 [1097–2460] | 2372 [1761–34717] | +33.2% | ±1389% | info |
| churn.dns.timeouts | queries | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| churn.dns.unexpected | queries | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| churn.edge.cpu_mean | cores | 0.21 [0.19–0.24] | 0.23 [0.21–0.28] | +9.0% | ±32% | within noise |
| churn.edge.cpu_peak_1s | cores | 0.38 [0.30–0.45] | 0.46 [0.33–0.73] | +21.1% | ±87% | within noise |
| churn.edge.rss_peak | MiB | 89.2 [86.1–95.8] | 98.1 [92.0–102] | +10.0% | ±11% | within noise |
| churn.edge.write | MiB | 1.57 [1.51–1.58] | 1.52 [1.51–1.52] | -3.7% | ±5% | within noise |
| churn.foreign_cpu | cores | 0.00 [0.00–0.05] | 0.00 [0.00–0.21] | from 0 | ±11567% | info |
| control.dns.p50 | µs | 63.0 [50.0–65.0] | 63.0 [58.0–77.0] | +0.0% | ±30% | info |
| control.dns.p99 | µs | 2058 [934–12915] | 1370 [691–20182] | -33.4% | ±1423% | info |
| control.dns.p999 | µs | 13573 [3938–56817] | 9162 [1986–72049] | -32.5% | ±765% | info |
| control.dns.send_lag_p99 | µs | 1470 [394–8881] | 4221 [605–38022] | +187.1% | ±886% | info |
| control.dns.timeouts | queries | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | info |
| drain.core.cpu_mean | cores | 1.00 [0.99–1.02] | 1.01 [1.00–1.02] | +0.9% | ±5% | within noise |
| drain.core.cpu_peak_1s | cores | 1.45 [1.43–1.50] | 1.49 [1.38–1.54] | +3.2% | ±11% | within noise |
| drain.core.rss_peak | MiB | 78.1 [77.1–79.0] | 81.2 [80.1–84.5] | +3.9% | ±5% | within noise |
| drain.core.write | MiB | 184 [172–208] | 160 [147–174] | -12.8% | ±19% | within noise |
| drain.edge.cpu_mean | cores | 0.01 [0.01–0.01] | 0.01 [0.00–0.01] | -22.5% | ±50% | within noise |
| drain.edge.cpu_peak_1s | cores | 0.06 [0.04–0.07] | 0.06 [0.04–0.08] | +0.4% | ±67% | within noise |
| drain.edge.rss_peak | MiB | 131 [123–141] | 125 [117–133] | -5.0% | ±14% | within noise |
| drain.edge.write | MiB | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| drain.edge_logs_dropped | records | 257039 [205195–271040] | 239714 [219443–258839] | -6.7% | ±26% | within noise |
| drain.foreign_cpu | cores | 0.07 [0.05–0.09] | 0.05 [0.02–0.06] | -30.3% | ±65% | info |
| drain.logged_ratio | ratio | 0.43 [0.41–0.48] | 0.45 [0.43–0.48] | +5.0% | ±15% | info |
| drain.secs | s | 1.04 [1.04–1.33] | 1.04 [1.03–1.06] | -0.0% | ±27% | within noise |
| end.core_data | MiB | 454 [454–456] | 179 [178–184] | -60.6% | ±5% | improvement |
| end.edge_data | MiB | 12.7 [12.7–12.7] | 12.7 [12.7–12.7] | +0.0% | ±5% | within noise |
| import.core.cpu_mean | cores | 0.81 [0.79–0.82] | 0.99 [0.98–0.99] | +21.8% | ±5% | **regression** |
| import.core.cpu_peak_1s | cores | 1.32 [1.24–1.50] | 1.67 [1.54–1.74] | +26.3% | ±20% | **regression** |
| import.core.rss_peak | MiB | 166 [158–193] | 123 [116–142] | -25.8% | ±21% | improvement |
| import.core.write | MiB | 1401 [1398–1407] | 139 [138–143] | -90.1% | ±5% | improvement |
| import.edge.cpu_mean | cores | 0.01 [0.00–0.01] | 0.00 [0.00–0.00] | -71.6% | ±69% | improvement |
| import.edge.cpu_peak_1s | cores | 0.25 [0.12–0.32] | 0.17 [0.16–0.23] | -30.9% | ±80% | within noise |
| import.edge.rss_peak | MiB | 34.0 [26.7–45.6] | 29.7 [28.5–47.0] | -12.6% | ±62% | within noise |
| import.edge.write | MiB | 11.4 [11.3–11.4] | 11.4 [11.4–11.4] | +0.1% | ±5% | within noise |
| import.effective_s | s | 53.2 [51.8–54.5] | 259 [238–263] | +386.3% | ±10% | **regression** |
| import.foreign_cpu | cores | 0.03 [0.02–0.03] | 0.03 [0.02–0.05] | +12.7% | ±70% | info |
| import.ingested_s.bench-allow | s | 9.36 [8.73–10.2] | 4.65 [4.30–5.85] | -50.4% | ±33% | improvement |
| import.ingested_s.bench-cold | s | 9.37 [8.73–10.2] | 4.65 [4.31–5.85] | -50.4% | ±33% | improvement |
| import.ingested_s.bench-hot | s | 2.88 [2.71–3.49] | 1.82 [1.72–2.35] | -36.7% | ±35% | improvement |
| import.published_s.bench-allow | s | 52.2 [50.9–53.5] | 258 [237–262] | +394.4% | ±10% | **regression** |
| import.published_s.bench-block | s | 49.2 [47.9–50.6] | 257 [236–261] | +422.2% | ±10% | **regression** |
| restart.core.cpu_mean | cores | 0.21 [0.19–0.28] | 0.26 [0.24–0.27] | +21.9% | ±41% | within noise |
| restart.core.cpu_peak_1s | cores | 0.55 [0.46–0.88] | 0.61 [0.57–0.63] | +11.9% | ±77% | within noise |
| restart.core.rss_peak | MiB | 186 [184–201] | 135 [129–156] | -27.2% | ±20% | improvement |
| restart.core.write | MiB | 99.1 [95.5–101] | 97.9 [95.9–100] | -1.2% | ±6% | within noise |
| restart.core_start | ms | 140 [96.3–186] | 139 [91.0–150] | -1.2% | ±64% | within noise |
| restart.core_stop | ms | 244 [236–355] | 241 [233–261] | -1.3% | ±49% | within noise |
| restart.dns.answered_qps | q/s | 1000 [1000–1000] | 1000 [1000–1000] | +0.0% | ±5% | info |
| restart.dns.max | µs | 49048 [10990–162115] | 35278 [7890–93286] | -28.1% | ±308% | info |
| restart.dns.p50 | µs | 246 [228–286] | 261 [227–291] | +6.1% | ±25% | within noise |
| restart.dns.p90 | µs | 969 [596–4541] | 843 [527–1082] | -13.0% | ±407% | within noise |
| restart.dns.p99 | µs | 4922 [3705–76760] | 4028 [2639–4856] | -18.2% | ±1484% | within noise |
| restart.dns.p999 | µs | 10309 [8280–144460] | 8078 [5239–27376] | -21.6% | ±1321% | within noise |
| restart.dns.refused | queries | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| restart.dns.send_lag_p99 | µs | 2142 [941–86920] | 1039 [644–6498] | -51.5% | ±4014% | info |
| restart.dns.timeouts | queries | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| restart.dns.unexpected | queries | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| restart.edge.cpu_mean | cores | 0.18 [0.16–0.33] | 0.18 [0.16–0.21] | -0.3% | ±98% | within noise |
| restart.edge.cpu_peak_1s | cores | 0.29 [0.24–1.01] | 0.28 [0.22–0.39] | -4.4% | ±263% | within noise |
| restart.edge.rss_peak | MiB | 95.8 [89.9–96.8] | 98.8 [95.3–104] | +3.1% | ±9% | within noise |
| restart.edge.write | MiB | 0.00 [0.00–0.18] | 0.00 [0.00–0.18] | +0.0% | ±5% | within noise |
| restart.edge_online | ms | 176 [131–242] | 182 [123–197] | +3.2% | ±63% | within noise |
| restart.foreign_cpu | cores | 0.03 [0.00–0.24] | 0.00 [0.00–0.25] | -100.0% | ±748% | info |
| run.core.hwm | MiB | 78.1 [77.1–79.0] | 81.2 [80.1–84.5] | +3.9% | ±5% | within noise |
| run.core.write | MiB | 3595 [3553–3632] | 2102 [2081–2194] | -41.5% | ±5% | improvement |
| run.edge.hwm | MiB | 131 [123–141] | 125 [117–133] | -5.0% | ±14% | within noise |
| run.edge.write | MiB | 13.1 [13.1–13.3] | 13.1 [13.1–13.3] | -0.1% | ±5% | within noise |
| saturate.core.cpu_mean | cores | 1.07 [1.05–1.09] | 1.11 [1.10–1.14] | +4.4% | ±5% | within noise |
| saturate.core.cpu_peak_1s | cores | 1.22 [1.20–1.28] | 1.27 [1.20–1.27] | +3.7% | ±7% | within noise |
| saturate.core.rss_peak | MiB | 77.7 [76.8–78.8] | 79.8 [79.0–80.8] | +2.6% | ±5% | within noise |
| saturate.core.write | MiB | 802 [765–814] | 801 [788–912] | -0.1% | ±15% | within noise |
| saturate.dns.answered_qps | q/s | 23483 [19881–24483] | 22251 [21214–23782] | -5.2% | ±20% | within noise |
| saturate.dns.max | µs | 59155 [31122–132992] | 44523 [30828–116161] | -24.7% | ±192% | info |
| saturate.dns.p50 | µs | 2106 [1988–2372] | 2176 [2110–2323] | +3.3% | ±18% | info |
| saturate.dns.p90 | µs | 5195 [5036–6365] | 5484 [5134–5882] | +5.6% | ±26% | info |
| saturate.dns.p99 | µs | 11853 [11242–14686] | 11177 [10659–12840] | -5.7% | ±29% | info |
| saturate.dns.p999 | µs | 21937 [19204–24976] | 19254 [17415–20224] | -12.2% | ±26% | info |
| saturate.dns.refused | queries | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| saturate.dns.send_lag_p99 | µs | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | info |
| saturate.dns.timeouts | queries | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| saturate.dns.unexpected | queries | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| saturate.edge.cpu_mean | cores | 2.40 [2.29–2.43] | 2.40 [2.37–2.43] | +0.1% | ±6% | within noise |
| saturate.edge.cpu_peak_1s | cores | 2.59 [2.56–2.60] | 2.60 [2.52–2.68] | +0.5% | ±6% | within noise |
| saturate.edge.rss_peak | MiB | 131 [123–141] | 125 [117–132] | -4.8% | ±14% | within noise |
| saturate.edge.write | MiB | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| saturate.foreign_cpu | cores | 0.08 [0.02–0.14] | 0.06 [0.03–0.08] | -27.2% | ±144% | info |
| steady.core.cpu_mean | cores | 0.29 [0.27–0.34] | 0.34 [0.31–0.42] | +17.7% | ±31% | within noise |
| steady.core.cpu_peak_1s | cores | 0.51 [0.40–0.77] | 0.77 [0.45–1.07] | +51.2% | ±80% | within noise |
| steady.core.rss_peak | MiB | 166 [158–193] | 123 [116–142] | -25.8% | ±21% | improvement |
| steady.core.write | MiB | 213 [211–214] | 211 [207–213] | -0.9% | ±5% | within noise |
| steady.dns.answered_qps | q/s | 1000 [1000–1000] | 1000 [1000–1000] | +0.0% | ±5% | info |
| steady.dns.cold_block.p50 | µs | 188 [180–210] | 193 [185–209] | +2.7% | ±16% | within noise |
| steady.dns.cold_block.p99 | µs | 3716 [3322–5405] | 3476 [2789–15182] | -6.5% | ±357% | within noise |
| steady.dns.exception.p50 | µs | 201 [191–224] | 206 [201–226] | +2.5% | ±16% | within noise |
| steady.dns.exception.p99 | µs | 4016 [1975–8736] | 3411 [2262–87454] | -15.1% | ±2498% | within noise |
| steady.dns.hot_block.p50 | µs | 95.0 [88.0–103] | 94.0 [93.0–103] | -1.1% | ±16% | within noise |
| steady.dns.hot_block.p99 | µs | 2673 [2083–4007] | 2596 [2277–11816] | -2.9% | ±367% | within noise |
| steady.dns.max | µs | 83916 [23719–96228] | 71123 [17091–211822] | -15.2% | ±274% | info |
| steady.dns.miss.p50 | µs | 359 [325–383] | 345 [331–385] | -3.9% | ±16% | within noise |
| steady.dns.miss.p99 | µs | 5233 [4312–6710] | 5141 [4299–22553] | -1.8% | ±355% | within noise |
| steady.dns.p50 | µs | 241 [215–266] | 241 [232–277] | +0.0% | ±21% | within noise |
| steady.dns.p90 | µs | 715 [685–1099] | 742 [630–1554] | +3.8% | ±125% | within noise |
| steady.dns.p99 | µs | 4136 [3412–6244] | 4039 [3588–20850] | -2.3% | ±427% | within noise |
| steady.dns.p999 | µs | 35370 [7533–66218] | 31856 [7159–116927] | -9.9% | ±345% | within noise |
| steady.dns.popular.p50 | µs | 239 [215–263] | 238 [230–280] | -0.4% | ±21% | within noise |
| steady.dns.popular.p99 | µs | 4156 [3390–6310] | 4001 [3644–23404] | -3.7% | ±494% | within noise |
| steady.dns.refused | queries | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| steady.dns.send_lag_p99 | µs | 1656 [929–3505] | 1417 [963–42674] | -14.4% | ±2944% | info |
| steady.dns.timeouts | queries | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| steady.dns.unexpected | queries | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| steady.edge.cpu_mean | cores | 0.19 [0.18–0.22] | 0.19 [0.19–0.25] | -0.3% | ±31% | within noise |
| steady.edge.cpu_peak_1s | cores | 0.39 [0.28–0.41] | 0.29 [0.28–0.75] | -25.6% | ±162% | within noise |
| steady.edge.rss_peak | MiB | 55.0 [52.2–57.4] | 53.9 [50.6–60.4] | -2.1% | ±18% | within noise |
| steady.edge.write | MiB | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| steady.foreign_cpu | cores | 0.15 [0.00–0.20] | 0.04 [0.00–0.12] | -71.2% | ±285% | info |
