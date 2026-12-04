# 78649da → 90a9a83

Base: 78649da (5 runs, profile standard); new: 90a9a83 (5 runs, profile standard).

1 regression(s), 8 improvement(s) beyond noise.

With 5 runs a side, two sets of runs of one build separate completely by chance with probability 0.8% per metric: up to 0.9 of the 111 metrics compared, before the noise band filters them. Treat a lone call as a candidate and rerun with more repeats (5 a side: 0.8%).

| metric | unit | base median [range] | new median [range] | Δ | noise band | verdict |
|---|---|---:|---:|---:|---:|---|
| churn.activation.dns.p99 | µs | 3354 [2327–7508] | 2751 [2019–3443] | -18.0% | ±154% | within noise |
| churn.change.apply | ms | 204 [174–255] | 218 [203–272] | +6.8% | ±40% | within noise |
| churn.change.build | ms | 1437 [1400–1596] | 355 [312–391] | -75.3% | ±22% | improvement |
| churn.change.commit | ms | 9.62 [7.65–12.3] | 8.75 [7.54–8.95] | -9.0% | ±48% | within noise |
| churn.change.config | ms | 303 [303–304] | 303 [303–304] | +0.0% | ±5% | within noise |
| churn.change.debounce | ms | 9971 [9965–9990] | 9972 [9962–9987] | +0.0% | ±5% | within noise |
| churn.change.failed | changes | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| churn.change.ingest | ms | 1005 [943–1079] | 1020 [944–1045] | +1.4% | ±14% | within noise |
| churn.change.lane_wait | ms | 143 [130–259] | 0.76 [0.45–1.63] | -99.5% | ±156% | within noise |
| churn.change.save | ms | 165 [153–170] | 156 [149–179] | -5.7% | ±20% | within noise |
| churn.change.total | ms | 13506 [13475–13659] | 12032 [11945–12145] | -10.9% | ±5% | improvement |
| churn.core.cpu_mean | cores | 0.42 [0.40–0.44] | 0.36 [0.34–0.37] | -15.2% | ±9% | improvement |
| churn.core.cpu_peak_1s | cores | 1.39 [1.28–1.45] | 1.27 [1.25–1.35] | -8.6% | ±12% | within noise |
| churn.core.rss_peak | MiB | 130 [125–153] | 144 [136–145] | +10.8% | ±22% | within noise |
| churn.core.write | MiB | 547 [539–555] | 501 [497–507] | -8.4% | ±5% | improvement |
| churn.dns.answered_qps | q/s | 1000 [1000–1000] | 1000 [1000–1000] | +0.0% | ±5% | info |
| churn.dns.max | µs | 29555 [22576–66459] | 37265 [31962–41459] | +26.1% | ±148% | info |
| churn.dns.p50 | µs | 161 [146–184] | 150 [144–156] | -6.8% | ±24% | within noise |
| churn.dns.p90 | µs | 460 [325–492] | 371 [330–534] | -19.3% | ±55% | within noise |
| churn.dns.p99 | µs | 4041 [3149–6276] | 3739 [2814–6273] | -7.5% | ±93% | within noise |
| churn.dns.p999 | µs | 14946 [9103–34534] | 12341 [7749–23380] | -17.4% | ±170% | within noise |
| churn.dns.refused | queries | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| churn.dns.send_lag_p99 | µs | 1205 [775–1617] | 843 [617–1284] | -30.0% | ±79% | info |
| churn.dns.timeouts | queries | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| churn.dns.unexpected | queries | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| churn.edge.cpu_mean | cores | 0.14 [0.12–0.15] | 0.13 [0.12–0.14] | -11.5% | ±21% | within noise |
| churn.edge.cpu_peak_1s | cores | 0.24 [0.21–0.44] | 0.22 [0.20–0.51] | -8.3% | ±139% | within noise |
| churn.edge.rss_peak | MiB | 88.8 [79.3–93.2] | 85.9 [84.3–94.7] | -3.3% | ±16% | within noise |
| churn.edge.write | MiB | 1.55 [1.52–1.57] | 1.56 [1.54–1.57] | +0.5% | ±5% | within noise |
| churn.foreign_cpu | cores | 0.00 [0.00–0.08] | 0.00 [0.00–0.00] | +0.0% | ±5% | info |
| control.dns.p50 | µs | 44.0 [42.0–54.0] | 47.0 [45.0–71.0] | +6.8% | ±55% | info |
| control.dns.p99 | µs | 815 [535–1121] | 635 [317–1129] | -22.1% | ±128% | info |
| control.dns.p999 | µs | 6562 [3507–9179] | 6078 [2074–9480] | -7.4% | ±122% | info |
| control.dns.send_lag_p99 | µs | 408 [187–1118] | 299 [180–466] | -26.7% | ±228% | info |
| control.dns.timeouts | queries | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | info |
| drain.core.cpu_mean | cores | 0.96 [0.95–0.98] | 0.97 [0.97–0.98] | +1.0% | ±5% | within noise |
| drain.core.cpu_peak_1s | cores | 1.34 [1.12–1.34] | 1.34 [1.32–1.40] | +0.2% | ±16% | within noise |
| drain.core.rss_peak | MiB | 81.1 [79.6–84.0] | 85.5 [82.9–87.4] | +5.5% | ±5% | within noise |
| drain.core.write | MiB | 226 [187–257] | 242 [213–254] | +6.9% | ±31% | within noise |
| drain.edge.cpu_mean | cores | 0.00 [0.00–0.01] | 0.00 [0.00–0.01] | +0.0% | ±70% | within noise |
| drain.edge.cpu_peak_1s | cores | 0.04 [0.04–0.08] | 0.04 [0.02–0.08] | -0.3% | ±150% | within noise |
| drain.edge.rss_peak | MiB | 127 [120–140] | 124 [114–138] | -2.4% | ±20% | within noise |
| drain.edge.write | MiB | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| drain.edge_logs_dropped | records | 663743 [600504–691874] | 632014 [577702–691675] | -4.8% | ±18% | within noise |
| drain.foreign_cpu | cores | 0.04 [0.03–0.11] | 0.04 [0.03–0.06] | +3.3% | ±207% | info |
| drain.logged_ratio | ratio | 0.26 [0.25–0.29] | 0.26 [0.25–0.27] | +1.3% | ±14% | info |
| drain.secs | s | 0.78 [0.77–1.08] | 0.78 [0.77–1.04] | -0.2% | ±40% | within noise |
| end.core_data | MiB | 202 [197–204] | 196 [185–204] | -3.0% | ±9% | within noise |
| end.edge_data | MiB | 12.7 [12.7–12.7] | 12.7 [12.7–12.7] | -0.0% | ±5% | within noise |
| import.core.cpu_mean | cores | 0.94 [0.94–0.96] | 0.70 [0.70–0.72] | -25.8% | ±5% | improvement |
| import.core.cpu_peak_1s | cores | 1.60 [1.56–1.62] | 1.54 [1.50–1.60] | -3.8% | ±6% | within noise |
| import.core.rss_peak | MiB | 121 [111–134] | 126 [122–140] | +4.2% | ±19% | within noise |
| import.core.write | MiB | 137 [136–138] | 136 [127–137] | -0.4% | ±7% | within noise |
| import.edge.cpu_mean | cores | 0.00 [0.00–0.00] | 0.01 [0.00–0.01] | +342.0% | ±75% | **regression** |
| import.edge.cpu_peak_1s | cores | 0.07 [0.06–0.10] | 0.13 [0.09–0.18] | +85.7% | ±70% | within noise |
| import.edge.rss_peak | MiB | 28.1 [26.5–32.1] | 31.9 [28.7–34.3] | +13.4% | ±20% | within noise |
| import.edge.write | MiB | 11.4 [11.4–11.4] | 11.4 [11.4–11.4] | -0.4% | ±5% | within noise |
| import.effective_s | s | 130 [130–139] | 31.6 [31.2–33.0] | -75.7% | ±7% | improvement |
| import.foreign_cpu | cores | 0.01 [0.01–0.05] | 0.03 [0.02–0.06] | +158.9% | ±312% | info |
| import.ingested_s.bench-allow | s | 3.67 [3.52–6.55] | 3.63 [3.35–4.08] | -1.2% | ±82% | within noise |
| import.ingested_s.bench-cold | s | 3.67 [3.52–6.44] | 3.63 [3.35–4.08] | -1.2% | ±79% | within noise |
| import.ingested_s.bench-hot | s | 1.42 [1.34–1.67] | 1.43 [1.36–1.58] | +0.8% | ±23% | within noise |
| import.published_s.bench-allow | s | 130 [129–139] | 30.7 [30.5–32.1] | -76.3% | ±7% | improvement |
| import.published_s.bench-block | s | 129 [128–138] | 30.1 [30.1–31.6] | -76.6% | ±7% | improvement |
| restart.core.cpu_mean | cores | 0.14 [0.14–0.17] | 0.15 [0.14–0.17] | +6.4% | ±24% | within noise |
| restart.core.cpu_peak_1s | cores | 0.30 [0.29–0.43] | 0.33 [0.30–0.37] | +10.0% | ±47% | within noise |
| restart.core.rss_peak | MiB | 130 [125–153] | 144 [136–145] | +10.7% | ±21% | within noise |
| restart.core.write | MiB | 93.6 [91.9–95.0] | 93.4 [93.1–97.4] | -0.2% | ±5% | within noise |
| restart.core_start | ms | 77.6 [74.9–85.3] | 79.9 [76.4–82.7] | +3.0% | ±13% | within noise |
| restart.core_stop | ms | 232 [227–240] | 229 [226–232] | -1.5% | ±6% | within noise |
| restart.dns.answered_qps | q/s | 1000 [1000–1000] | 1000 [1000–1000] | +0.0% | ±5% | info |
| restart.dns.max | µs | 19468 [13201–32906] | 20729 [13614–43119] | +6.5% | ±142% | info |
| restart.dns.p50 | µs | 146 [140–173] | 158 [134–171] | +8.2% | ±23% | within noise |
| restart.dns.p90 | µs | 343 [268–579] | 401 [250–519] | +16.9% | ±91% | within noise |
| restart.dns.p99 | µs | 4307 [3087–6401] | 3589 [2452–6469] | -16.7% | ±112% | within noise |
| restart.dns.p999 | µs | 13002 [7129–25108] | 12506 [7768–20344] | -3.8% | ±138% | within noise |
| restart.dns.refused | queries | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| restart.dns.send_lag_p99 | µs | 781 [364–4141] | 1421 [385–2554] | +81.9% | ±484% | info |
| restart.dns.timeouts | queries | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| restart.dns.unexpected | queries | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| restart.edge.cpu_mean | cores | 0.11 [0.10–0.15] | 0.12 [0.09–0.14] | +3.7% | ±44% | within noise |
| restart.edge.cpu_peak_1s | cores | 0.19 [0.16–0.31] | 0.19 [0.15–0.30] | +0.0% | ±79% | within noise |
| restart.edge.rss_peak | MiB | 92.4 [79.5–97.9] | 90.2 [85.4–96.8] | -2.4% | ±20% | within noise |
| restart.edge.write | MiB | 0.18 [0.00–0.19] | 0.19 [0.00–0.21] | +4.3% | ±110% | within noise |
| restart.edge_online | ms | 102 [96.9–116] | 105 [100.0–109] | +2.6% | ±19% | within noise |
| restart.foreign_cpu | cores | 0.00 [0.00–0.11] | 0.00 [0.00–0.07] | +0.0% | ±5% | info |
| run.core.hwm | MiB | 81.1 [79.6–84.0] | 85.5 [82.9–87.4] | +5.5% | ±5% | within noise |
| run.core.write | MiB | 2486 [2451–2583] | 2425 [2237–2526] | -2.5% | ±12% | within noise |
| run.edge.hwm | MiB | 127 [120–140] | 124 [114–138] | -2.4% | ±20% | within noise |
| run.edge.write | MiB | 13.3 [13.1–13.4] | 13.3 [13.2–13.3] | -0.3% | ±5% | within noise |
| saturate.core.cpu_mean | cores | 1.02 [1.02–1.09] | 1.04 [1.00–1.08] | +1.9% | ±7% | within noise |
| saturate.core.cpu_peak_1s | cores | 1.13 [1.13–1.20] | 1.16 [1.11–1.17] | +2.5% | ±6% | within noise |
| saturate.core.rss_peak | MiB | 80.1 [79.4–81.1] | 82.9 [82.6–83.9] | +3.5% | ±5% | within noise |
| saturate.core.write | MiB | 1204 [1142–1325] | 1161 [1022–1270] | -3.6% | ±21% | within noise |
| saturate.dns.answered_qps | q/s | 52691 [49617–54984] | 50770 [46029–55233] | -3.6% | ±18% | within noise |
| saturate.dns.max | µs | 34212 [27960–38165] | 49198 [30397–70160] | +43.8% | ±81% | info |
| saturate.dns.p50 | µs | 905 [873–963] | 928 [860–1012] | +2.5% | ±16% | info |
| saturate.dns.p90 | µs | 2223 [2154–2426] | 2349 [2136–2578] | +5.7% | ±19% | info |
| saturate.dns.p99 | µs | 6011 [5592–6149] | 6125 [5717–7140] | +1.9% | ±23% | info |
| saturate.dns.p999 | µs | 14154 [12882–15514] | 14487 [13706–16028] | +2.4% | ±19% | info |
| saturate.dns.refused | queries | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| saturate.dns.send_lag_p99 | µs | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | info |
| saturate.dns.timeouts | queries | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| saturate.dns.unexpected | queries | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| saturate.edge.cpu_mean | cores | 2.50 [2.40–2.51] | 2.48 [2.42–2.49] | -0.6% | ±5% | within noise |
| saturate.edge.cpu_peak_1s | cores | 2.64 [2.56–2.70] | 2.62 [2.56–2.70] | -0.9% | ±5% | within noise |
| saturate.edge.rss_peak | MiB | 127 [120–139] | 124 [112–137] | -2.4% | ±20% | within noise |
| saturate.edge.write | MiB | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| saturate.foreign_cpu | cores | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | info |
| steady.core.cpu_mean | cores | 0.18 [0.17–0.20] | 0.18 [0.18–0.20] | +1.0% | ±16% | within noise |
| steady.core.cpu_peak_1s | cores | 0.28 [0.27–0.60] | 0.34 [0.26–0.34] | +21.4% | ±119% | within noise |
| steady.core.rss_peak | MiB | 121 [111–135] | 123 [122–141] | +1.9% | ±19% | within noise |
| steady.core.write | MiB | 210 [209–212] | 211 [211–212] | +0.6% | ±5% | within noise |
| steady.dns.answered_qps | q/s | 1000 [1000–1000] | 1000 [1000–1000] | -0.0% | ±5% | info |
| steady.dns.cold_block.p50 | µs | 126 [121–136] | 132 [127–148] | +4.8% | ±16% | within noise |
| steady.dns.cold_block.p99 | µs | 3338 [1881–7856] | 2570 [2461–3426] | -23.0% | ±179% | within noise |
| steady.dns.exception.p50 | µs | 122 [119–130] | 128 [122–147] | +4.9% | ±20% | within noise |
| steady.dns.exception.p99 | µs | 6132 [1437–10468] | 2758 [1808–2837] | -55.0% | ±147% | within noise |
| steady.dns.hot_block.p50 | µs | 61.0 [59.0–65.0] | 63.0 [57.0–67.0] | +3.3% | ±16% | within noise |
| steady.dns.hot_block.p99 | µs | 2369 [1317–4698] | 1838 [1560–2280] | -22.4% | ±143% | within noise |
| steady.dns.max | µs | 21080 [12174–77152] | 24528 [18273–42478] | +16.4% | ±308% | info |
| steady.dns.miss.p50 | µs | 201 [188–217] | 216 [202–223] | +7.5% | ±14% | within noise |
| steady.dns.miss.p99 | µs | 4372 [2954–9942] | 3709 [3252–4687] | -15.2% | ±160% | within noise |
| steady.dns.p50 | µs | 141 [131–156] | 149 [139–164] | +5.7% | ±18% | within noise |
| steady.dns.p90 | µs | 296 [260–355] | 298 [290–327] | +0.7% | ±32% | within noise |
| steady.dns.p99 | µs | 3533 [2412–6046] | 3000 [2716–3684] | -15.1% | ±103% | within noise |
| steady.dns.p999 | µs | 12441 [6535–43911] | 9230 [8697–18210] | -25.8% | ±300% | within noise |
| steady.dns.popular.p50 | µs | 140 [132–155] | 148 [141–164] | +5.7% | ±16% | within noise |
| steady.dns.popular.p99 | µs | 3370 [2445–5224] | 3059 [2790–3602] | -9.2% | ±82% | within noise |
| steady.dns.refused | queries | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| steady.dns.send_lag_p99 | µs | 577 [357–995] | 664 [582–715] | +15.1% | ±111% | info |
| steady.dns.timeouts | queries | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| steady.dns.unexpected | queries | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| steady.edge.cpu_mean | cores | 0.12 [0.11–0.14] | 0.12 [0.11–0.13] | +5.4% | ±28% | within noise |
| steady.edge.cpu_peak_1s | cores | 0.22 [0.16–0.72] | 0.19 [0.18–0.26] | -13.6% | ±254% | within noise |
| steady.edge.rss_peak | MiB | 55.1 [50.3–55.8] | 54.8 [50.7–57.8] | -0.6% | ±13% | within noise |
| steady.edge.write | MiB | 0.00 [0.00–0.00] | 0.00 [0.00–0.00] | +0.0% | ±5% | within noise |
| steady.foreign_cpu | cores | 0.00 [0.00–0.06] | 0.00 [0.00–0.22] | +0.0% | ±5% | info |
