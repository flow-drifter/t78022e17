# Workload baseline: e56249f

- profile: `fanout` (no-restart control), commit `e56249f476dbdeef2f48ca0837654f18b6ca1645`, runs: 3
- contended phases: none

| metric | unit | median | min | max | spread % |
|---|---|---:|---:|---:|---:|
| `run.core.hwm` | MiB | 97.37 | 97.18 | 98.53 | 1.39 |
| `settle.core.hwm` | MiB | 97.37 | 97.18 | 98.53 | 1.39 |
| `settle.core.rss_median` | MiB | 97.37 | 97.17 | 98.53 | 1.40 |
| `settle.core.rss_min` | MiB | 97.37 | 97.17 | 98.53 | 1.40 |
| `settle.core.rss_max` | MiB | 97.56 | 97.29 | 98.88 | 1.63 |
| `settle.core.rss_start` | MiB | 97.56 | 97.29 | 98.88 | 1.63 |
| `settle.core.rss_end` | MiB | 97.37 | 97.18 | 98.53 | 1.39 |
| `settle.core.rss_anon_median` | MiB | 54.59 | 54.44 | 55.79 | 2.48 |
| `settle.core.rss_file_median` | MiB | 42.74 | 42.73 | 42.77 | 0.10 |
| `settle.core.duration` | s | 29.75 | 29.75 | 30.00 | 0.84 |
| `settle.core.samples` | samples | 120.0 | 120.0 | 121.0 | 0.83 |
