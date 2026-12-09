# Workload baseline: a31d8d9

- profile: `standard` (post-restart), commit `a31d8d915d59cbe9bde47217157dd7aebf9ad26f`, runs: 5
- contended phases: run-1/import (0.30 cores), run-1/churn (0.84 cores), run-3/churn (0.26 cores)

| metric | unit | median | min | max | spread % |
|---|---|---:|---:|---:|---:|
| `run.core.hwm` | MiB | 118.15 | 116.77 | 120.58 | 3.23 |
| `settle.core.hwm` | MiB | 118.15 | 116.77 | 120.58 | 3.23 |
| `settle.core.rss_median` | MiB | 118.14 | 116.77 | 120.57 | 3.22 |
| `settle.core.rss_min` | MiB | 115.25 | 113.72 | 116.16 | 2.13 |
| `settle.core.rss_max` | MiB | 118.15 | 116.77 | 120.58 | 3.23 |
| `settle.core.rss_start` | MiB | 115.25 | 113.72 | 116.16 | 2.13 |
| `settle.core.rss_end` | MiB | 118.15 | 116.77 | 120.58 | 3.23 |
| `settle.core.rss_anon_median` | MiB | 75.08 | 73.97 | 77.69 | 4.96 |
| `settle.core.rss_file_median` | MiB | 42.95 | 42.80 | 43.06 | 0.61 |
| `settle.core.duration` | s | 29.75 | 29.75 | 29.75 | 0.00 |
| `settle.core.samples` | samples | 120.0 | 120.0 | 120.0 | 0.00 |
