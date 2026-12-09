# e56249f → a31d8d9 (`standard`, post-restart)

Base: `e56249f` (5 runs); target: `a31d8d9` (5 runs).

| metric | unit | base median [min–max] | target median [min–max] | delta | change % | band | verdict |
|---|---|---:|---:|---:|---:|---:|---|
| `run.core.hwm` | MiB | 93.01 [92.59–94.59] | 118.15 [116.77–120.58] | +25.14 | +27.03% | ±5.0% | **regression** |
| `settle.core.hwm` | MiB | 93.01 [92.59–94.59] | 118.15 [116.77–120.58] | +25.14 | +27.03% | ±5.0% | **regression** |
| `settle.core.rss_median` | MiB | 92.98 [92.58–94.52] | 118.14 [116.77–120.57] | +25.16 | +27.06% | ±5.0% | **regression** |
| `settle.core.rss_min` | MiB | 90.14 [89.36–91.83] | 115.25 [113.72–116.16] | +25.11 | +27.85% | ±5.0% | info |
| `settle.core.rss_max` | MiB | 93.01 [92.59–94.59] | 118.15 [116.77–120.58] | +25.14 | +27.03% | ±5.0% | info |
| `settle.core.rss_start` | MiB | 90.14 [89.36–91.83] | 115.25 [113.72–116.16] | +25.11 | +27.85% | ±5.0% | **regression** |
| `settle.core.rss_end` | MiB | 93.01 [92.59–94.59] | 118.15 [116.77–120.58] | +25.14 | +27.03% | ±5.0% | **regression** |
| `settle.core.rss_anon_median` | MiB | 54.07 [53.58–55.15] | 75.08 [73.97–77.69] | +21.01 | +38.85% | ±5.0% | **regression** |
| `settle.core.rss_file_median` | MiB | 39.13 [38.79–39.45] | 42.95 [42.80–43.06] | +3.82 | +9.76% | ±5.0% | **regression** |
| `settle.core.duration` | s | 29.75 [29.75–29.75] | 29.75 [29.75–29.75] | +0.00 | +0.00% | ±5.0% | info |
| `settle.core.samples` | samples | 120.0 [120.0–120.0] | 120.0 [120.0–120.0] | +0.0 | +0.00% | ±5.0% | info |
