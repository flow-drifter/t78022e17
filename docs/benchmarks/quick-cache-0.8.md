# `quick_cache` 0.8 (`std::sync::RwLock`) on the gateway

Measured for issue [#938](https://github.com/flow-drifter/t78022e17/issues/938#issuecomment-7838472188) before upgrading `quick_cache` from 0.7 (`parking_lot`) to 0.8 with `default-features = false, features = ["custom-hasher"]` (so `quick_cache` uses `std::sync::RwLock` instead of pulling in `parking_lot` 0.13 alongside the workspace's 0.12). Full figures are in the linked issue comment.

## Conclusion

`quick_cache = "0.8"` with `default-features = false, features = ["custom-hasher"]` is within noise of `quick_cache = "0.7"` (`parking_lot`) on a real `picket-edge` under full DNS load, both with query logging off and on. It needed no code changes in `picket-lookup` or `picket-edge`, keeps `foldhash`, drops the `quick_cache -> parking_lot` edge, and avoids introducing a duplicate `parking_lot` version. We upgraded to 0.8 and lifted the Dependabot hold in `.github/dependabot.yml`.

## Setup and method

- **Hardware:** UniFi Cloud Gateway Fiber (4 × Cortex-A73, `performance` governor).
- **Build:** commit `d3df8ec8`, rustc 1.100.1, stripped `aarch64-unknown-linux-gnu.2.41` workspace release profile.
- **Variants:**
  - **A:** `quick_cache = "0.7"` (baseline, `parking_lot::RwLock`)
  - **B:** `quick_cache = "0.7"`, `default-features = false, features = ["custom-hasher"]` (`std::sync::RwLock`)
  - **C:** `quick_cache = "=0.8.0"`, `default-features = false, features = ["custom-hasher"]` (`std::sync::RwLock`)

### 1. Cache microbenchmark

A `quick_cache::sync::Cache` configured like `DnsCache` (8 MiB byte weigher, `estimated_items = 8,192`, borrowed lookups on 20–40 B names, `Arc` values of 200–1,500 B), 1/2/4 pinned threads, 6 interleaved rounds. Medians, % against A (**bold** = non-overlapping ranges):

| Workload | Threads | B vs A ops/s | C vs A ops/s |
|---|---:|---:|---:|
| 95% get / 5% insert, 90% hit | 1 / 2 / 4 | +1.0% / +1.2% / +13.6% | −1.6% / +2.5% / +15.4% |
| 95% get / 5% insert, 50% hit | 1 / 2 / 4 | +2.8% / **+5.4%** / +6.7% | +3.2% / **+4.9%** / +3.9% |
| 100% get, 100 hot keys | 1 / 2 / 4 | **+4.6%** / **+6.3%** / +6.5% | **+4.2%** / **+5.9%** / +6.4% |
| 50/50 get/insert above capacity | 1 / 2 / 4 | +1.6% / +0.4% / +2.4% | +0.3% / −0.2% / +2.1% |

On read-heavy workloads `std::sync::RwLock` matches or beats `parking_lot` at p50 and p99 (down to −14% p50 at 4 threads on 100 hot keys). Its only cost is p99 on the 4-thread 50/50 eviction workload (3.8 µs → 5.9 µs B, **+56%**; 6.1 µs C, **+62%**) where `std` parks on a futex instead of spinning. Every non-overlapping difference is A→B (the lock); all B→C ranges overlap.

### 2. End-to-end DNS load on `picket-edge`

Stripped `picket-edge` in network namespaces from the same offline stage each run: 50,000-rule block bundle, 1,000-rule allow bundle, default 8 MiB `DnsCache`, and a `before_answer` `dns` lookup provider with its default 2 MiB RAM tier. Closed loop with 64 queries in flight from 16 clients (5 s warm-up + 15 s measured, 5 alternated rounds per mode; 15% bundle block, 5% lookup block, 50% Zipf popular allowed, 30% unique uncached so both caches stay full and evicting). All 30 runs had 0 timeouts, 0 refused, 0 wrong answers, and 0 dropped log records.

Medians, % against A (all ranges between A, B and C overlap):

| Metric | Log off: B vs A | Log off: C vs A | Log on: B vs A | Log on: C vs A |
|---|---:|---:|---:|---:|
| CPU per query | −1.0% | −0.5% | −1.1% | +0.7% |
| Peak answered q/s | +2.1% | +2.5% | +1.2% | −1.9% |
| RSS steady | +0.3% | +0.0% | +1.1% | −4.3% |
| DNS p50 latency | −1.7% | −2.5% | −1.3% | +1.5% |
| DNS p99 latency | +0.7% | −3.7% | −2.7% | +3.5% |

Baseline (A) medians: log off 210.8 µs CPU/query, 12,931 q/s, 46.2 MiB RSS; log on 328.0 µs CPU/query, 8,933 q/s, 106.5 MiB RSS. At full DNS load the cache operation rate is ~0.3% of the microbenchmark's, so the microbenchmark's eviction-tail cost does not appear end to end.

The share of the cache for new entries was changed later: see [new names in a full cache](cache-new-names.md).
