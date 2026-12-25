# New names in a full cache: the hot share of `quick_cache`

For issue [#2318](https://github.com/flow-drifter/t78022e17/issues/2318). `quick_cache` keeps an entry in one of two parts: a hot one, mostly for keys that were asked for again, and a cold one for new keys. (While the cache fills, new keys go into the hot part too.) By default the hot part has 97%. Once a cache is full, that lets a new answer go before its second question:

1. At 8 MiB on four cores, each of the 16 shards has about 16 KiB for new entries.
2. A key dropped from the cold part is remembered for a while as a "ghost". If it comes back in that time, it goes straight into the hot part, without a check of that part's share. Eviction takes from the cold part first, so the room comes from the new entries.
3. The split is only restored when an entry in the cold part was hit and eviction then moves it to the hot part. By then hardly any lasts until its first hit.

## Conclusion

`DnsCache` and the lookup client's memory tier give the hot part 85%. In a mixed load, new names are then kept until their second question at the default sizes and above, on 1 to 8 cores. Such a load hits 0.5 to 1.5 points more often. A load of popular names alone loses up to 1 point at the default sizes, and nothing at large ones. The speed of a hit and the memory used stay the same.

90%, as the issue proposed, is as good in ordinary use, but weaker on 2 or more cores after a burst of names that come back. 80% loses more on popular names and gains little.

A smaller hot part also lowers the largest entry a shard takes, as `quick_cache` refuses one larger than the hot part. That matters only for the smallest cache on many cores: at 1 MiB on eight cores the limit goes from 31 to 27 KiB. At 8 MiB it stays above 200 KiB.

## Method

The repository's own `cache.rs` and `ram.rs` with only the share changed, `quick_cache` 0.8.0, built with optimisation for x86-64. The process was limited to 1, 2, 4 or 8 cores, which sets the number of shards (four per core). Each figure is the mean of three runs at 1 MiB, two at 2 to 8 MiB and one above.

- **Answers:** six kinds, from one address to 3 KB of text. An 8 MiB cache holds about 6,800.
- **Popular names:** Zipf over five times as many names as the cache holds, with exponents 1.0 and 0.8.
- **Mixed:** 75% popular names, 10% names asked once, 15% names asked a few times within a short while. "With TTLs" is the same with TTLs of 60, 300 and 3,600 s, and about two hours to ask as many questions as the cache holds answers.
- **Second question:** 50 or 300 new names asked twice, the second time after all the others, amid the mixed load. "After a burst": a third of the cache's size in new names, asked once and again half a cache's worth of questions later.

## DNS cache, 8 MiB (the default)

Hit rate in %, on four cores. The other core counts differ by up to 0.6.

| Hot share | Popular 1.0 | Popular 0.8 | Mixed | Mixed with TTLs |
|---|---:|---:|---:|---:|
| 97% (before) | 82.5 | 64.7 | 66.6 | 30.1 |
| 92.5% | 82.5 | 64.6 | 68.0 | 30.4 |
| 90% | 82.4 | 64.2 | 68.1 | 30.5 |
| 87.5% | 82.3 | 64.0 | 68.1 | 30.5 |
| **85%** | **82.2** | **63.8** | **68.1** | **30.6** |
| 80% | 82.0 | 63.5 | 68.0 | 30.6 |

New names found at their second question, in % of those asked, on 1 / 2 / 4 / 8 cores:

| Hot share | 50 names | 300 names | 50 after a burst |
|---|---:|---:|---:|
| 97% (before) | 19 / 28 / 39 / 52 | 2 / 4 / 9 / 15 | 0 / 10 / 20 / 36 |
| 92.5% | 100 / 100 / 99 / 96 | 100 / 100 / 97 / 92 | 68 / 4 / 16 / 34 |
| 90% | 100 / 100 / 100 / 100 | 100 / 100 / 100 / 100 | 100 / 76 / 48 / 30 |
| 87.5% | 100 / 100 / 100 / 100 | 100 / 100 / 100 / 100 | 100 / 96 / 70 / 34 |
| **85%** | **100 / 100 / 100 / 100** | **100 / 100 / 100 / 100** | **100 / 100 / 100 / 74** |
| 80% | 100 / 100 / 100 / 100 | 100 / 100 / 100 / 100 | 100 / 100 / 100 / 100 |

## Other sizes

- **32 MiB:** all shares hit equally often (within 0.3 points). Only the burst shows a difference: 0–44% at 97%, 100% at 90% and less.
- **1 MiB (about 850 answers):** 85% finds 28–54% of 50 new names again, 97% finds 2–43%. The cold part is too small for 50 names at any of these shares.
- **Lookup tier, 2 MiB (the default, about 13,800 results):** popular 1.0 goes from 83.8 to 83.7, popular 0.8 from 66.1 to 65.2, mixed with TTLs from 55.1 to 55.9. After a burst, 94–100% of new names are found again, before 0–36%.
- **Lookup tier, 1 MiB:** 85% finds all of 50 new names again in the mixed load, 97% only 12–37%.

## Speed and memory

8 MiB, a hit on one of 400 popular names, fastest of 16 runs on one thread and 10 on four, in turns:

| | 97% | 85% |
|---|---:|---:|
| Hit, 1 thread | 49 ns | 48 ns |
| Hit, 4 threads | 83 ns | 86 ns |
| 5% new names, 1 thread | 149 ns | 146 ns |
| 5% new names, 4 threads | 268 ns | 268 ns |
| Memory of the process for the full cache | 12.4 MiB | 12.5 MiB |

## What remains

No share cures the cause. When as many dropped names come back as the new part holds (15% of the cache) and no new entry is hit in between, the hot part takes everything, and new names aren't kept until one of them is hit. In the mixed load that happens soon. The check is missing in `quick_cache` 0.8.0, its latest release.
