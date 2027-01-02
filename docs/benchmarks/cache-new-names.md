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

## `quick_cache` 1.0

Measured on 2 January 2027 before the update from 0.8.0: the same code with both versions in one program, eight runs each. The load was rebuilt from the description above, so compare its figures only with each other.

**Conclusion:** 1.0 keeps as many answers, is as fast in ordinary use, and its tables take about a third less memory. 85% stays the best share.

Hot share 85%, four cores, hit rates and names found again in %. The third row counts a result in full, as Picket does since this update:

| | Popular 1.0 | Popular 0.8 | Mixed | Mixed with TTLs | 300 names | 50 after a burst | Memory of a full cache, in % of its limit¹ |
|---|---:|---:|---:|---:|---:|---:|---:|
| DNS 8 MiB, 0.8 → 1.0 | 82.7 → 82.7 | 64.8 → 64.7 | 67.1 → 67.1 | 31.0 → 31.0 | 100 → 100 | 97 → 97 | 97 → 84 |
| Lookup tier 2 MiB, 0.8 → 1.0 | 83.7 → 83.7 | 65.3 → 65.2 | 67.9 → 68.0 | 34.0 → 34.0 | 100 → 100 | 100 → 100 | 200 → 120 |
| Lookup tier 2 MiB, 1.0 with the new count | 81.4 | 61.1 | 66.1 | 33.9 | 100 | 100 | 91 |

¹ Bytes allocated for entries and tables, without the allocator's own rounding.

- **Lookup tier's limit:** it counted 48 bytes per result beside the name and the value, which is too few with either version. It now counts 92, and 16 for a block's reason. A tier that fills up with results of one kind then stays within `max_mib`, at 1 to 64 MiB, on 1 to 8 cores and with names of up to 144 bytes. It can go over when longer results replace shorter ones (see below). With 88 it was up to 1.5% over at some sizes. While its tables still grow on one core, it can be 7% over for a moment. A quarter fewer results fit than before (10,700 at 2 MiB), which costs the hit rates in the last row.
- **When longer results replace shorter ones**, the lookup tier can take more than `max_mib`: neither version gives back the slots of entries that are gone, and the longer texts come on top. Highest figures measured, in % of the limit, at 18 sizes from 1 to 64 MiB on 1, 4 and 8 cores. Except in the last row, the tier was first full of mostly clean results for names as long as those in public block lists (19 bytes on average):

  | Replaced by | 1.0.7, 2 and 64 MiB | Now, 2 and 64 MiB | Now, all 18 sizes |
  |---|---:|---:|---:|
  | Such names, half of them blocks with a usual reason (26 bytes) | 206 | 96 | 107 |
  | Such names, 90% blocks | 216 | 103 | 113 |
  | Names 20 bytes longer, 90% blocks | 223 | 109 | 119 |
  | Worst case: a tier full of clean results for 8-byte names, then 240-byte names with reasons of 256 bytes | 261 | 151 | 165 |

  The tables also keep their size when the tier is emptied or made smaller. The memory is used again, or freed when the edge restarts.
- **After a burst**, 1.0 finds slightly fewer new names where the new part is small: 67% instead of 74% in the DNS cache at 8 MiB on eight cores, 6% instead of 11% at 1 MiB on four.
- **Hot share with 1.0:** in the DNS cache at 8 MiB, 90% gains 0.2 to 0.6 points on popular names, but after a burst finds only 32% on four cores and 13% on eight, where 85% finds 97% and 67%. 97% loses 2 to 3 points in the mixed load, in the lookup tier too.

Time per question at 85% on arm64 (Neoverse N2, GitHub's runners), fastest of 20 rounds in turns, 0.8 → 1.0:

| | DNS 8 MiB | Lookup tier 2 MiB |
|---|---:|---:|
| Hit, 1 thread | 73 → 73 ns | 147 → 146 ns |
| 5% new names, 1 thread | 297 → 289 ns | 158 → 154 ns |
| Hit, 4 threads | 237 → 237 ns | see below |
| 5% new names, 4 threads | 544 → 530 ns | 949 → 964 ns (median) |

x86-64 shows no difference. **One case is slower:** four threads that do nothing but hit the lookup tier on arm64. Both versions then jump between about 250 and 1,400 ns, and 1.0 is more often at the slow end (medians of 730 to 1,460 ns, 0.8: 370 to 740). The cause wasn't found. With 2 to 3 µs of other work before each hit the versions are within 0.13 µs of each other, and a query costs about 211 µs of CPU time on a gateway, measured with 0.7 ([quick_cache 0.8](quick-cache-0.8.md)).

## What remains

No share cures the cause. When as many dropped names come back as the new part holds (15% of the cache) and no new entry is hit in between, the hot part takes everything, and new names aren't kept until one of them is hit. In the mixed load that happens soon. `quick_cache` 1.0.0 remembers dropped names in less memory, but still lets them into the hot part without a check.
