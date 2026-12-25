# 50 million names on a Cloud Gateway Fiber

Memory, restart time and latency with 31.6 and 51.35 million names, all in memory and with most of them in cold
storage, for part E of #2233.

- **Builds:** the packages CI made. `651c56191` for everything in memory, `03c884c61` for cold storage, and
  `2145ed6f3` for Core's second split.
- **Gateway:** UniFi OS 6.0.19, `picket-unifi-guard` enforcing. **Core:** a separate virtual machine.
- **Bundles:** generated names like those of the [earlier round](cloud-gateway-fiber-packed.md), and 6,000 patterns.
- **Settings:** the defaults, except `hot_max_mib` in the cold storage part.

## Findings

- **50 million names fit in memory.** The edge had 377 to 390 MiB at rest and at most 516 while every shard was
  replaced. Nothing stalled or ran out of memory, and the gateway always had 1 GB available.
- **A restart stops DNS for about 2.5 s,** and for 1.9 s with 31.6 million names. The runners' results had suggested
  roughly 5 s.
- **The p99 of blocked names is about the same with both bundles,** 7 ms, and replacing every shard hardly changes it.
- **A replacement of the whole bundle by another one of this size is refused** ([below](#the-memory-budget)).
- **With `hot_max_mib` at 100 the edge needs 150 MiB** instead of about 385. A name in cold storage is as quick as one
  in memory for a client: p50 2.1 ms against 2.0. Core took 37 minutes to split the names, and 69 on an older build.

## All names in memory

Sampled every 50 ms.

| | 31.6 million | 51.35 million |
| --- | ---: | ---: |
| Size on the SSD | 198 MiB | 375 MiB |
| Core: first build | 369 s | 449 s |
| Core: build with every shard new | 338 s | 675 s |
| Process memory at rest | 232 to 237 MiB | 377 to 390 MiB |
| Highest during a small update | 244 MiB | 395 MiB |
| Highest while every shard is replaced | 468 MiB | 516 MiB |
| Time for that on the edge | 23.5 s | 53.3 s |
| CPU for that | 10.4 s | 19.4 s |
| Written to the SSD for that | 248 MiB | 412 MiB |
| Highest of the service with its page cache | 635 MiB | 720 MiB |
| Times over `MemoryHigh` (720 MiB) | 0 | 281 |
| Waits for memory, kills | 0 | 0 |
| Least memory available on the gateway | 1,050 MiB | 1,008 MiB |
| DNS gone over `systemctl restart`, three times | 1.9, 1.9, 2.0 s | 2.6, 2.6, 2.4 s |
| Small update, from Core's publishing to live | 13.5 to 20 s | 13.4 s |

- **Every shard was replaced** by changing `max_shard_keys` from 1,000,000 to 500,000: 90 and 140 new shards.
- **`MemoryHigh` was reached by the page cache** of the files just downloaded. The kernel dropped it without a wait.
- **On the runners** 50 million names took 300 MiB at rest and 507 to 511 while every shard was replaced. Here the
  bundle also has patterns, and its names take more: 7.7 bytes each on the edge, not 6.0.
- No `bundle_over_budget` alert came up.

## Answers and latency

1,000 listed and 1,000 unlisted names at 40 a second each: every listed name was blocked and every unlisted one
answered, with both bundles. In ms, p50 and p99, from a client on the LAN:

| | 31.6 million | 51.35 million |
| --- | ---: | ---: |
| Listed names | 1.9 / 4.6 | 2.0 / 4.8 |
| Unlisted names, forwarded | 22.6 / 272 | 22.9 / 275 |

The high p99 of forwarded names is probably the upstream's: none of these names exists, so it can't have them cached.

With 90 queries a second for three minutes, and while every shard was replaced:

| | Blocked | Cached | Forwarded |
| --- | ---: | ---: | ---: |
| 31.6 million, idle | 2.0 / 6.3 | 4.3 / 7.5 | 21.9 / 31.0 |
| 31.6 million, every shard replaced | 2.0 / 7.6 | 4.3 / 10.7 | 21.5 / 37.7 |
| 51.35 million, idle | 4.0 / 7.1 | 3.4 / 7.3 | 21.6 / 31.4 |
| 51.35 million, every shard replaced | 4.0 / 7.2 | 3.5 / 8.5 | 21.7 / 30.5 |

No query was lost or answered wrongly. The p50 of blocked names was twice as high with the larger bundle in this test, but
not in the one above. The cause wasn't looked for.

**The DNS cache:** once it was full, a new name was only kept from its second lookup on (#2318). That doesn't depend on
the size of the bundle.

## Cold storage

The 51.35 million bundle with every feed on the tier `auto` and a `hot_max_mib` of 100.

| | All in memory | Cold storage |
| --- | ---: | ---: |
| Names in memory | 51.35 million | 13.16 million |
| Names in cold storage | 0 | 38.19 million |
| Size of the names in memory, from Core | 377 MiB | 92 MiB |
| All of the bundle in the edge's memory, from Core | 382 MiB | 140 MiB |
| Process memory at rest | 377 to 390 MiB | 146 to 157 MiB |
| Highest while it loads | 390 MiB | 150 MiB |
| Time to load, CPU for it | 26 s, 8.8 s | 27 s, 8.6 s |
| Written to the SSD for that | 383 MiB | 547 MiB |
| Least memory available on the gateway | 1,008 MiB | 1,069 MiB |
| DNS gone over `systemctl restart`, three times | 2.6, 2.6, 2.4 s | 3.0, 1.8, 1.8 s |

The same test as above, with hot and cold told apart by the edge's query log. In ms, p50 and p99:

| | Names | Blocked | First time | Second time |
| --- | ---: | ---: | ---: | ---: |
| Listed, in memory | 249 | all | 2.0 / 3.5 | 2.0 / 4.4 |
| Listed, in cold storage | 751 | all | 2.2 / 4.3 | 2.1 / 5.8 |
| Unlisted | 1,000 | none | 24.3 / 274 | 2.8 / 4.6 |

At 90 queries a second for a minute: blocked 2.2 / 7.0, cached 4.4 / 9.6, forwarded 25.4 / 34.6. No query was lost.

**Core took 36 min 49 s** from the setting to the split on `2145ed6f3`, and 69 minutes on `03c884c61`, which doesn't
have the changes that make such builds faster (#2230, #2254, #2335). The names and the virtual machine (6 cores, 15 GB)
were the same; the second run started with a new database. Both took three builds:

| Build | `03c884c61` | `2145ed6f3` |
| --- | ---: | ---: |
| First, all names in memory | 630 s | 468 s |
| Names get their new tier, nothing new to publish | 1,247 s | 579 s |
| The split itself | 2,261 s | 1,147 s |

The first build was needed only by the test: in the older run it changed `max_shard_keys` as well, and in the newer one
the bundle was new.

**A rule saved to Manual block meanwhile** reached a client after 10.5, 10.8 and 12.5 s.

## The memory budget

Switching the profile straight from the 31.6 million bundle to the 51.35 million one was refused, as intended: for a
moment both would have been in memory, 618 MiB against a budget of 512. The edge kept blocking with the old bundle, and
Core raised `edge_activation_failed`. Detaching the old bundle first works.

## Not measured

- Real lists, and real devices' DNS traffic.
- 75 million names.
- Core on a machine with only 2 GB of memory.
