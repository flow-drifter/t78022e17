# Packed names and `hot_max_mib` on a Cloud Gateway Fiber

Restart time, memory, CPU and latency with the packed table of names (#2046), parallel loading at a start (#2044)
and `hot_max_mib` counted in real memory (#2060), for parts 4 and 5 of #2122.

- **Builds:** the packages CI made. **Before:** `5f86ca85`, the last one with the FST. **After:** `d42c716e7`.
- **Gateway:** UniFi OS 6.0.19, reset to factory settings, `picket-unifi-guard` enforcing.
- **Bundle:** 19.75 million generated names in 32 shards, as in the [first round](cloud-gateway-fiber.md). They
  share less than those of the [runner tests](packed-names.md): their table takes 137 MiB, not 87.
- **Settings:** the defaults.

## Findings

- **A restart stops DNS for about 2 s,** where it was 14 to 16 s.
- **Replacing every shard peaks at 311 MiB instead of 450** and takes a quarter of the CPU.
- **A blocked name costs about 3 to 4% more CPU, over the 2% that #2122 allows.** The filter takes 4 µs longer for
  it, 31 instead of 27, on a query that costs about 130. An unlisted name costs the same as before.
- **`hot_max_mib` holds.** From 20 to 60 MiB the edge grew by 42.5 MiB, and Core had reckoned with 42.0.
- **A name in cold storage is as quick as one in memory** for a client: p50 1.1 ms against 1.0.

## Restart and memory

With 6,000 patterns, sampled every 50 ms. The first round is `0b1687d1`.

| | First round | `d42c716e7` |
| --- | ---: | ---: |
| DNS gone over `systemctl restart`, ten times | 14 to 16 s | 1.8 to 2.0 s |
| DNS gone over an edge update, once | | about 2 s |
| Process memory, idle | 235 MiB | 160 to 184 MiB |
| Highest during a restart | 246 MiB | 167 MiB |
| Highest while every shard is replaced, ten times | 450 MiB | 311 MiB |
| CPU for that | 21 s | 4.5 to 6.1 s |
| Time for that on the edge | 16 s | 5.5 to 10.8 s |
| Written to the SSD for that | 196 MiB | 135 to 172 MiB |
| Least memory available on the gateway | 1,001 MiB | 1,146 MiB |

- **Seven of the ten replacements downloaded every shard.** The other three went back to a version the edge still had
  on its SSD: about 2 s, 2 s of CPU and at most 281 MiB. Times, CPU and writes in the table are for the seven.
- **No update stalled.** The service never waited for memory, the whole gateway for at most 8 ms in one
  replacement, and `MemoryHigh` was never reached.
- **Without patterns** the process had 151 MiB at rest and at most 277 to 295 MiB in six replacements. #2122 expected
  about 115 and 225. At rest the difference is the names: 137 MiB here, 87 in the runner's bundle, and 14 for the rest
  of the process.
- **Least memory available** is without the two extra edges of the CPU comparison. With them it was 820 MiB.

DNS latency in ms, p50 and p99, from a client on the LAN with 90 queries a second:

| | Blocked | Cached | Forwarded |
| --- | ---: | ---: | ---: |
| Idle | 1.8 / 5.8 | 3.6 / 8.8 | 21.6 / 30.6 |
| While every shard is replaced | 2.0 / 8.4 | 3.8 / 11.6 | 22.5 / 41.1 |

No p99 reached twice its idle value. Two queries went unanswered in one replacement, while the edge's DNS port was
being changed at the same time.

## CPU per query

Both builds ran side by side on the gateway, each with its own Core, the same names and 2,360 patterns.

**Filter time from the edges' query logs.** 3,000 listed names and 3,000 cached unlisted ones at 1,000 a second in each
of six rounds, both edges restarted before each. Medians in µs:

| | `5f86ca85` | `d42c716e7` | `b16c2cdc3` |
| --- | ---: | ---: | ---: |
| Blocked, each round | 26 to 27 | 30, 30, 31 | 31, 31, 41 |
| Unlisted, each round | 17 to 19 | 17, 17, 18 | 17, 18, 18 |

`5f86ca85` is the direct parent of the packed table's commit, and `b16c2cdc3` is the closest later build with packages.
So the difference comes from the table.

**CPU time of the process** says the same with more noise. Over ten rounds, five with each later build and a restart
before each, a blocked query took 5% more (95% interval 0 to 10%) and a cached unlisted one 0.3% (-4 to 5%), of about
130 and 165 µs.

The estimate from the runner was 1.2% and 0.05%. A lookup of a listed name slows down more on the gateway's cores than
loading does, and the estimate went by loading.

Memory at rest beside each other: 226 to 228 MiB before, 147 to 148 after.

## `hot_max_mib` at 20 and 60 MiB

The same bundle with every list `auto`, on `d42c716e7`.

| | 20 MiB | 60 MiB |
| --- | ---: | ---: |
| Names in memory | 2,745,931 | 8,115,141 |
| Their size, from Core | 19.3 MiB | 56.0 MiB |
| All of the bundle in the edge's memory, from Core | 39.2 MiB | 81.2 MiB |
| Process memory after a restart | 43.8 MiB | 86.3 MiB |
| Listed names asked: from memory, from cold storage | 1,234, 7,766 | 3,173, 2,326 |
| Of them blocked | all | all |
| Unlisted names blocked, of 1,000 | 0 | 0 |
| p50 / p99, names in memory | 1.0 / 4.0 ms | 1.0 / 2.5 ms |
| p50 / p99, names in cold storage | 1.1 / 4.0 ms | 1.1 / 3.1 ms |

- **The rest of the bundle's memory** is the filters for cold names, 19.1 MiB at 20 and 13.4 at 60, the patterns, and
  at 60 MiB the changes to cold shards that names had just left.
- **A new limit took 7 to 12 minutes to reach the edge** on this Core, which was building other bundles too.

## Not measured

- Real lists, and real devices' DNS traffic.
- 50 million names.
