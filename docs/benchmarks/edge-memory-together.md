# Edge memory with the allocator setting and the new shard choice

The full mix with both changes of #1826 in: the allocator's mmap threshold (#1752,
[its own report](edge-allocator.md)) and shards chosen by the start of the name (#1827).

**These are x86-64 results from a busy development machine. They are not Cloud Gateway Fiber results.** The
checks that need a gateway are in #1755.

- **Before:** `067e10e0`, without either change.
- **After:** a build with the same tree as `ad52cb48`, with both.
- **Another change in between:** #1822 on `main` holds a pattern that several lists share once. It most likely
  accounts for the smaller patterns and the faster complete lookups, but was not measured alone. #1829 is not
  included.

## Findings

- **One full-size bundle takes 202 MiB at rest,** against 253 to 255. The name tables account for 40 MiB of the
  saving and the patterns for 11.
- **The process gives memory back after large updates.** It held at most 217 MiB, against 626, and peaked at
  402 MiB, against 693.
- **Two full-size bundles work at budgets of 600 and 640 MiB.** All 24 updates finished, with the process at
  590 and 632 MiB at most.
- **A full update costs less CPU,** by roughly 10 to 25%. The load makes the amount uncertain. It writes about
  17% less to the device.

## One full-size bundle

The 114-list mix in one block bundle, 19,537,475 names, 512 MiB bundle budget, service limits as shipped.
Three processes a side took turns, each with eight updates that replaced every name shard.

| | Before | After |
| --- | ---: | ---: |
| At rest | 253 to 255 MiB | 202 MiB |
| Held after an update | 300 to 626 MiB | 204 to 217 MiB |
| Highest peak of each process | 676, 693, 691 MiB | 402, 402, 401 MiB |
| CPU per update, median (range) | 4.9 s (3.0 to 6.1) | 3.7 s (2.6 to 5.0) |
| Written per update | 224 to 250 MiB | 184 to 196 MiB |
| Updates finished | 24 of 24 | 24 of 24 |
| Wrong or late DNS answers | 0 of 68,143 | 0 of 69,238 |

## Two full-size bundles

Only with both changes. Two processes per budget, six updates each, both bundles replaced every time.

| | 600 MiB budget | 640 MiB budget |
| --- | ---: | ---: |
| Updates finished | 12 of 12 | 12 of 12 |
| At rest | 400 MiB | 400 MiB |
| Held after an update | 404 to 429 MiB | 404 to 429 MiB |
| Highest peak | 590 MiB | 632 MiB |
| Slowest update | 26.8 s | 30.3 s |
| Wrong or late DNS answers | 0 of 34,853 | 0 of 39,295 |

- The peaks leave 130 and 88 MiB below `MemoryHigh`.
- Page cache filled the service up to `MemoryHigh` in every run, also before. It never reached `MemoryMax`.

## The bundle and Core

One import and one fresh build a side.

| | Before | After |
| --- | ---: | ---: |
| Name tables, 32 shards | 202.6 MiB | 162.9 MiB |
| Filters | 21.3 MiB | 21.3 MiB |
| Patterns | 4,592 | 3,028 |
| Patterns in the edge's memory | 26.2 MiB | 15.4 MiB |
| Whole bundle | 242.5 MiB | 195.5 MiB |
| Names per shard, thousands | 609 to 613 | 511 to 751 |
| Core, fresh build | 311 s CPU, 322 MiB | 333 s CPU, 288 MiB |

- **Core's build time did not go up.** The builds above ran at different loads: 311 s of CPU before, and 279,
  333 and 431 s after. The next section compares versions at the same load.
- **Shards are less even.** Under another bundle id the fullest one had 809,000 names. The cap is 1 million,
  and a fuller shard splits.

### Core's build time at the same load

The same 114 lists, imported by three versions side by side. Each then built the bundle three times from
nothing, with no reference or allow list to compare it with. CPU seconds of the fresh builds, in order:

| Version | Fresh builds | Import |
| --- | ---: | ---: |
| `18f77e9e`, before the shard change | 271, 252, 250 | 199 |
| `1f3a7c0c`, with it, before #1829 | 269, 250, 249 | 198 |
| `7c828f81`, with #1829 and #1840 | 263, 244, 242 | 194 |

- **None of these changes slows a build.** The versions stay within about 3% of each other. Each version's first
  build was its slowest, most likely since Core still did the work that follows an import.
- These were release builds without LTO. The load was 3 to 7 on 16 CPUs.

## Lookups

CPU time of the real matcher. Medians of five back-to-back pairs.

| | Before | After | Paired difference (range) |
| --- | ---: | ---: | ---: |
| Unlisted name, complete lookup | 2,341 ns | 1,406 ns | -935 ns (-962 to -743) |
| Listed name, complete lookup | 3,940 ns | 2,488 ns | -1,382 ns (-1,792 to -882) |
| Unlisted name, patterns left out | 348 ns | 365 ns | +23 ns (-27 to +59) |
| Load every name table | 3,003 ms | 2,284 ms | -698 ms (-1,090 to -427) |

The last two rows show the shard choice. Compared on its own, it cost 40 ns (6 to 58)
for an unlisted name's complete lookup (#1835).

## Method

- The edge was a test build of the real edge, which serves DNS on a simulated network. It took bundles built by a
  real Core from a stand-in for Core. Nine listed names were asked for in turn. An answer after 2 s counted as
  late.
- The updates switched between layouts of the same lists. One of the layouts before had 43,549 more names and one
  more pattern, so 6 of its 8 updates also replaced the patterns, and 3 of them wrote 18.5 MiB more for it. The 17%
  above leaves that out.
- Every list was downloaded from a local HTTPS server and imported as a downloaded feed, with product defaults.
- The edge ran in a systemd scope with `MemoryHigh` 720 MiB, `MemoryMax` 810 MiB and no swap. Its environment
  was read from each side's own unit file.
- The edge's memory is anonymous memory. Core's is its highest total resident memory. An update counted only when the edge reported that exact config as applied.
- The load was 5 to 27 on 16 CPUs, so compare times only within a table.

## Not measured

- A gateway, arm64 and real DNS traffic. The unlisted names are listed names with one letter changed.
- Two full-size bundles before the changes, in this session. Earlier runs with the same mix took 516 to 532 MiB
  at rest, and 3 of 19 stalled ([edge memory limits](edge-memory-limits.md)).
- Updates that change a few names in a running edge.
