# Names in a packed table instead of an FST

What the packed table of names (`crates/picket-bundle/src/domains.rs`, #2046) changes in the edge and in Core.

**These are results from GitHub's arm64 runners and an x86-64 development machine. They are not Cloud Gateway
Fiber results.** Those are [here](cloud-gateway-fiber-packed.md).

- **Before:** `9fe57c4a`, with the FST.
- **After:** the packed table on top of it.

## Findings

- **One full-size bundle takes 114 MiB in the edge instead of 191,** and an update that replaces every shard
  peaks at 224 MiB instead of 379.
- **A full update costs a sixth of the CPU,** 0.75 s instead of 4.5, because one pass over the rows checks the
  file. For the same reason a start answers DNS after 0.24 s instead of 1.5.
- **Every answer is the same.** The table gave the FST's answer for all 19.5 million names of a real mix, and for
  24.4 million altered ones.
- **A lookup takes longer:** 35 ns more for a name that no list holds, and about 0.8 µs more for a blocked one.
- **Core needs about as much time and memory as before.**

## The edge

19.75 million generated names a bundle in 32 shards, with the service's own memory limits. The two versions took
turns on the same runner. Memory is anonymous memory. Times and CPU are medians, memory is the highest of all runs.

| | FST | Packed |
| --- | ---: | ---: |
| **One bundle, 512 MiB budget** | | |
| At rest | 191 MiB | 114 MiB |
| Peak, every shard replaced (18 updates) | 379 MiB | 224 MiB |
| Full update, CPU | 4.54 s | 0.75 s |
| Full update, time | 5.1 s | 1.1 s |
| Written per full update | 185 MiB | 108 MiB |
| 200,000 names added by a delta, CPU (9 updates) | 0.18 s | 0.12 s |
| Peak during that delta | 210 MiB | 133 MiB |
| Start until DNS answers (9 starts) | 1.53 s | 0.24 s |
| Start, CPU | 4.14 s | 0.50 s |
| Peak during a start | 192 MiB | 115 MiB |
| **Two bundles, 600 MiB budget** | | |
| At rest | 380 MiB | 226 MiB |
| Peak, every shard of both replaced (10 updates) | 589 MiB | 445 MiB |
| Full update of both, CPU | 9.13 s | 1.52 s |
| Start until DNS answers (6 starts) | 3.05 s | 0.43 s |
| Peak during a start | 381 MiB | 226 MiB |

- **No answer was wrong or late** in any run.
- **Starts** load up to three shards at once (#2044). Their peak is within 1 MiB of what the edge holds afterwards.

## Size of the names

The real mix of 114 lists, 19,537,475 names.

| | FST | Packed |
| --- | ---: | ---: |
| As it is, nearly all names block their subdomains too | 162.9 MiB | 91.6 MiB |
| Half of them exact names | 182.9 MiB | 94.2 MiB |
| The same, and 1% with a value of their own | 186.7 MiB | 96.9 MiB |

## Lookups

CPU time of the real matcher on the arm64 runner, medians of six runs a side. 200,000 names each.

| | FST | Packed | Difference (range) |
| --- | ---: | ---: | ---: |
| Unlisted name, complete lookup | 936 ns | 971 ns | +31 ns (+25 to +49) |
| Listed name, complete lookup | 2,300 ns | 3,104 ns | +772 ns (+729 to +973) |
| Unlisted name, three bundles, without patterns | 2,171 ns | 2,285 ns | +112 ns (+84 to +139) |
| Load every shard of names | 3,855 ms | 304 ms | -3,552 ms |

- **For a query on a gateway** that is an estimated 0.05% more CPU for an unlisted name and 1.2% for a listed one.
  A query takes 211 µs there ([quick_cache 0.8](quick-cache-0.8.md)), and loading the names took 3.2 times as
  long as on this runner.
- **A blocked name pays once.** The edge stops at the first bundle that blocks it.

## Core

Two fresh builds of the bundle a side, one after the other on the same runner.

| | FST | Packed |
| --- | ---: | ---: |
| CPU | 220 and 223 s | 215 and 218 s |
| Highest memory | 222 and 265 MiB | 232 and 247 MiB |

The largest shard Core can build has 4,194,304 names of up to 253 bytes. Names that long which share little need
1.02 GiB in the writer, against 0.99 with the FST.

## Method

- The edge was a test build that serves DNS on a simulated network. It took bundles built by a real Core from a
  stand-in for Core. The updates went round three versions with no name shard in common. An update counted once
  the edge reported it as applied.
- Nine listed names were asked for in turn, one every 10 ms. An answer after 2 s would have counted as late.
- Generated names look like the lists' but share more: their FST takes 164 MiB and their table 87.

## Not measured

- A gateway. It was measured later ([results](cloud-gateway-fiber-packed.md)): a blocked name cost more than estimated
  here.
- Real DNS traffic. The unlisted names are listed ones with one letter changed.
