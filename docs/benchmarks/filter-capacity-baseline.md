# Filter capacity baseline

How much memory one large shared block bundle needs before the parser and compiler changes in #1706.
This is phase 1 of #1716. It changes no defaults.

**These are x86-64 and arm64 results from a development machine and hosted runners. They are not
Cloud Gateway Fiber results.** See [what only a gateway can prove](#not-measured).

Everything here was measured at `b98c72097b36fd50eeffa410d4c4bfea32b7e8b5`, before #1707, #1708 and
#1712 merged. **The full-scale edge figures used one local change to Core**, because the unmodified build
did not finish: see [Core](#core). Identical output with that change was checked only on a smaller build.

The comparison after those changes is in [the final report](filter-capacity-final.md).

## Findings

- **The reference mix fits today's 384 MiB edge budget, but the default pattern budget drops most of
  its patterns.** At 32 MiB, Core left out 3,203 of 5,106 patterns for lack of budget, showed a critical
  notice and recommended 108 MiB. At 224 MiB it left out none, and the bundle still fits 384 MiB.
- **The figures in #1716 hold.** At 224 MiB the bundle takes 262.3 MiB with 19,733,392 names, 32
  name shards, 151 address shards and no cold keys. At 32 MiB it takes 245.2 MiB.
- **Replacing every shard is the hard case.** With a 512 MiB budget, a 256 MiB bundle reached the
  640 MiB service threshold on every machine tested. The planner uses spare budget to do more at
  once, so a larger budget also raises this peak.
- **arm64 and x86-64 use about the same memory.** Loaded, first-load and pattern replacement figures
  are within 2% of each other on the hosted runners.
- **Unmodified Core did not finish building this mix in two hours** (#1727). Rebuilding every name while
  the bundle is in use hits a second problem (#1730).
- **A larger pattern budget costs Core memory too.** At 224 MiB, running explain requests eight at a
  time took Core to 788 MiB. Its service limit is 1 GiB.

## Current defaults

These are the values at the measured commit. The service limits have since been raised:
[edge memory limits](edge-memory-limits.md).

| Limit | Value | Where it is set | Consistent? |
| --- | ---: | --- | --- |
| Bundle budget per edge | 384 MiB | Core `EdgeSettings`, edge `MemoryConfig`, API schema | Yes |
| Pattern budget per bundle | 32 MiB | Core `BundleDef`, SQL default, API schema, library fallback | Yes |
| Overlay budget per edge | 16 MiB | Core `EdgeSettings`, API schema | No. The edge's own fallback is 4 MiB. Core always sends its value |
| Decoded download per feed | 256 MiB | Core settings | Yes |
| Keys per shard | 1 million | Core `BundleDef`, API schema | Yes |
| Edge service on UniFi | 640 MiB threshold, 768 MiB limit, no swap | `picket-edge.service` | Yes |

A quarter of the pattern budget is reserved for caches, so 32 MiB admits 24 MiB of pattern cost.

The layer that carries exceptions while a bundle changes has its own limit, taken from the library
fallback. Raising a bundle's pattern budget does not raise it.

A bundle can only use cold storage if one of its feeds is set to `cold`, or to `auto` with a hot size
cap. The default is hot. The measured bundles had no cold shards.

## Corpus

The mix is the 114 lists behind the figures in #1716, downloaded on 22 December 2026. The lists belong
to their publishers, so they are kept outside the repository.

| Format | Feeds | Lines | Name rules | Wildcards and regexes | Address rules | Exceptions |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Adblock | 33 | 4,692,289 | 3,759,427 | 5,109 | 477 | 334 |
| Plain, exact | 72 | 24,668,554 | 24,665,347 | 0 | 646 | 0 |
| Hosts | 9 | 198,016 | 190,778 | 2 | 0 | 0 |

- **Counting:** exceptions are also counted in the rule columns. The Adblock feeds hold another 900,803
  browser rules, which DNS blocking does not use.
- **Settings:** the import defaults for a downloaded feed, with exact Plain names and address rules on.
- **Checksums:** the SHA-256 of the corpus's checksum list is
  `878b29324912a05bb9b1a889c40d0fd2199eb145ee5e5c6923551f6d19818e88`.
- **Exceptions:** 334 DNS exceptions in seven feeds: AdGuard DNS filter 216, AdGuard Chinese filter
  (224) 35, EasyList China 35, Ultimate Ad Filter 19, Ultimate Privacy Filter 14, pwn 11 and ph00lt0 4.
- **Cancellations:** 784 `$badfilter` rules in four feeds.
- **Gaps:** the source list had 115 addresses, one of them a repeat. Ten feeds had parse errors, 600
  lines in total. None passed the 1% limit. 556 of the lines are names with an `xn--` label that is no valid
  Punycode, 549 of them in one list. New downloaded lists now block such names as written
  (`docs/hostname-policy.md`).

For the old and new parser comparison, each feed's parsed rules are saved, along with its decision on
59,475 probe names. That is 178,560 blocks and 332 exceptions across all feeds. A second run gave
identical files. The names come from each feed's rules, exceptions and broad blocks, plus the controls
in #1706.

## Pattern cost

Admission cost decides which patterns fit. It is not the memory the loaded patterns take.

| Pattern budget | Admits | Admission cost | Patterns loaded | Left out for budget | Loaded memory |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 32 MiB (default) | 24 MiB | 23.99 MiB | 1,903 | 3,203 | 11.3 MiB |
| 224 MiB | 168 MiB | 64.4 MiB | 5,104 | 0 | 28.4 MiB |

Core counts 5,106 patterns, two more than the edge can load. Two regexes repeat up to 1,200 times, over
the limit of 1,000, so neither budget admits them. At 32 MiB they come after the budget ran out and are
among the 3,203. At 224 MiB they are the difference between 5,106 and 5,104.

## Edge memory

All values are MiB. *Bundle* is what counts against the edge budget. *Process* is the edge's anonymous
memory. *Service* is the whole cgroup and includes page cache from writing downloaded files. The edge
ran with the UniFi service limits and answered no other queries.

Reference mix, x86-64 development machine. These bundles also hold one added wildcard and
50,000 added names. The names take 2.9 MiB, so 248.1 and 265.2 here are the 245.2 and 262.3 above:

| Pattern budget | Step | Bundle | Planned peak | Process peak | Process after | Service peak |
| ---: | --- | ---: | ---: | ---: | ---: | ---: |
| 32 (default) | First load | 248.1 | 271.2 | 252.2 | 252.2 | 509.1 |
| 32 (default) | Pattern replacement | 248.1 | 279.6 | 272.0 | 272.0 | 536.1 |
| 32 (default) | Restart from disk | 248.1 | | 252.1 | 252.1 | 255.0 |
| 224 | First load | 265.2 | 317.4 | 268.8 | 268.8 | 540.5 |
| 224 | Pattern replacement | 265.2 | 342.9 | 309.4 | 295.7 | 601.4 |
| 224 | Restart from disk | 265.2 | | 266.9 | 266.9 | 269.8 |

Three seconds after a pattern replacement, the process was still 20 to 27 MiB larger than before it.
The budget does not count that memory.

An earlier run on the same mix, sampled every 100 ms and without the added names, gave lower process
peaks for the pattern replacement: 261.6 MiB at the default budget and 292.6 MiB at 224 MiB. **Do not
read a difference under about 20 MiB in a process peak as a change.** Compare bundle sizes and planned
peaks instead. They are repeatable for the same bundle. Planned peaks are estimates on the high side:
they add upper bounds for temporary memory and a tolerance for each part.

Planned peaks for changes that were not run on the reference mix. The planner was given new part
identities with the same sizes:

| Change | Pattern budget | Edge budget 384 | Edge budget 512 |
| --- | ---: | --- | --- |
| Every name shard and the patterns | 32 | 375.6, in 3 batches | 487.6, in 2 batches |
| Every name shard and the patterns | 224 | 372.8, in 3 batches | 497.2, in 2 batches |
| A second bundle of the same size | 32 | Refused: 497 needed | Refused: peaks at 520 |
| A second bundle of the same size | 224 | Refused: 531 needed | Refused: 531 needed |

## arm64 against x86-64

A generated workload of similar size: 19.75 million names, 6,235 loaded patterns and no address shards.
The input was identical on all three machines, with a 224 MiB pattern budget, a 512 MiB edge budget and
4 KiB pages on the hosted runners.

| Measurement, MiB | Development x86-64 | Hosted x86-64 | Hosted arm64 |
| --- | ---: | ---: | ---: |
| Bundle | 249.2 | 249.2 | 249.2 |
| Process peak, first load | 256.6 | 256.8 | 256.5 |
| Process peak, pattern replacement | 303.2 | 307.1 | 312.0 |
| Process peak, every shard replaced | 485.8 | 514.7 | 483.7 |
| Service peak, every shard replaced | 640 | 640 | 640 |
| Times the 640 MiB threshold was hit | 206 | 758 | 651 |

"Every shard replaced" halves the keys per shard, so 32 shards become 64, after 50,000 names were
added. The bundle was 255.8 MiB afterwards. These peaks were sampled every 100 ms and may miss short
ones.

No run reached the 768 MiB limit or was killed. The service peak includes page cache, which the kernel
can reclaim. How that affects DNS latency was not measured.

## When a bundle does not fit

Checked with small bundles and small edge budgets, and with a second full-size generated bundle. The
edge kept answering from its working policy in every case and never moved lookups to disk.

- **Too large at rest.** Core does not publish the bundle and raises `bundle_over_budget`. On first
  setup the bundle stays inactive.
- **Fits at rest but not while loading.** Core publishes it, because it checks only the size at rest.
  The edge refuses it and Core raises `edge_activation_failed`. The edge log states the budget needed.
  A second small bundle (10.6 MiB) was refused at 28 MiB, together with a waiting update to the first,
  because the change would peak at 36 MiB. The second
  generated bundle was refused at 512 MiB because loading it would peak at 574 MiB.
- **A later update does not fit.** The edge keeps the previous version. Old blocks still applied and
  the refused names still passed. A pattern replacement in the first small bundle (10.5 MiB) was refused at 28 MiB
  because it would peak at 33 MiB.

## Core

The full mix did not finish building with the code at `b98c7209`. One run was stopped by a two-hour
limit. It was still collecting names when checked at 25 minutes.

To measure the edge, Core was built with `DEFAULT_SCRATCH_FILTER_BUDGET` at 64 MiB instead of 4 MiB. A
four-feed build of 2.8 million names gave the same content IDs for all 43 shards with both values. That
build is too small to reach the slowdown, so **identical output at full scale is not verified**. The
bundle size, name count and shard counts do match the separate test in #1716.

| Core, with that change | 32 MiB pattern budget | 224 MiB pattern budget |
| --- | ---: | ---: |
| Import of 114 feeds | 195 s, 193 MiB | 198 s, 193 MiB |
| Fresh build | 363 s, 304 MiB | 365 s, 306 MiB |
| One wildcard added | 4 s, 302 MiB | 4 s, 308 MiB |
| 50,000 names added | 24 s, 355 MiB | 24 s, 362 MiB |
| Whole service, highest, with page cache | 1,174 MiB | 1,197 MiB |
| Every name rebuilt, bundle in use | Unfinished after 89 minutes | Unfinished after 89 minutes |

Memory is the highest sampled RSS. Core ran without its 1 GiB service limit. The whole-service figure is
mostly page cache, which the kernel can reclaim: anonymous memory peaked at 303 and 309 MiB. Behaviour
under the limit was not tested. The last row is #1730. Times are approximate, because other work was
running on the machine.

Explain and preview after a restart, on the full mix. Each ran 24 times in turn, then 32 times with
eight at once:

| Pattern budget | Idle RSS | Explain, median | RSS after explains | RSS after eight at once | Preview, median |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 32 | 65 MiB | 140 ms | 224 MiB | 388 MiB | 43 ms |
| 224 | 65 MiB | 372 ms | 368 MiB | 788 MiB | 43 ms |

## Method

To repeat this on a later build, keep these steps and their order:

1. Use release builds of `picket-core` and `picket-test-edge`, driven through Core's API.
2. Add each list as a manual feed with redirects and client rules dropped, as for a downloaded feed. Leave
   every other setting at its default.
3. Once all feeds are imported, create one block bundle over them in list order. Let it build before any
   profile uses it. Run everything once at the default pattern budget and once at 224 MiB. The generated
   workload used 224 MiB with a 512 MiB edge budget.
4. Start the edge on the default policy, then add the bundle to the default profile.
5. Add one wildcard to the first list, then 50,000 names to the largest plain list.
6. Clear the edge's stored bundles and start it again for the first-load figures. Add another wildcard for
   the replacement figures, then restart it.

- The edge ran in a systemd scope with the service's memory limits and four allocator arenas. Memory
  was sampled every 20 ms on the reference mix and every 100 ms on the generated one.
- Planned peaks come from the edge's whole-object planner, run on the bundles Core had built.
- Per-feed decisions use the reference matcher with a 1 GiB regex budget, so they show parsing and not
  pattern admission. The public suffix list and the probe names are saved with the corpus. Reuse both.
- Each figure is from one run. The three machines agree closely on the generated workload, but this
  is not a statistical comparison.

## Not measured

Left for the final validation, on development machines or hosted runners:

- The same full-scale figures from an unmodified Core, once #1727 is fixed.
- A complete rebuild of the reference mix, two overlapping bundles, a profile and bundle changing
  together, rollback and degraded activation at full scale.
- A temporary exception layer over its own limit.
- Warnings, lookup scopes and historical attribution in Core.
- Cold storage opt-in and opt-out, and drive failure.

Only a Cloud Gateway Fiber can prove these. They were measured later ([results](cloud-gateway-fiber.md)):

- Peak service memory and available gateway memory with normal UniFi services running.
- Memory pressure and DNS p99 on the device during first load and updates.
- Writes to the device's storage during first load and updates.
