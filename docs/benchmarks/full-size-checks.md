# Rollback, warnings, lookup scopes and attribution at full size

Checks that #1716 left open, for #1756, with a bundle of 19.75 million generated names and 5,676 patterns.

**These are results from GitHub's x86-64 and arm64 runners, not from a Cloud Gateway Fiber,** except the one
restart time that names it. The checks that needed a gateway have [results of their own](cloud-gateway-fiber.md).

## Findings

- **A failed update puts the previous version back within the service limits.** No answer was wrong in 24 runs.
- **With one bundle of this size there is nothing to undo.** It takes 249 MiB, so at the default 512 MiB budget
  the edge replaces every shard in one step, and the new version goes live only once all of it is ready. A
  slightly larger bundle needs two steps, as the real lists did in the [earlier runs](edge-memory-limits.md).
- **A file that Core had lost and got back did not bring the edge on** at the commits measured here. It needed a
  restart or another change. #1853 has fixed that since: the edge looks for the file every 5 minutes.
- **Core stays far below its 2 GiB limit** with the warning checks, lookup scopes, attribution and explain: at
  most 439 MiB of its own memory, and 987 MiB with page cache.
- **Warning checks added 10% to a full rebuild,** and 14% with wildcards in the reference bundle. #1840 has since
  rewritten them.
- **A shared cache of compiled regexes is not worth building now.** An explain request takes 35 ms, and 160 with
  eight at a time. Core stays at about 200 MiB.

## A replacement that fails part way

Every name shard is replaced, with one file at fault: the last shard's file is missing from Core, or damaged, or
the edge is killed while it builds. `MemoryHigh` 720 MiB, `MemoryMax` 810 MiB, no swap. Two runs per row on each
architecture.

| Bundles, budget | Fault | Previous version back or still running after | Highest process memory | New version live |
| --- | --- | ---: | ---: | --- |
| One, 512 MiB | Missing | 14 to 18 s, never left it | 479 MiB | After a restart of the edge, in 14 to 17 s |
| One, 512 MiB | Damaged | 14 to 17 s, never left it | 480 MiB | By itself, 3 to 62 s after the repair |
| One, 512 MiB | Killed | 5 to 6 s after the kill | 314 MiB | By itself after 315 to 318 s |
| Two, 600 MiB | Missing | 43 to 50 s | 600 MiB | After a restart of the edge, in 35 to 40 s |
| Two, 600 MiB | Damaged | 43 to 50 s | 602 MiB | By itself, 8 to 32 s after the repair |
| Two, 600 MiB | Killed | 11 to 13 s after the kill | 579 MiB | By itself after 336 to 341 s |

- **Two bundles are a real rollback.** Parts of both were live when the last shard failed. Undoing them took 9 to
  11 s and always succeeded. The times in the table include the edge's start and the steps before the failure.
- **Limits.** No run reached `MemoryMax` or was killed for memory. With two bundles the service filled up to
  `MemoryHigh` in every run, because page cache counts too, and the kernel then reclaimed that cache. The longest
  total stall in a run was 69 ms.
- **Answers.** Nine listed names were asked for in turn, one from each list. All 443,906 answers after a name's
  first block were right. Without a restart none was lost, and p99 was 0.2 to 0.6 ms.
- **A restart interrupts DNS** while the edge loads its bundles from disk: 4 to 5 s with one full-size bundle and
  10 to 12 s with two on these runners, by when the edge reported its bundles loaded. A Cloud Gateway Fiber took
  14 to 16 s with one. Both are from before #2044, see [below](#a-restart).
- **"After a restart of the edge"** is how these commits behaved, before #1853.
- **A damaged file costs CPU time.** The edge tries again after 1 s, then doubles the wait up to 5 minutes, and
  each try builds everything again. In the first 90 s that took 29 to 39 s of CPU time with one bundle and
  104 to 114 s with two.
- **After a kill** the edge waits five minutes before it tries again, as
  [decision 0230](../decisions/0230-an-edge-out-of-memory.md) says. It was killed while building, before
  anything new was live.

## A restart

On a Cloud Gateway Fiber, `systemctl restart picket-edge` with one bundle of 19.75 million names stopped DNS for
14 to 16 s (ten restarts, median 14.2 s, at `0b1687d1`). The name shards loaded one after the other, about 13 s of
CPU time on one core. Since #2044 the edge loads up to three at a time while no config runs yet, and leaves one core
free.

Time from the start of the process to the first right answer, on GitHub's arm64 runners, median and range:

| Bundles, budget | Cores | One at a time | Up to three |
| --- | ---: | ---: | ---: |
| One, 512 MiB | 4 | 4.06 s (4.06 to 4.08) | 1.51 s (1.49 to 1.53) |
| Two, 600 MiB | 4 | 8.11 s (8.09 to 8.41) | 2.94 s (2.93 to 3.02) |
| One, 512 MiB | 3 | 3.39 s | 1.78 s |
| One, 512 MiB | 2 | 3.39 s (3.38 to 3.39) | 3.41 s (3.41 to 3.78) |
| One, 512 MiB | 1 | 3.39 s | 3.40 s |

- **Compare within a row only.** The runs with four cores got runners with a Neoverse-N2 and the ones with fewer a
  faster Neoverse-V3, where the same load took 3.4 s of CPU time instead of 4.05. That is why one at a time is
  faster with three cores than with four.
- **Memory:** the highest process memory went from 225 to 226 MiB with one bundle and from 447 to 448 MiB with two.
  A shard needs at most 1 MiB while it loads beyond what it keeps. No run reached `MemoryHigh`.
- **CPU time** is the same before and after: 4.05 s with one bundle and 8.1 s with two, on four cores.
  Bundles still load one after the other.
- **With one or two cores** the shards load one at a time as before.
- **On a gateway** it was measured later: about 2 s ([results](cloud-gateway-fiber-packed.md#restart-and-memory)).
- **How:** the edge ran as its own process with its service's environment and memory limits, and was asked for a
  listed name without pause, so the times are within about 20 ms. Both builds took turns, eight restarts each with
  four cores and three each with fewer. The bundles had 19.8 million generated names each in 32 shards. The build
  before was `cc950bb6`.

## A change of patterns that fails part way

The same faults in a change that adds one wildcard to each bundle and touches nothing else. This ran on the code
that matches text and wildcard rules without automata (#1829), where the patterns take 1.7 MiB per bundle and
their file 0.5 MiB. One bundle takes 196 MiB and both 392. One run per row on each architecture, two for one
bundle.

| Bundles, budget | Fault | What was live when it failed | Highest process memory | New version live |
| --- | --- | --- | ---: | --- |
| Two, 399 MiB | Missing | The first bundle's new patterns | 402 MiB | After a restart of the edge, in 9 s |
| Two, 399 MiB | Damaged | The first bundle's new patterns | 407 MiB | By itself, 38 s after the repair |
| Two, 399 MiB | Killed | The first bundle's new patterns | 403 MiB | By itself after 309 s |
| Two, 600 MiB | Damaged | Nothing, both change in one step | 407 MiB | By itself, 37 to 38 s after the repair |
| One, 512 MiB | Missing | Nothing, it is one step | 204 MiB | After a restart of the edge, in 5 to 6 s |
| One, 512 MiB | Damaged | Nothing, it is one step | 205 MiB | By itself, 37 to 38 s after the repair |

- **399 MiB is chosen to force two steps,** with room for one bundle's new patterns and not for both. At 600 MiB a
  change of patterns is one step.
- **The undo took 15 to 23 ms,** because the previous patterns were still in memory or on disk. All seven undos in
  each damaged run succeeded.
- **No answer was wrong:** all 218,198 after a name's first block were right.
- **After the kill** the edge was back on the old patterns of both bundles, although one bundle's new ones had
  been live. With one bundle the kill came too late: the change is live within a second of the edge being up.
- **Bundles with the same patterns share one stored file,** and Core writes it again when it builds the next of
  them. In four early runs the edge took the new version, most likely because Core had put the missing or damaged
  file back that way first. A separate test removed such a file, and Core wrote it again three times out of
  three. It replaces a damaged one in the same way (`write_file` in `apps/picket-core/src/blobs.rs`), which was
  not tested. Those runs are left out. The one-bundle runs above waited for both builds, and the edge refused
  every file at fault.

## Core's warning checks

**#1840 has replaced this code since.** Core now looks the names up on disk instead of holding them in memory, and
there is no longer a limit of 2 million. [Its own report](1840-overlap-check-names.md) has the new figures, also
against a full-size block bundle. These are from before it.

A reference bundle of 1,002,000 names, 2,000 of them in the block bundle, and an allow bundle of 100,200 names
with 200 of them. x86-64. Each full rebuild changes the layout, so that every name is written again.

| | Time | CPU time | Core's highest memory |
| --- | ---: | ---: | ---: |
| Full rebuild without checks, twice | 287 and 282 s | 288 and 285 s | 176 and 208 MiB |
| First check when the checks are switched on | 12 s | 12 s | 353 MiB |
| Full rebuild with checks, twice | 315 and 309 s | 320 and 315 s | 392 and 378 MiB |

With 20 wildcards more in the reference bundle, on another runner:

| | Time | CPU time | Core's highest memory |
| --- | ---: | ---: | ---: |
| Full rebuild without checks, twice | 311 and 310 s | 319 and 318 s | 169 and 195 MiB |
| First check when the checks are switched on | 80 s | 82 s | 341 MiB |
| Full rebuild with checks, twice | 352 and 352 s | 362 and 363 s | 362 and 439 MiB |

- **All 2,000 and 200 expected warnings were raised,** in both setups.
- **The checks add 28 s to a rebuild,** and 42 s with wildcards. A wildcard is compared with every name of the
  block bundle, which is why the first check takes 80 s instead of 12.
- **Core's memory rose by 116 and 134 MiB** during the first check and stayed there. The memory before a rebuild
  is part of its peak, so the rows are not separate costs.

## Lookup scopes

1,000 names that no list holds, against an after-answer provider limited to the full bundle. Core has to match
each name with the bundle before it can skip the call. Two runs per architecture.

| | Core's CPU time per name | Core's highest memory |
| --- | ---: | ---: |
| No provider | 0.2 to 0.3 ms | 25 to 26 MiB |
| Provider limited to the full bundle | 2.3 to 2.4 ms, arm64 3.7 to 3.9 | 121 to 128 MiB |

All 1,000 names were found to be out of scope in every run. A lookup job took 4 to 5 ms on average,
on arm64 6 to 8. Core kept up with about 90 names a second: it was done about a second later than without a
provider.

## Historical attribution

3,000 blocked names, logged while the edge ran an earlier version of the bundle that Core had since replaced, and
3,000 more at the current version. Two runs per architecture.

| | Core's CPU time per record | Core's highest memory | Done |
| --- | ---: | ---: | --- |
| Earlier version | 0.5 ms, arm64 1.0 to 1.5 | 105 to 106 MiB | 3 to 4 s after Core started |
| Current version | 0.8 ms, arm64 1.7 | 115 to 118 MiB | 0.5 to 1 s after the last query |

Core's own check agreed with the edge on all 24,004 records.

## Regexes compiled again for every request

Explain and preview build their matcher anew for each request, so nothing compiled is kept. Compared here: the full
bundle, and the same without its pattern list. On the code of #1829, x86-64, 40 requests per row. arm64 took the
same within 10 ms at the median.

| Request | Full bundle, median | Without the patterns | Core's highest memory |
| --- | ---: | ---: | ---: |
| Explain, new names | 34 ms | 7 ms | 169 MiB |
| Explain, the same name 40 times | 35 ms | 7 ms | 169 MiB |
| Explain, eight at a time | 160 ms | 25 ms | 202 MiB |
| Preview, new names | 26 ms | 8 ms | 201 MiB |
| Preview, eight at a time | 128 ms | 30 ms | 201 MiB |

- **The same name costs as much as a new one,** which confirms that nothing is kept.
- **Patterns cost about 27 ms of an explain request, and 135 ms with eight at a time.** That includes reading the
  rules, which a cache of compiled regexes would not save, so a cache can save less than that.
- **Before,** #1716 measured about 340 ms, and 640 to 670 MiB with eight at a time. That was with the real 114
  lists on another machine, and before wildcards stopped needing automata (#1829).
- **Why no cache:** these are requests of a person in the UI, rarely eight at once, and memory is no longer a
  concern. Reconsider it if explain or preview get called in bulk.
- **Lookup scopes** keep one matcher per bundle version, so they don't compile again for each name.

## Method

- The rollback of shards, the warnings, the lookup scopes and the attribution ran on `main` at `18f77e9e`. The
  changes of patterns and the regexes ran on `ba504735`, #1829 before its merge as `fdfdbc58`. The merged code
  differs from it by two refactors of the parser, #1845 (feed export and import), #1853 (the edge's retry after a
  lost file), and changes to the UI, the UniFi guard and documents.
- Release builds. The edge had its service's environment and limits, Core its 2 GiB limit and two arenas.
- **Faults came from outside:** a file of Core's store was moved away or had one byte changed, or the edge got
  `SIGKILL`. The file was put back after 90 s.
- Memory is anonymous memory, sampled every 20 ms. Page cache comes on top and can be reclaimed.
- A bundle takes 249 MiB on the edge at `18f77e9e`, 33 of them patterns, and 196 MiB at `ba504735`. The
  generated names are in none of the lists.
- Not measured: real lists, several faults at once, a full disk, and the warning checks after #1840 at this
  size.
