# The edge's allocator setting

Why the edge's service sets `MALLOC_MMAP_THRESHOLD_=262144`, for #1752.

**These are results from GitHub's x86-64 and arm64 runners. They are not Cloud Gateway Fiber results.** The
checks that need a gateway are in #1755.

## Decision

- **The edge gives large allocations a mapping of their own,** which goes back to the system when they are
  freed. That is 256 KiB or more, unless the heap already has room for it.
- **Two full-size bundles now fit within 810 MiB with a 600 MiB bundle budget.** The process peaked at 604
  MiB, 116 below `MemoryHigh`. At 640 MiB every update finished too, with 76 MiB left.
- The default budget stays 512 MiB, and the service limits stay as they are.

## The cause

By default glibc raises its mmap threshold, up to 32 MiB, each time a larger mapped block is freed. A name
shard takes about 7 MiB, so after the first shards are replaced, new ones come from the heap. The heap
rarely shrinks, because small allocations that are still in use lie between the freed blocks.

From the second large update on, the process held 90 to 290 MiB that nothing used. Without swap the kernel
can't reclaim that. Above `MemoryHigh` it slows every allocation, so the update stalls, and at `MemoryMax`
it kills the edge.

A fixed threshold turns the raising off. [Decision 0230](../decisions/0230-an-edge-out-of-memory.md) had
rejected it after tests on bundles so small that the effect was 1 to 2 MiB.

## Repeated updates

Two full-size bundles. Each update replaced every name shard in both, up to eight times in one edge process.
`MemoryHigh` 720 MiB, `MemoryMax` 810 MiB, no swap, four arenas. Four processes per setting and budget on
each architecture. Memory in MiB.

| Budget | Threshold | Processes | Finished all 8 updates | Stuck | Killed | Peak of an update | Held after an update |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 600 | glibc's own | 8 | 2 | 3 | 3 | Up to the limit | 533 to 789 |
| 600 | 256 KiB | 8 | **8** | 0 | 0 | 597 to 604 | 510 to 529 |
| 640 | glibc's own | 8 | 1 | 4 | 3 | Up to the limit | 532 to 794 |
| 640 | 256 KiB | 8 | **8** | 0 | 0 | 634 to 644 | 510 to 528 |

- **With the setting, all 128 updates finished,** 64 at each budget, in 13 to 59 s. None was refused or ran
  in the degraded mode. Of the heap, 503 to 518 MiB was in use between updates.
- **"Stuck"** is an update that had not finished after 300 s, or 700 s in two of the seven cases. The other
  updates without the setting took 13 to 189 s, and one took 534 s.
- **"Killed"** is inferred. The edge was gone, and its last sample was 806 or 807 MiB, just below `MemoryMax`.
- **DNS** kept answering with the setting: p99 for a blocked name was 0.2 to 0.5 ms, and no query was lost or
  answered wrongly. The slowest answer took 236 ms, probably while the debugger that reads the heap figures
  held the process. In the runs without that pause it was 10 ms. Without the setting p99 was the same, but 26
  queries in the processes that were not killed got no answer within 2 s.
- **CPU time didn't change.** Eight updates took 91.4 s without the setting and 91.5 and 92.3 s with it on one
  runner, 121.1 against 118.8 and 120.9 s on another, and 98.2 against 93.6 and 93.7 s on arm64.

## One update in a fresh process

This never stalled, in 192 runs. The memory builds up over several updates.

| Budget | Threshold | Runs | Process peak | Held afterwards |
| ---: | --- | ---: | ---: | ---: |
| 600 | glibc's own | 48 | 598 to 609 | 529 to 544 |
| 600 | 256 KiB | 48 | 596 to 598 | 522 to 523 |
| 640 | glibc's own | 48 | 637 to 647 | 534 to 547 |
| 640 | 256 KiB | 48 | 634 to 636 | 522 to 524 |

## Options compared

1. **An environment variable in the service unit.** Chosen. The unit is the only way a released edge is
   started, and every install and update writes it. The unit already sets the number of arenas this way.
2. **`mallopt` when the edge starts.** Needs `unsafe`, which the workspace forbids, or a new dependency.
3. **A limit on what one batch may build, a check of process memory before each step, or a report of a
   stalled update.** Not needed: no update stalled once freed memory went back.

glibc ignores a variable it doesn't know, or any of them in a process started in secure mode, without a word.
So `apps/picket-edge-update/tests/edge_allocator.rs` checks what the unit's settings do, and the package tests
check that the installed, running edge has them.

## Method

- The generated workload of the [edge memory limits](edge-memory-limits.md): 19.75 million names and 5,676
  patterns per bundle, 32 name shards in one layout and 64 in the other. Real lists were not run again. Two
  bundles of them take about 20 to 35 MiB more.
- A real Core and edge. Between updates Core was restarted on a copy of its data with the other layout, so
  part of each update's time is the edge waiting to connect again. The times also include a fixed wait of 4 s.
- Memory is anonymous memory, sampled every 20 ms. "Held" is about 4 s after an update. The heap figures are
  glibc's own, read with a debugger after each update.
- The single updates ran on `main` at `1d42a30d`, the repeated ones at `8426c78f`, both in release builds with
  the variable set for half of the runs. The runners have Ubuntu 24.04. In a Debian 13 container (glibc 2.41,
  as on the gateways) a script that allocates in the same pattern held 119 MiB without the setting and 56
  with it, for 56 in use.
- Not measured: a gateway, and lookups other than one blocked name.
- **Page faults** were not measured either, and should rise. Large buffers that live briefly are mapped anew
  each time, and glibc also returns free space at the end of the heap sooner, from 128 KiB on. The CPU times
  above include this for bundle updates, but not for heavy DNS or log traffic.
  #1755 checks DNS latency on a gateway, idle and during updates.
