# Edge memory limits

Evidence for the edge service's memory limits, and for how large a bundle budget they allow. Part of
#1716.

**These are x86-64 and arm64 results from a development machine and hosted runners. They are not
Cloud Gateway Fiber results.** They follow on from the
[filter capacity baseline](filter-capacity-baseline.md) and use its lists, its generated workload and
its build: `b98c7209` with one Core scratch limit raised. The two-bundle cases and the repeats of single
bundle cases ran on `main` at `cd45e38e`, unmodified.

## Decision

| Edge service on UniFi | Before | Now |
| --- | ---: | ---: |
| `MemoryHigh`, where the kernel starts to reclaim and slow the service | 640 MiB | 720 MiB |
| `MemoryMax`, where it is killed | 768 MiB | 810 MiB (about 850 MB) |

- **512 MiB is a safe bundle budget for one full-size bundle**, also with 5 million more names. The
  process peaked at up to 524 MiB, which leaves almost 200 MiB below `MemoryHigh` for DNS caches,
  lookups and traffic. These runs did not load those.
- **576 MiB allows nothing more for one bundle.** The process peaked at up to 563 MiB. The larger budget
  replaced every shard of the mix in one step instead of two.
- **600 MiB is the budget for two full-size bundles.** Some of their updates stalled in the runs below,
  because the process kept freed memory. The [allocator setting](edge-allocator.md) made since then stops
  that (#1752). The figures below are from before it.
- The default bundle budget is 512 MiB ([final comparison](filter-capacity-final.md)).

## Will it fit?

All bundles have a 224 MiB pattern budget. Values are MiB.

| Workload | Bundles at rest | Bundle budget | Highest process memory | Fits 810 MiB? |
| --- | ---: | ---: | ---: | --- |
| The 114-feed mix | 258 to 270 | 512 | 524 | Yes |
| The mix and 5 million more names | 332 | 512 | 515 | Yes |
| Two full-size bundles | 516 to 532 | 600 | 735, in a run that stalled | Not reliably then. **Yes** with the [allocator setting](edge-allocator.md) and the new shard choice: at most 590 with this mix ([measured together](edge-memory-together.md)) |
| Twice the workload, generated | 616 to 631 | 1,024 | 774 | **No** |

- **The mix** also worked with a 384 MiB budget, with the process at up to 429 MiB.
- **Two full-size bundles** load and run. Replacing the patterns or every shard in both needs a budget
  of 583 to 589 MiB. At 576 MiB both bundles load, with the process at 526 MiB, but those later updates
  are refused. At 600 MiB, one of 8 full replacements stalled, and at 640 MiB 2 of 11. Without service
  limits, ten runs at 600 MiB peaked between 634 and 727 MiB. With the
  [allocator setting](edge-allocator.md), 64 full replacements of two generated bundles at 600 MiB all
  finished, with the process at up to 604 MiB.
- **Twice the workload** (51 million names and two sets of patterns, in one bundle) was refused at 704
  MiB: its first load alone would peak at 766 MiB. A pattern change worked at 1,024 MiB, and no smaller
  budget was shown to work. Scaling from the smaller bundles puts the needed budget at about 830 MiB.
  Adding the two margins gives a planning estimate of about 1,010 MiB, or 1.06 GB. It leaves out memory
  the process keeps beyond the budget, so the real need may be higher. The 774 does not include
  replacing every shard. These runs had no service limits.

The two margins are 90 MiB each: one below `MemoryHigh`, for DNS caches, lookups and traffic, and one
between `MemoryHigh` and `MemoryMax`. That total was not tested.

## Why the threshold is 720 MiB

The service's memory includes page cache from the bundle files it writes. The kernel can reclaim that
cache. It cannot reclaim the process's own memory, because swap is off.

Replacing every shard of the generated workload, 512 MiB budget, development machine:

| `MemoryHigh` | Service peak | Process peak | Times the threshold was hit | Time stalled | DNS p99 |
| ---: | ---: | ---: | ---: | ---: | ---: |
| None | 868 | 480 | 0 | 13 ms | 0.5 ms |
| 640 | 640 | 479 | 713 | 2 ms | 0.3 ms |
| 720 | 720 | 480 | 1,267 and 1,493 | 3 and 5 ms | 0.2 and 0.4 ms |
| 760 | 760 | 480 | 629 | 1 ms | 0.4 ms |

- **No threshold tested avoids being hit**, because the page cache alone can fill it. In these runs that
  cost a few milliseconds, and DNS p99 stayed under 1 ms.
- **What matters is that the process stays below it.** Three updates that passed it did not
  finish within the 110 to 180 seconds allowed, against about 35 seconds for the others. In one, the
  process held 738 MiB with no page cache left, and was stalled two thirds of the time. DNS still
  answered at once. Throttling is the likely cause. The edge may also wait up to 120 seconds for
  readers, so these runs do not show that an update never finishes.
- **90 MiB stays below the hard limit**, so a spike is slowed down before the service is killed.

## Bundle budget and process memory

Highest process memory for the reference mix. The columns cover different changes: every shard replaced
and pattern changes for one bundle, and also a second bundle added for two.

| Bundle budget | One bundle | With 5 million more names | Two bundles |
| ---: | ---: | ---: | ---: |
| 384 | 429 | | |
| 512 | 524 | 515 | |
| 576 | 532 | 563 | Refused |
| 600 | | | 689, and 735 in the 1 of 8 that stalled |
| 640 | 511 | 625 | 733, and 748 in one of the 2 of 11 that stalled |

- **The process can pass the budget**, by up to 45 MiB with one bundle and by more than 90 MiB with two.
  The amount differs between runs, so a single run says little.
- **The process kept memory after a large change**, in the allocator. The
  [allocator setting](edge-allocator.md) has since stopped that. After every shard was
  replaced at 512 MiB, the process still held about 500 MiB 40 seconds later, with 270 MiB in use. The
  next update mostly reused it: it peaked at 502 MiB, against 524 MiB for the first. In three other runs
  the second peak was up to 20 MiB higher than the first.
- A smaller budget makes the edge work in more steps. A change that does not fit in any number of steps
  is refused.

## Hosted runners

The generated workload on hosted runners gave the same results on both architectures. Process peaks in
MiB:

| Change | Bundle budget | x86-64 | arm64 |
| --- | ---: | ---: | ---: |
| First load | 512 | 262 | 262 |
| Every shard replaced | 384 | 382 | 381 |
| Every shard replaced | 512 | 479 | 479 |
| Second bundle added | 640 | 521 | 518 |
| Pattern change with both bundles | 640 | 587 | 612 |

No run was killed or reached the hard limit. At `MemoryHigh` 720 MiB, the longest total stall in one case
was 9 ms.

## Core

Core's limit rises from 1 GiB to 2 GiB. In the
[baseline](filter-capacity-baseline.md#core), eight explain requests at a time on a bundle with a 224 MiB
pattern budget took it to 788 MiB. No run here tested Core under either limit.

## Method

- Each case ran in a systemd scope with the limits above, no swap and four allocator arenas. Process
  memory is anonymous memory, sampled every 20 ms. DNS was one blocked name asked about every 10 ms.
- Core built two layouts of the bundle, with 32 and 64 name shards, and a second bundle from the same
  lists. The edge started on the first layout and moved to the second. For the threshold table, the first
  layout's files were written inside the service, so their page cache counts against it.
- The 5 million names are generated and are in none of the lists.
- Not tested: real DNS traffic, large DNS caches, lookup providers and
  verdict sets. The two-bundle and single-bundle shard replacements were repeated 3 to 11 times on
  `cd45e38e`. Other cases ran once or twice.
- Memory pressure and DNS latency on a gateway with UniFi services running. They were measured later
  ([results](cloud-gateway-fiber.md)).
