# Edge memory limits

Evidence for the edge service's memory limits, and for how large a bundle budget they allow. Part of
#1716.

**These are x86-64 and arm64 results from a development machine and hosted runners. They are not
Cloud Gateway Fiber results.** They follow on from the
[filter capacity baseline](filter-capacity-baseline.md) and use its lists, its generated workload and
its build: `b98c7209` with one Core scratch limit raised. Later parser and compiler changes are not
included.

## Decision

| Edge service on UniFi | Before | Now |
| --- | ---: | ---: |
| `MemoryHigh`, where the kernel starts to reclaim and slow the service | 640 MiB | 720 MiB |
| `MemoryMax`, where it is killed | 768 MiB | 810 MiB (about 850 MB) |

- **The largest bundle budget these limits support is 640 MiB.** The process then peaked at up to
  633 MiB. That leaves about 90 MiB below `MemoryHigh` for DNS caches, lookups and traffic, which
  these runs did not load.
- **512 MiB is enough for one full-size bundle**, also with 5 million more names. A larger budget only
  helps to run two full-size bundles.
- These are ceilings. The default budgets are unchanged.

## Will it fit?

All bundles have a 224 MiB pattern budget. The budget column is the smallest one tested that worked.

| Workload | Bundles at rest | Bundle budget | Highest process memory | Fits 810 MiB? |
| --- | ---: | ---: | ---: | --- |
| The 114-feed mix | 262 to 270 | 384 | 429 | Yes |
| The mix and 5 million more names | 332 | 512 | 515 | Yes |
| Two full-size bundles | 532 | 640 | 633 | Yes, at the largest budget |
| Twice the workload, generated | 616 to 631 | 1,024 | 774 | **No** |

Values are MiB.

- **Two full-size bundles** were refused at 576 MiB, because loading the second would peak at 585 MiB.
  With 640 MiB, a pattern change to both at once also worked.
- **Twice the workload** (51 million names and two sets of patterns, in one bundle) was refused at
  704 MiB: its first load alone would peak at 766 MiB. A pattern change did not complete at 768 MiB and
  did at 1,024 MiB. Budgets in between were not tried. Scaling from the smaller bundles puts the need at
  about 830 MiB. With the same margins as above, that means a service limit of about 1,010 MiB, or
  1.06 GB.

## Why the threshold is 720 MiB

The service's memory includes page cache from the bundle files it writes. The kernel can reclaim that
cache. It cannot reclaim the process's own memory, because swap is off.

Replacing every shard of the generated workload, 512 MiB budget, development machine:

| `MemoryHigh` | Service peak | Process peak | Times the threshold was hit | Time stalled | DNS p99 |
| ---: | ---: | ---: | ---: | ---: | ---: |
| None | 868 | 480 | 0 | 13 ms | 0.5 ms |
| 640 | 640 | 479 | 713 | 2 ms | 0.3 ms |
| 720 | 720 | 480 | 762 | 2 ms | 0.1 ms |
| 760 | 760 | 480 | 629 | 1 ms | 0.4 ms |

- **No threshold below 810 MiB avoids being hit**, because the page cache alone can fill it. In these
  runs that cost a few milliseconds and did not slow DNS.
- **What matters is that the process stays below it.** At 640 MiB, two full-size bundles would reach the
  threshold with memory that cannot be reclaimed. At 720 MiB they do not.
- **90 MiB stays below the hard limit**, so a spike is slowed down before the service is killed.

## Bundle budget and process memory

Highest process memory for the reference mix, over every change tested at that budget:

| Bundle budget | One bundle | With 5 million more names | Two bundles |
| ---: | ---: | ---: | ---: |
| 384 | 429 | | |
| 512 | 524 | 515 | |
| 576 | 510 | 563 | Refused |
| 640 | 511 | 625 | 633 |

- The process went over the budget by up to 45 MiB at 384 MiB, 12 MiB at 512 MiB and not at all at 640 MiB.
- **The allocator keeps memory after a large change.** After every shard was replaced at 512 MiB, the
  process still held about 500 MiB 40 seconds later, with 270 MiB in use. The next update reused it: it
  peaked at 502 MiB, against 524 MiB for the first.
- A smaller budget makes the edge work in more steps. It does not stop the change.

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
- Not tested: the default 32 MiB pattern budget, real DNS traffic, large DNS caches, lookup providers and
  verdict sets. Most cases ran once or twice.
- Still unverified, because only a gateway can show them: memory pressure and DNS latency on the device,
  with UniFi services running.
