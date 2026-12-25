# Ranking a large bundle's names

What does ranking the names of a bundle with `hot_max_mib` read and write, before and after its order comes
from a sort in files instead of a table (#2209)? "Before" is `main` at `4ef0b5e05`, "after" the fix on top of it.

**Conclusion.** Before, each name was inserted at a random place of a table sorted by rank, a page read and a page
written for almost every name once the table passed its 8 MiB cache. Now the ranks are sorted in runs of 8 MiB and
merged. What that writes grows with the size of the ranks: 16 to 18 bytes a name, instead of 676 at 6 million
names and 1,744 at 10 million. As many names stay hot as before.

## Results

The ranking alone. The other phases of these builds read and wrote the same before and after, within 1 MiB.

| names | | time | read | written | longest step |
|---|---|---:|---:|---:|---:|
| 6 million | before | 14.0 s | 3,386 MiB | 3,868 MiB | 0.18 s |
| | after | 9.7 s | 137 MiB | 92 MiB | 0.12 s |
| 10 million | before | 36 s | 15,787 MiB | 16,631 MiB | 0.46 s |
| | after | 19 s | 253 MiB | 176 MiB | 0.20 s |

The whole re-rank that first splits the names:

| names | | time | read | written | peak memory |
|---|---|---:|---:|---:|---:|
| 6 million | before | 123 s | 6,256 MiB | 5,033 MiB | 292 MiB |
| | after | 116 s | 3,007 MiB | 1,257 MiB | 291 MiB |
| 10 million | before | 329 s | 21,975 MiB | 18,790 MiB | 309 MiB |
| | after | 254 s | 6,441 MiB | 2,335 MiB | 327 MiB |

- **"Read" and "written" are what the process asked the kernel for.** The machine had memory to spare, so most of it
  stayed in the page cache: before, 537 and 895 MiB of the ranking's writes went to the disk. Core's service has a
  2 GiB limit that counts page cache, so more can there.
- **Memory** is the peak of the whole process, which includes the test server.
- **Addresses had the same problem with many feeds** (#2237, `2237-sorted-ip-rules.md`). 1.9 million IP rules in one feed,
  in a table sorted by address, wrote only 232 MiB, because a feed's rules are read in address order.
- **The full build after a change to `auto`** takes 2.2 to 2.3 times as long as the bundle's first build, at both
  sizes. Its reads and writes are spread over its phases, and none wrote a page per name.

## Method

- **Workload:** 12 or 20 feeds of 500,000 `||name^` lines, no name twice; `hot_max_mib` 30 or 50. A fresh build with
  every feed hot, a full build after the change to `auto`, and the re-rank that splits the names.
- **Build:** the development profile at optimisation level 2, `MALLOC_ARENA_MAX=2`. One process ran core and
  stepped the builds by hand.
- **Machine:** x86-64, 16 cores. The 6 million names ran alone. The 10 million ran beside other work, on four cores
  each: compare their bytes, not their times.

## Limits

- One run each. Ranking the same 6 million names a second time read and wrote the same amounts.
- 50 million names and a run under Core's service limit were not measured.
