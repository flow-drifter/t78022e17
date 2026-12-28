# Re-ranking a large bundle

When does a bundle with `hot_max_mib` rank all its keys again, and what does that cost with 5 million
names (#2021, #2053, #2067, #2097)? "Before" is `main` at `743b35c91` (measured on the same tiering code
before its last rebase and review fixes), where a re-rank filled the whole limit. "Now" fills 95 % of it
when the names don't all fit.

**Conclusion.** A re-rank takes one to two and a half minutes. Before, a full bundle needed one after
each small update: 1.4 s for 1,000 new names, then 135 s. Now such an update takes 1 s and no re-rank.
At a limit of 35 MiB the free 5 % hold about 122,000 new names. A changed limit still takes one full
build of about 2 minutes, and a changed tier a full build and a re-rank.

## Results

| step | builds | before | now |
|---|---|---:|---:|
| Fresh build, every key hot | fresh | 82 s | 49 s |
| First split, limit 35 MiB | full, then re-rank | 147 s, 244 s | 96 s, 142 s |
| 1,000 names added to the full bundle | incremental | 1.4 s | 1.0, 0.9, 1.1 s |
| | re-rank after it | 135 s | none |
| 200,000 names added to it | incremental, then re-rank | not measured | 8 s, 113 s |
| Limit raised to 47 MiB | full, ranked first | 150 s | 111 s |
| One feed from `auto` to `cold`, its keys cold already | full, then re-rank | 75 s, 85 s | 78 s, 78 s |
| Limit back to 35 MiB and the feed back to `auto` | full, ranked first, then re-rank | 121 s, 88 s | 110 s, 87 s |

The process peaked at 1,093 MiB before and 883 MiB now, 728 MiB of it in the first split. That includes
the test harness, which keeps the feeds' texts.

**These peaks overstate Core.** The harness ran without `MALLOC_ARENA_MAX=2`, which the service units and the
Docker image set at the time and Core set itself when it was missing. A later check on `main` at `3e8f7492c` shows how much
that matters. It is another workload, a first build with its split and re-rank, so don't compare it with the
figures above. Its peaks include the test server and the feeds' texts too:

| names | without the setting | with it |
|---|---:|---:|
| 5 million | 703 MiB | 394 MiB |
| 10 million | not measured | 616 MiB |
| 20 million | not measured | 920 MiB |

## Method

- **Workload:** 10 feeds of 500,000 `||name^` lines, no name twice, all `auto`.
- **Build:** release profile without LTO, 16 codegen units. One process ran core and the test that
  changed the settings and feeds. The times are those core logs for each build.
- **Machine:** six cores. Other work ran beside it, much more in the "before" run.

## Limits

- Only the small update ran more than once. The two columns differ mostly by the other work on the
  machine: compare which builds ran, not their times.
- Names listed by several feeds, and feeds with exceptions or conditions, were not measured.
