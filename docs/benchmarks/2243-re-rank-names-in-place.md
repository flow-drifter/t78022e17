# Re-ranking without a copy of the names

What does a re-rank write when it reads the last version's `auto` names in place instead of copying them into
temporary files (#2243)?

**Conclusion.** About 36 bytes less for each `auto` name at 1 million names, and 53 at 4 million. A re-rank that
moves nothing now writes 14 MiB instead of 48, and 77 MiB instead of 278. The step that copied the names, which
nothing could interrupt, is gone. The versions are the same, name for name.

## Results

Each re-rank follows another one with the same feeds, and moves nothing.

| `auto` names | | written | read | copying step | longest step after it |
|---|---|---:|---:|---:|---:|
| 1 million | before | 48.3 MiB | 166 MiB | 1.5 s | 0.34 s |
| | now | 13.5 MiB | 133 MiB | none | 0.08 s |
| 4 million | before | 278.2 MiB | 753 MiB | 11.1 s | 3.5 s |
| | now | 77.2 MiB | 552 MiB | none | 0.5 s |

- **What is left** is mostly the sorting of the ranks: 11 and 51 MiB.
- **The whole re-rank** of 1 million names took 9.3 s before and 8.4 s now, run side by side. Every `auto` name is
  still compiled again. The 4 million names ran at different times on a busy machine: compare their bytes, not
  their times.
- **Few `auto` names among many hot ones** (8,100 of 808,000) take 1.9 s instead of 1.5 s: both passes over the
  changed names now walk the whole version. Their longest step is 0.06 s.

## Same versions

Old and new code built the same steps from the same state and time. The version id and every name with its part,
value, tier and rank date were the same after each step.

- **1 million names, ten builds:** a first build, the first split, a re-rank that moves nothing, one that relaxes
  and one that tightens, two with a hot feed that shrank or grew, and one with a changed feed, exceptions and 875
  hits on cold names at once, with a plain re-rank after it.
- **4 million names, four builds:** a first build, the first split, and two re-ranks.

## Method

- **Workload:** feeds of 250,000 `||name^` lines, every fifth name below another one, 100,000 names in a hot feed,
  and `hot_max_mib` 8 or 30. About half of the names stay hot.
- **Bytes** are what the process asked the kernel to read and write during the build's steps.
- **Build:** the development profile at optimisation level 2, `MALLOC_ARENA_MAX=2`. "Before" is `main` at
  `1fd7ab025`, "now" the fix on top of it.

## Limits

One run each at 4 million names. 50 million names were not measured.
