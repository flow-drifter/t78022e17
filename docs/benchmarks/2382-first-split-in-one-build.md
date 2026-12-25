# The first split of a bundle in one build

How long does Core take to split a bundle after `hot_max_mib` is set for the first time, when the build that gives the
names their tiers also places them by the dry run's cutoff (#2382)?

**Conclusion.** About 40 % less: 88 s instead of 151 s for 5 million names, and 13.8 s instead of 23.8 s for 1 million.
The hot part is as full as before within 1 %, and within the limit.

## Results

Each was run twice; the two runs differed by at most 1.2 s.

| Names | Limit | | Builds | From the setting to the split | Hot names | Hot part |
|---|---:|---|---:|---:|---:|---:|
| 1 million | 4 MiB | before | 2 | 23.8 s | 533,949 | 3.86 MiB |
| | | now | 1 | 13.8 s | 531,715 | 3.85 MiB |
| 5 million | 17 MiB | before | 2 | 151 s | 2,344,413 | 16.43 MiB |
| | | now | 1 | 88 s | 2,322,606 | 16.28 MiB |

- **The re-rank after it** moved no name in either case. The cutoff comes from a sample of at most 50,000 names, so it
  lies a little higher or lower than a full ranking puts it. A re-rank keeps the number of hot names when the hot part is
  nearly full.
- **Before,** the first of the two builds published the same version again.

## Method

- **Workload:** feeds of 250,000 `||name^` lines, one of them always hot and the others `auto`, all hot and without a
  limit at first. Then one change sets the limit and the tiers. There were no hits and no logged queries, so the dry run
  only had to find its cutoff.
- **"Before"** is the same code with the stored cutoff removed, so it takes the two builds.
- **Build:** optimised (level 2), on one x86-64 machine that was otherwise nearly idle, one after the other, the second time
  in the opposite order. Measured before the last review fixes, which only decide when the cutoff isn't used.
- **Not measured:** 50 million names, and names that take very different amounts of memory.
