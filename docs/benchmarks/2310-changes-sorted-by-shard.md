# Rebuilding many shards at once

How much does a build save when its changes are sorted by shard once, not read again for each new base (#2310)?

**Conclusion.** Writing the bases took 26 s of CPU in a full replacement of 5 million names that rebuilt 14
shards, and takes 2.4 s now. The saving grows with changes times rebuilt shards. In the re-rank after a
first hot/cold split of 1 million names, with 67 rebuilt shards, 28 % of the CPU time went into reading the
changes again (profile). That phase now takes 2.4 s of CPU instead of 15.4 s.

## Results

CPU time. "Planning" sorts the keys by shard, so it now does the part that is left of the work.

| build | rebuilt shards | bases before | bases now | planning before | planning now | whole build before | whole build now |
|---|---:|---:|---:|---:|---:|---:|---:|
| Full replacement, 5 million | 14 | 26.1 s | 2.4 s | 1.4 s | 2.9 s | 147 s | 129 s |
| Re-rank after the first split, 1 million | 67 | 15.4 s | 2.4 s | 1.7 s | 1.3 s | 35.3 s | 14.1 s |
| `hot_max_mib` doubled | 50 | 4.9 s | 0.8 s | 0.9 s | 1.0 s | 20.2 s | 18.4 s |
| `hot_max_mib` halved | 59 | 6.3 s | 1.0 s | 1.4 s | 1.5 s | 21.5 s | 19.0 s |
| Smaller `max_shard_keys`, no name changed | 77 | 0.7 s | 0.8 s | 0.8 s | 1.4 s | 11.1 s | 14.3 s |
| Larger `max_shard_keys`, no name changed | 28 | 0.5 s | 0.5 s | 1.3 s | 1.4 s | 13.0 s | 14.0 s |
| A feed lost nearly all its names | 7 | 0.4 s | 0.1 s | 0.4 s | 0.3 s | 3.6 s | 2.7 s |
| First build, 1 million, not affected | 44 | 1.8 s | 1.7 s | | | 9.5 s | 8.2 s |

- **Same output.** Old and new code gave the same version ids, and the same names with part, value and tier,
  after each step: a first build, a full replacement (also the one of 5 million names), a first hot/cold split
  with its re-ranks, a doubled and a halved `hot_max_mib`, shards split and merged, four small updates and a feed
  that lost nearly all its names.
- **Memory.** The process peaked at 296 MiB before and 278 MiB now in the replacement of 5 million names, with
  the test harness.
- **Small updates** write no base and take as long as before, 0.3 to 0.4 s.

## Method

- **Workload:** 8 feeds, a tenth of the lines names of another feed, one feed with rewrites and conditions.
  `max_shard_keys` 25,000 with 1 million names and 400,000 with 5 million. The last one has shards large enough
  that a replacement passes the 524,288 changes a shard's update can hold, and writes bases.
- **Build:** test profile with `opt-level = 2`, `MALLOC_ARENA_MAX=2`, x86-64, 16 cores. The replacement of
  5 million names ran side by side with old and new code. The others ran one after the other while other work
  used the machine, so CPU times of the same work differ by up to a third between the runs.

## Limits

- Each build ran once.
- The disk space for the sorted keys was not measured. The files held the old version's names of the rebuilt
  shards before, and hold the new version's now: more when a list grows a lot, less when it shrinks.
- When more than 32 old shards for each new one merge into at least two, the changes are read a few times more
  than before: once per 32 old shards, as the old version's keys were already. That takes a `max_shard_keys`
  raised more than 32-fold, or a bundle that loses nearly all its names. It was not measured.
