# Builds after a changed bundle definition

Why did the build after a changed tier, `hot_max_mib` or `max_shard_keys` take two to three times as long as
the bundle's first build (#2219), and what fixes it?

**Conclusion.** Such a build compiles every key again, and it wrote each of them to temporary files several
times. Now it reads the last version's keys where they are, keeps its results in one temporary file, and
writes the new key set once. With 4 million names it takes 26.5 s, where a first build takes 23.1 s. Before,
it took 39 to 43 s and a first build 20 to 22 s. 50 million names were not measured with the fix.

## Results

4 million names, 3.6 million of them different.

| build | before | now |
|---|---:|---:|
| First | 21.8, 20.1 s | 23.1 s |
| Every feed from `hot` to `auto`, with a `hot_max_mib` | 43.0, 39.3 s | 26.5 s |
| `max_shard_keys` from 1,000,000 to 200,000 | 37.8, 36.0 s | 27.8 s |
| Every key compared, nothing changed | 34.7, 26.1 s | 20.9 s |

Where the time goes after the change from `hot` to `auto`:

| phase | first build | before | now |
|---|---:|---:|---:|
| Collect the keys | 7.1 s | 11.6 s | 6.7 s |
| Compile them and store the results | 9.8 s | 25.2 s | 15.5 s |
| Write the shards | 4.3 s | none change | none change |
| Commit | 0.1 s | 5.3 s | 3.6 s |

On a much busier machine, with 2 million names, the first build took 32.0 s before and 30.5 s now, and the one
after the change from `hot` to `auto` 60.9 s before and 38.6 s now.

- **Same output.** The version ids after all five steps, and every key with its part, value and tier, are the
  same before and now.
- **Collecting** copied every key of the last version into the temporary files, in a single step of 4.4 s that
  no other job could interrupt. The longest step is now 0.9 s.
- **Storing the results** made a new file of every 2 MiB, synced it, and merged the files over and over: about
  400 files in this build. Results come in key order, so they now go to one file.
- **The commit** wrote the results as an update file and merged that into a new base at once. When at least
  half of the keys change, it now writes the base alone.
- **What remains** is reading the last version's entry of each key and storing a result for it. A first build
  does neither, but it writes every shard.
- **Memory.** The process peaked at 144 MiB of its own memory before and 135 MiB now, with the test harness.

## Method

- **Workload:** 12 feeds of 333,333 `||name^` lines, a tenth of them names of another feed, under four kinds of
  parent names.
- **Build:** test profile with `opt-level = 2`, the same for both. One process ran core and the test, with
  `MALLOC_ARENA_MAX=2`. The times are those of the build's steps. The phase tables are from the first run.
- **Machine:** x86-64, 16 cores, with a varying amount of other work beside it.

## Limits

- "Now" ran once with 4 million names, "before" twice.
- The re-rank after such a build is not part of these times. It took about as long again.
- Rules with conditions, patterns and IP rules were not in the workload.
