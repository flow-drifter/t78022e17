# Bundle builds when the key filters don't fit in memory

Why did a bundle build never finish past about 54 million stored names (#2157), and what fixes it?

**Conclusion.** The key filters of all feed segments share 64 MiB. Past that, each lookup dropped one
filter to load another. Now a filter that doesn't fit is left out and its segment is searched through
the block index. The CPU time per key no longer jumps at the limit, which stays at 64 MiB.

Generated lists: 12 feeds, about a tenth of their lines repeating a name of another feed, with 4,300
patterns, exceptions, `$badfilter`, rules with conditions and IP rules. x86-64, shared with other heavy jobs, so compare CPU
time rather than time. Core ran with `MemoryMax=2G` and `MALLOC_ARENA_MAX=2`; memory is the highest
anonymous memory in samples 20 ms apart. "Read" is what the process asked the kernel for, mostly from
the page cache.

## Builds

| build | Core | time | CPU | memory | read |
|---|---|---:|---:|---:|---:|
| First, 20 million names (22.6 million keys) | `main` | 401 s | 378 s | 193 MiB | 2.6 GB |
| | fix | 494 s | 396 s | 199 MiB | 2.6 GB |
| First, 50 million names (58.6 million keys) | `main` | not done in 90 min | | | 12 TB |
| | fix | 1,616 s | 1,095 s | 239 MiB | 7.7 GB |
| | `main` with a limit of 512 MiB, without the exceptions and IP rules | 1,007 s | | 262 MiB | 7.3 GB |

- **Same output.** The first builds of 1 and 20 million names gave the same bundle files as `main`, except
  the head, which holds the issue time. 263 explained names and addresses matched too. So did 1 million
  names with the limit cut to 300 KB: a first build, a change of the rules and a full replacement. After the
  change of the rules only the update files differed, by a few bytes, as between two runs of `main`.
- **CPU per key.** 17 µs at 20 million names, where every filter fits, and 19 µs at 50 million, where
  they don't.
- **Full replacement of 20 million names.** On `main` it was not done after 90 minutes. With the fix it
  is still being measured: the bundle is built again after each feed, and the builds for the first 6 of
  12 feeds took 4.5 to 6.5 minutes each, with a peak of 311 MiB so far.

## Lookups that are not in order

A lookup that doesn't go on from the last one searches a block in every segment without a filter, about
70 µs each. Explain requests on the bundle of 1 million names:

| limit | Core | median | read per request |
|---|---|---:|---:|
| 64 MiB, all filters fit | `main` | 148 ms | 0.2 MB |
| | fix | 153 ms | 0.2 MB |
| 300 KB, few fit | `main` | 514 ms | 2,300 MB |
| | fix | 365 ms | 0.5 MB |

On the bundle of 50 million names, with the limit at 64 MiB, the median was 155 ms with the fix.

Single keys in random order over 100 segments of 100,000 names, a new reader for each key, medians for
keys that are not there:

| filters that fit | `main` | fix |
|---|---:|---:|
| all | 0.07 ms | 0.08 ms |
| about half | 2.7 ms, 12 MiB read | 3.6 ms, 208 KiB read |
| none | not measured | 7.0 ms, 439 KiB read |

`main` is faster in the second row because these filters are only 128 KiB each; a large list's filter
takes up to 16 MiB.

The lookup figures and those at 1 million names were measured before a smaller filter could take the
place of a larger one. The 20 and 50 million names were built with the final version.

## Not covered

With more than 1,024 sections in segments without a filter, blocks are read again for nearly every key
(#2205). That takes more than 500 feeds and far more names than the limit holds filters for.
