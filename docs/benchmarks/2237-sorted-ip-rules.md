# Putting a bundle's IP rules in address order

What does a build read and write to put its IP rules in address order, before and after they go through a sort in
files instead of a table (#2237)? "Before" is `main` at `2cc3d6554`, "after" the fix on top of it.

**Conclusion.** The rules of one feed come in address order, but each feed starts again at the lowest address. So the
table, sorted by address, took them at one place with one feed and all over with many. Now the rules are sorted in runs
of 8 MiB and merged, and what that writes no longer depends on the number of feeds: about 45 MiB for 1.9 million rules,
instead of up to 9 GB. The published versions are the same.

## Results

1.9 million addresses, spread evenly over the feeds. Staging puts the rules in order; the fold reads them back and makes
the address runs.

| feeds | | staging | read | written | work files, at most | fold | read | peak memory |
|---:|---|---:|---:|---:|---:|---:|---:|---:|
| 1 | before | 10.0 s | 26 MiB | 237 MiB | 236 MiB | 9.0 s | 236 MiB | 435 MiB |
| | after | 8.1 s | 26 MiB | 40 MiB | 40 MiB | 7.4 s | 39 MiB | 446 MiB |
| 40 | before | 14.9 s | 2,770 MiB | 2,985 MiB | 237 MiB | 10.7 s | 237 MiB | 447 MiB |
| | after | 10.5 s | 27 MiB | 40 MiB | 40 MiB | 9.0 s | 40 MiB | 449 MiB |
| 200 | before | 23.7 s | 8,966 MiB | 9,073 MiB | 237 MiB | 9.3 s | 236 MiB | 442 MiB |
| | after | 6.9 s | 29 MiB | 45 MiB | 45 MiB | 8.1 s | 44 MiB | 455 MiB |

- **"Read" and "written" are what the process asked the kernel for.** The machine had memory to spare, so most of it stayed
  in the page cache: before, 236 to 273 MiB of the staging's writes went to the disk. Core's service has a 2 GiB limit that
  counts page cache, so more can there.
- **The work file** also stayed until the build ended before. Now each file goes once the fold has read it.
- **Memory** is the peak of the whole process during the fold, test server included. The fold's own part is the runs of the
  shards, which didn't change.
- **The longest step** was 0.37 to 0.65 s before and 0.20 to 0.60 s after.
- **The other phases** read and wrote the same before and after.

## The same versions

The version ids before and after were equal for each of these:

- The three builds above.
- A block and an allow bundle of 40 feeds with 560 rules each: IPv4 and IPv6, ranges that overlap, the same ranges in many
  feeds, exceptions, conditions and `$badfilter` rules. Seven builds each: the first, one after each of four added rules (an
  address and a range over many others, for IPv4 and IPv6), one after a rule was deleted, and one after a feed was removed.
  All of them with the usual steps and with steps of 2,000 rules.

## Method

- **Workload:** feeds in the `plain` format, one address a line, no address twice, each feed's spread over all of IPv4. The
  bundle was built empty first, so that the measured build took all the rules.
- **Build:** the development profile at optimisation level 2, `MALLOC_ARENA_MAX=2`. One process ran core and stepped the
  builds by hand.
- **Machine:** x86-64, shared with other work: compare the bytes, not the times.

## Limits

- One run each. A run under Core's service limit was not measured.
- Longer rules, such as those with conditions, take more bytes.
