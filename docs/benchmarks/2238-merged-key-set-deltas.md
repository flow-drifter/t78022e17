# Small builds of a large bundle

How much does a small build write when a key set's deltas are merged without its base (#2238)?

**Conclusion.** Every ninth small build wrote the whole key set again. With 1 million names that was 8.5 MB
for 200 changed names; now it writes 0.2 to 1.0 MB, as the builds between do. The saving grows with the
bundle. Lookups and walks take as long as before.

| 40 small builds, 1 million names | before | now |
|---|---:|---:|
| Written in all, by the process | 43 MB | 10 MB |
| Written in all, to the device | 44 MB | 11 MB |
| Build that merges the deltas, by the process | 8.5 to 8.7 MB | 0.2 to 1.0 MB |
| Any build, median, by the process | 230 KB | 221 KB |

| with nine files, the most there can be | before | now |
|---|---:|---:|
| Walk over all names | 0.16 to 0.29 s | 0.14 to 0.50 s |
| One name, in random order | 17 to 40 µs | 17 to 32 µs |
| One name, in key order | 3 to 12 µs | 3 to 5 µs |

- **Same versions.** After each of the 40 builds the version id is the same before and now. After every tenth,
  so are all names with part, value, tier and conditions.
- **Files.** The base of 8.3 MB stayed for all 40 builds. The merged delta grew to 47 KB.

## Method

- **Workload:** 500,000 hot names, 500,000 cold ones, and a feed of 2,000 names of which 100 leave and 100 come
  with each build. Some come back later. A few rules on other names change too.
- **Build:** test profile with `opt-level = 2`. One process ran core and the test, x86-64, 16 cores. The two
  versions ran side by side, on a machine with other work, so the times vary.
- "Written" is what the process counted from the request of the build to its end, all of core's files included.

## Limits

- A merged delta near its limit of a quarter of the base wasn't measured. The deltas could reach that size
  before, too.
- 50 million names were not measured.
