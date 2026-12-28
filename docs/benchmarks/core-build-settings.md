# Core build settings

How `picket-core` is built, how its allocator is set, and why (#2712). Measured on 27 and 28 December 2026
at `3b37404c3` with these changes, on GitHub's 4-CPU runners unless a table says otherwise.

**Conclusion.** Three settings bring 5% or more and are in:

| setting | brings | costs | for users |
|---|---|---|---|
| a profile of Core under load (PGO) | 15 to 29% less CPU in imports; 15 to 19 MiB less memory at rest | 24 to 29 minutes in release, weekly and hand-started package builds; up to 26 MiB more at the peak of an update | faster imports |
| four allocator arenas, 1 MiB threshold | 16 to 23% lower peaks; on arm64 also 4 to 5% less CPU | nothing | less memory in use after an update |
| zlib-rs instead of miniz_oxide | 9 to 10% less CPU in imports | nothing | faster imports; other compressed bytes, so other bundle ids |

## The profile

`scripts/check-packages.sh` builds Core with `PICKET_PACKAGES_PGO=1`, puts it under load and builds it again
with the profile. The training imports and replaces lists of every format, answers the API, takes
logs from an edge and makes a backup. The profile is made in the run that uses it and never stored; the build
fails if the two don't match.

Three lists with 5 million names in all, imported and then replaced twice; each build ran twice:

| machine | build | CPU | time | peak memory |
|---|---|---:|---:|---:|
| arm64 (Neoverse N2) | without | 796, 797 s | 628, 628 s | 192, 189 MiB |
| | with | 680, 680 s | 551, 551 s | 206, 190 MiB |
| x86-64 (EPYC 7763) | without | 1013, 992 s | 791, 779 s | 191, 192 MiB |
| | with | 855, 847 s | 685, 681 s | 203, 205 MiB |

The stripped file shrinks from 66.0 to 57.9 MB on arm64 and from 76.6 to 65.7 MB on x86-64.

### Work that a narrower training slowed down

An earlier trial with a narrower training made some work slower: MISP lists by up to 25%, backups by up to 18% and
Suricata lists by up to 8%. So the training now has all of these in it. CPU for checking a generated list
(`check-feed`) and for a backup, medians of five, against the build without a profile. The lists hold other names
than the training's, but have the same form:

| work | arm64: profile | with zlib-rs too | x86-64: profile | with zlib-rs too |
|---|---:|---:|---:|---:|
| hosts list | -18% | -15% | -14% | -19% |
| Suricata list | -21% | -19% | -18% | -17% |
| MISP list | -37% | -35% | -41% | -40% |
| backup | -5% | -8% | +3% | -3% |

## The allocator

glibc's own defaults keep freed heap, so `MALLOC_ARENA_MAX=2` was set before. Now it is 4, with
`MALLOC_MMAP_THRESHOLD_=1048576`: blocks of 1 MiB and more go back to the system when freed. Set in the units and
the Docker image, and by Core itself when started without them. 5 million names, five steps, two runs each:

| machine | CPUs | CPU, before | after | peak, before | after |
|---|---:|---:|---:|---:|---:|
| arm64 | 2 | 1381, 1382 s | 1326, 1333 s | 232, 249 MiB | 190, 187 MiB |
| arm64 | 4 | 1416, 1470 s | 1380, 1362 s | 227, 222 MiB | 188, 189 MiB |
| x86-64 | 2 | 1919, 1852 s | 1943, 1911 s | 229, 219 MiB | 189, 188 MiB |
| x86-64 | 4 | 1875, 1883 s | 1815, 1841 s | 240, 249 MiB | 187, 190 MiB |

On x86-64 the CPU doesn't clearly change.

## zlib-rs

Both builds have a profile and the new allocator settings. The same work as for the profile:

| machine | build | CPU | time | peak memory |
|---|---|---:|---:|---:|
| arm64 (Neoverse V3) | miniz_oxide | 445, 445 s | 405, 405 s | 164, 168 MiB |
| | zlib-rs | 399, 401 s | 374, 374 s | 155, 155 MiB |
| x86-64 (EPYC 9V74) | miniz_oxide | 658, 645 s | 553, 545 s | 164, 165 MiB |
| | zlib-rs | 598, 583 s | 506, 496 s | 154, 162 MiB |

The edge gains nothing from zlib-rs and keeps miniz_oxide. Each reads what the other wrote, which a test checks.
zlib-rs writes the same bytes on every processor, but not those miniz_oxide wrote. A bundle's id covers its
compressed bytes, so the ids differ from those of older builds.

## 114 lists

The 114 example blocklists, 20.2 million names, x86-64, on a 16-core machine that did other work too, which shows in
the second round. miniz_oxide throughout; each build ran once a round:

| build | import, CPU | peak | update, CPU | peak |
|---|---:|---:|---:|---:|
| before | 449, 531 s | 196, 200 MiB | 25, 25 s | 223, 217 MiB |
| profile | 320, 381 s | 194, 195 MiB | 19, 23 s | 241, 243 MiB |
| allocator | 392, 461 s | 166, 164 MiB | 25, 33 s | 189, 187 MiB |
| both | 299, 379 s | 163, 182 MiB | 17, 18 s | 210, 213 MiB |

## Not taken: larger WAL checkpoints for the log partitions

4,000 pages (16 MiB) instead of SQLite's 1,000 (4 MiB), at `1ba7001c2` on three x86-64 and three arm64 runners
([run](https://github.com/flow-drifter/t78022e17/actions/runs/52204145993)):

| | 1,000 pages | 4,000 pages |
|---|---:|---:|
| written per query at 20 queries a second | 10.29 KiB | 9.97 KiB |
| at 1,000 queries a second | 4.32 KiB | 4.08 KiB |
| longest log write at 20 queries a second, median of the runners | 79 ms | 54 ms |
| the same on a disk limited to 100 operations a second | 1.13 s | 0.92 s |
| slowest 1% of log writes at 1,000 queries a second | 66 ms | 87 ms |
| size of the WAL | 5 MiB | 17 MiB |

3 to 5% fewer bytes are not worth the slower writes under load. A power cut wasn't tested.

## Limits

- GitHub gives an arm64 job one of several processors, so compare only builds of the same table.
- All lists but the 114 were generated.
