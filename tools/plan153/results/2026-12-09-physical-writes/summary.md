# #118 physical writes, journal included

152 HaGeZi Ultimate revisions over 68.6 days (`1dff3012`..`ca79c601`), one bundle, a fresh ext4 image a run. MB are 10^6 bytes; device figures are median [min–max] over the repeats.

Idle control (mount, 30 s, unmount): 12.3 kB.

## Every configuration

| configuration | logical MB | files written | files deleted | head MB | device MB | device MB, first revision | device MB after it | device / logical | budget compactions | cold rebuilds | hot rebuilds | peak overlay MB |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|---|---:|
| cold-fixed16-16-exact-front | 35.0 | 2,898 | 2,195 | 9.5 | 214.9 [214.8–215.0] | 9.7 [9.7–9.7] | 205.2 [205.1–205.3] | 6.14 | 2 | age 30, budget 2 | age 32 | 17.2 |
| cold-fixed16-4-exact-front | 40.5 | 3,003 | 2,439 | 6.1 | 230.0 [230.0–230.0] | 9.7 [9.7–9.7] | 220.3 [220.3–220.3] | 5.67 | 40 | age 4, budget 63 | age 32 | 6.4 |
| cold-fixed64-16-exact-front | 67.3 | 10,630 | 8,326 | 37.2 | 727.8 [727.6–728.1] | 24.5 [24.5–24.5] | 703.3 [703.0–703.6] | 10.82 | 2 | age 122, budget 6 | age 128 | 18.0 |
| cold-fixed64-4-exact-front | 63.7 | 11,023 | 9,264 | 24.3 | 764.9 [764.5–765.3] | 24.5 [24.5–24.5] | 740.4 [739.9–740.8] | 12.02 | 64 | age 17, budget 242 | age 128 | 6.4 |
| cold-split-16-exact-front | 21.6 | 471 | 276 | 0.7 | 52.3 [52.2–52.3] | 4.8 | 47.5 [47.5–47.5] | 2.42 | 1 | age 1, budget 1 | age 2 | 16.9 |
| cold-split-16-exact-legacy | 42.4 | 468 | 274 | 0.7 | 72.9 [72.9–72.9] | 11.5 [11.5–11.5] | 61.4 [61.4–61.4] | 1.72 | 1 | age 1, budget 1 | age 2 | 16.9 |
| cold-split-4-exact-front | 43.1 | 489 | 313 | 0.4 | 74.5 [74.4–74.5] | 4.8 [4.8–4.8] | 69.7 [69.7–69.7] | 1.73 | 8 | budget 8 | age 2 | 5.6 |
| cold-split-4-exact-legacy | 104.9 | 480 | 305 | 0.4 | 135.7 [135.6–135.7] | 11.5 | 124.2 [124.2–124.2] | 1.29 | 8 | budget 8 | age 2 | 5.6 |
| cold-split-4-slot-front | 27.9 | 477 | 283 | 0.5 | 58.8 [58.7–58.8] | 4.8 | 54.0 [54.0–54.0] | 2.10 | 4 | budget 4 | age 2 | 5.2 |
| hot-fixed16-16-exact | 32.8 | 2,832 | 2,163 | 9.0 | 208.6 [208.5–208.7] | 7.2 [7.2–7.2] | 201.4 [201.3–201.4] | 6.35 | 2 | 0 | age 30, budget 2 | 17.2 |
| hot-fixed16-4-exact | 37.2 | 2,902 | 2,372 | 5.5 | 220.2 [220.2–220.3] | 7.2 | 213.0 [213.0–213.0] | 5.92 | 40 | 0 | age 4, budget 63 | 6.4 |
| hot-fixed64-16-exact | 62.3 | 10,372 | 8,198 | 35.0 | 706.8 [706.4–707.2] | 16.1 [16.1–16.1] | 690.7 [690.3–691.1] | 11.35 | 2 | 0 | age 122, budget 6 | 18.0 |
| hot-fixed64-4-exact | 57.1 | 10,634 | 9,005 | 22.0 | 733.1 [732.3–733.8] | 16.1 [16.1–16.1] | 717.0 [716.2–717.8] | 12.85 | 64 | 0 | age 17, budget 242 | 6.4 |
| hot-split-16-exact | 20.1 | 465 | 274 | 0.7 | 50.3 [50.3–50.3] | 4.1 | 46.2 [46.2–46.2] | 2.51 | 1 | 0 | age 1, budget 1 | 16.9 |
| hot-split-4-exact | 38.7 | 477 | 305 | 0.3 | 68.9 [68.9–68.9] | 4.1 | 64.8 [64.8–64.8] | 1.78 | 8 | 0 | budget 8 | 5.6 |
| hot-split-4-slot | 25.4 | 469 | 279 | 0.5 | 55.5 [55.5–55.5] | 4.1 | 51.5 [51.5–51.5] | 2.18 | 4 | 0 | budget 4 | 5.2 |

## Front-coded against legacy pages (cold tier)

Device MB after the first revision.

| | front-coded | legacy | ratio |
|---|---:|---:|---:|
| 16 MiB | 47.5 | 61.4 | 1.29× |
| 4 MiB | 69.7 | 124.2 | 1.78× |

## Exact against slot-only overlays at 4 MiB a bundle

Device MB after the first revision.

| | exact | slot-only | ratio |
|---|---:|---:|---:|
| cold tier | 69.7 | 54.0 | 0.77× |
| hot tier | 64.8 | 51.5 | 0.79× |

## Fixed partitions against split/merge (1M keys a shard)

Device MB after the first revision; the ratio is to split/merge.

| tier, budget | split/merge | 16 fixed | 64 fixed |
|---|---:|---:|---:|
| cold, 16 MiB | 47.5 | 205.2 (4.32×) | 703.3 (14.81×) |
| cold, 4 MiB | 69.7 | 220.3 (3.16×) | 740.4 (10.62×) |
| hot, 16 MiB | 46.2 | 201.4 (4.36×) | 690.7 (14.94×) |
| hot, 4 MiB | 64.8 | 213.0 (3.29×) | 717.0 (11.06×) |

