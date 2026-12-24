# What `hot_max_mib` holds

How many names does a limit keep in a gateway's memory when they count for what they take there, instead of
15 bytes each (#2060)? Measured with bundle format 11 on the change itself.

**Conclusion.** With 5 million generated names of 8.6 bytes each, a limit holds about 1.75 times as many as
before, and the hot part stays below it. What a name takes depends on the list: from about 3 bytes when names
are nearly alike to 26 when they are long and random. So a bundle of long random names now keeps **fewer**
names than before. At 15 bytes each, it passed its limit.

## Full size

5 million names, all `auto`, in 10 feeds. "Real size" is the sum of what the hot shards take on an edge, recent
updates included (`ShardRef::ram`).

| limit | names in memory | real size | at 15 bytes a name |
|---|---:|---:|---:|
| 10 MiB | 1,163,778 | 9.63 MiB | 664,098 |
| 20 MiB | 2,364,827 | 19.29 MiB | 1,328,196 |
| 30 MiB | 3,491,336 | 28.25 MiB | 1,992,294 |

| step at 20 MiB | builds | time | real size after |
|---|---|---:|---:|
| 1,000 names added, three times | one each, no re-rank | 0.6 s each | 19.35, 19.40, 19.45 MiB |
| 200,000 names added | one, then a re-rank | 6.5 s, 97 s | 19.01 MiB |
| Ranked again without a change | one, which moved nothing | 97 s | 19.01 MiB |

51,550 of the names were then looked up in the last version: every one was blocked, 41,645 from the cold part.

## Bytes a name

One hot shard, names of one kind under one parent.

| names | 1,000 | 10,000 | 170,000 | 700,000 |
|---|---:|---:|---:|---:|
| Numbered, `h123` | 10.6 | 4.1 | 3.3 | 3.3 |
| 16 random hex digits | 17.9 | 10.5 | 9.1 | 8.7 |
| 24 random hex digits | 22.1 | 14.6 | 13.3 | 12.9 |
| 32 random hex digits | 26.2 | 18.8 | 17.5 | 17.1 |
| 48 random hex digits | 34.5 | 27.1 | 25.8 | 25.4 |

- **Fewer names than before:** lists whose names take more than 15 bytes, here from somewhere between 24 and 32
  random characters on. Generated names of malware and tracking hosts can be like that. The size of the
  bundle hardly matters above 10,000 names.
- **Small bundles** take more for each name, as a shard has some 7 KB of its own. A limit is at least 1 MiB, so
  they fit anyway.

## Method

- **Build:** release profile without LTO, 16 codegen units, six cores. One process ran core and the test that
  changed the settings and feeds. Each step ran once.
- **Names:** `n` and up to 16 hex digits under one parent, no name twice.

## Limits

- The real size is core's calculation, which a test in `picket-bundle` compares with what the reader holds. A
  gateway was measured later ([results](cloud-gateway-fiber-packed.md#hot_max_mib-at-20-and-60-mib)).
- Real lists were not run. In a full-size bundle of them a name took about 6 bytes (`packed-names.md`).
