keys 282351, mean key 18.99 B
| shard keys | shards | layout | file bytes | B/key | record pages | RAM directory B | rows/probe hit | rows/probe miss |
|---|---|---|---|---|---|---|---|---|
| 1024 | 276 | legacy hash (16 B hash, u64 value) | 10956800 | 38.81 | 2399 | 0 | 60.4 | 59.0 |
| 1024 | 276 | hash + full key (control) | 17960960 | 63.61 | 4109 | 0 | NaN | NaN |
| 1024 | 276 | keyed hash pages (key, no hash) | 9076736 | 32.15 | 1940 | 0 | 73.6 | 74.5 |
| 1024 | 276 | front-coded, 200-row cap (prototype) | 7639040 | 27.06 | 1589 | 36016 (Box: 55084) | 99.5 | 102.4 |
| 1024 | 276 | front-coded, no row cap | 6561792 | 23.24 | 1326 | - | NaN | NaN |
| 1024 | 276 | front-coded, restart every 16 rows, no cap | 6729728 | 23.83 | 1367 | 33339 | 12.3 | 12.4 |
| 300000 | 1 | legacy hash (16 B hash, u64 value) | 10358784 | 36.69 | 2528 | 0 | 57.4 | 55.9 |
| 300000 | 1 | hash + full key (control) | 20156416 | 71.39 | 4920 | 0 | NaN | NaN |
| 300000 | 1 | keyed hash pages (key, no hash) | 8364032 | 29.62 | 2041 | 0 | 70.0 | 71.0 |
| 300000 | 1 | front-coded, 200-row cap (prototype) | 5799936 | 20.54 | 1415 | 32711 (Box: 49691) | 100.2 | 102.4 |
| 300000 | 1 | front-coded, no row cap | 3514368 | 12.45 | 857 | - | NaN | NaN |
| 300000 | 1 | front-coded, restart every 16 rows, no cap | 3719168 | 13.17 | 907 | 23103 | 13.4 | 13.2 |
hit sample 2911, miss sample 8674
keys 1091390, mean key 17.57 B
| shard keys | shards | layout | file bytes | B/key | record pages | RAM directory B | rows/probe hit | rows/probe miss |
|---|---|---|---|---|---|---|---|---|
| 65536 | 17 | legacy hash (16 B hash, u64 value) | 39112704 | 35.84 | 9532 | 0 | 57.8 | 57.0 |
| 65536 | 17 | hash + full key (control) | 70172672 | 64.30 | 17115 | 0 | NaN | NaN |
| 65536 | 17 | keyed hash pages (key, no hash) | 27676672 | 25.36 | 6740 | 0 | 82.2 | 83.2 |
| 65536 | 17 | front-coded, 200-row cap (prototype) | 22466560 | 20.59 | 5468 | 118312 (Box: 183928) | 99.6 | 101.9 |
| 65536 | 17 | front-coded, no row cap | 14405632 | 13.20 | 3500 | - | NaN | NaN |
| 65536 | 17 | front-coded, restart every 16 rows, no cap | 15036416 | 13.78 | 3654 | 87732 | 13.3 | 13.4 |
| 1100000 | 1 | legacy hash (16 B hash, u64 value) | 40022016 | 36.67 | 9770 | 0 | 56.4 | 55.5 |
| 1100000 | 1 | hash + full key (control) | 75440128 | 69.12 | 18417 | 0 | NaN | NaN |
| 1100000 | 1 | keyed hash pages (key, no hash) | 30126080 | 27.60 | 7354 | 0 | 75.2 | 76.0 |
| 1100000 | 1 | front-coded, 200-row cap (prototype) | 22380544 | 20.51 | 5463 | 118379 (Box: 183935) | 100.4 | 95.3 |
| 1100000 | 1 | front-coded, no row cap | 12234752 | 11.21 | 2986 | - | NaN | NaN |
| 1100000 | 1 | front-coded, restart every 16 rows, no cap | 13004800 | 11.92 | 3174 | 76316 | 13.5 | 13.5 |
hit sample 11252, miss sample 33606

## Production format-2 directory measurements (#241)

The tables above measure the historical candidate layouts. Production cold and verdict pages
now store shortest byte separators rather than whole first names. The previous 0.3–4.8 MiB
per million estimate did not cover long names with full-first-name entries. The deterministic
100,000-record production-writer sample measures 0.047–1.037 MiB per million with separators
for the random-label and shared-parent cases;
191-byte random verdict names use 0.363 MiB for Clean and 0.907 MiB for Block with 256-byte
reasons, compared with 9.300 and 23.246 MiB before. A deliberately shared 192-byte prefix
before a random 40-byte label still uses 3.806 MiB for Clean and 17.302 MiB for Block.
Limiting growth for that distribution is a follow-up, beyond the separator change.

See [decision 0140](../../docs/decisions/0140-shortest-page-separators.md) for the complete
before/after table (including shared-parent, 253-byte and deliberately shared-prefix names),
sample, normalization, and the reproducible `directory_sizes` test.
