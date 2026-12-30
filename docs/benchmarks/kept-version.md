# The version a block list keeps during a changeover

What it costs that an edge keeps the old version of a block list until the config swap
([0370](../decisions/0370-the-version-a-block-list-keeps.md), #2966). It applies only while a changeover takes
several publications.

**Conclusion.** With 5 million names, 10 % of them replaced, the edge holds 4.4 MiB more until the config swap. It
spends 1.0 s of one CPU more on the changeover, and 0.85 µs more on a question that the current version doesn't block.
The SSD is read as often as before.

## Memory and time

Every name in memory, every shard rebuilt.

| | 1 million, 1 % replaced | 1 million, 10 % | 5 million, 10 % |
| --- | ---: | ---: | ---: |
| The list | 5.2 MiB | 5.2 MiB | 25.1 MiB |
| What stays of the old version, cut down | 0.19 MiB | 0.89 MiB | 4.4 MiB |
| Bytes a name gone | 19.5 | 9.3 | 9.2 |
| Most memory at once while a shard is cut down | 0.08 MiB | 0.59 MiB | 0.59 MiB |
| Cutting down, all shards | 0.21 s | 0.21 s | 0.99 s |
| The slowest shard | 19 ms | 19 ms | 18 ms |
| A question no list blocks, before | 0.20 µs | 0.21 µs | 0.20 µs |
| The same with a version kept | 0.76 µs | 0.97 µs | 1.05 µs |

A cut-down shard has some 7 KB of its own, which is most of it where few names go. Its names aren't packed as tightly as
in a shard that Core builds: with that, 10 % of 5 million names took 2.7 MiB, but packing takes more than 512 KB of
memory for each shard, at the moment when memory is short.

## A list on the SSD

Every name on the SSD, 200,000 questions for names that aren't in the list. The filters let about 1 % of them through to
a read.

| 5 million names, 10 % replaced | Reads |
| --- | ---: |
| One version | 2,067 |
| While the SSD part moves, before this change | 3,911 |
| The same, with the version kept | 3,911 |
| After it moved, until the config swap | 3,909 |

The edge already asked both parts while the SSD part moved. Now it does so until the config swap. The old filters stand
in front of the old part.

## Limits

- A development machine (x86-64), release build, one run each. Not a gateway.
- Generated names. Lists without patterns: a list with many also matches a question against the old ones.
- In process, without DNS traffic.
