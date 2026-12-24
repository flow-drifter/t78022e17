# Rewrites that change places in a list

Measured for issue [#2003](https://github.com/flow-drifter/t78022e17/issues/2003): what a run writes to keep
the order of a feed's `$dnsrewrite` rules (record
[0060](../decisions/0060-entry-source-and-segment-format.md), "A rewrite's place").

## Conclusion

A line inserted at the top of a list of 5 million names writes one record, as before. A rewrite that
moves writes two. The worst case, a list of only rewrites turned around, is bounded by the 100,000
rewrites of a file that are compared.

| List | Change | Records written | Segment file |
|---|---|---:|---:|
| 5 million lines, 1,000 of them rewrites | a block inserted at the top | 1 | 277 bytes |
| the same | a rewrite inserted at the top | 1 | 309 bytes |
| the same | the last rewrite moved to the top | 2 | 382 bytes |
| 100,000 rewrites | the whole list turned around | 199,998 | 1.7 MB |

Comparing the order took 3 to 5 ms with 1,000 rewrites and 0.4 s with 100,000.

## Setup

- Generated lists, not public ones, read twice by the feed run's own stage, join and segment writer, on files
  in memory. No download, parser, bundle build or database.
- An unoptimised test build, x86-64. The times are upper bounds; the counts and sizes don't depend on it.
