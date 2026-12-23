# Patterns that several feeds list

Measured for issue [#1741](https://github.com/flow-drifter/t78022e17/issues/1741): what a bundle gains by
holding and charging a pattern once, whatever number of feeds list it.

## Conclusion

The room of the repeats goes to other patterns, or isn't used. At a 32 MiB budget it
leaves out 2,367 rules instead of 3,442. At the default 224 MiB, where nothing is left out, the pattern
segment is 30% smaller on the edge and in the file.

## Setup

- A generated workload, not public lists: 114 feeds with 5,100 pattern rules, 3,500 of them different
  (seven wildcards to one regex). The
  [114-list mix](filter-capacity-baseline.md) has about 5,100 and 3,500. Its patterns are cheaper on
  average, so its own figures differ; it wasn't measured again.
- The reference compile and the segment writer and reader of `picket-bundle`, x86-64.
- "Before" charges and writes each rule.

## Results

| Pattern budget | Rules left out before | Rules left out now |
|---:|---:|---:|
| 16 MiB | 4,273 of 5,100 | 3,666 |
| 32 MiB | 3,442 | 2,367 |
| 48 MiB | 2,613 | 1,181 |
| 64 MiB | 1,776 | 184 |
| 224 MiB | 0 | 0 |

| At 224 MiB | Before | Now |
|---|---:|---:|
| Patterns in the segment | 5,100 | 3,500 |
| Cost charged | 73.5 MiB | 50.5 MiB |
| Loaded segment on the edge | 41.8 MiB | 29.1 MiB |
| `patterns.bin` | 40.6 MiB | 28.0 MiB |
