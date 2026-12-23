# Text and wildcard rules without automata

Text and wildcard rules (`-ads.`, `||ads*.example^`) are matched from their text; only regex rules keep
an automaton. This compares the two on the pattern segment of a bundle (`PatternSegment`).

Each lookup time is the median of seven passes over all names, on one thread, with both versions run by
turns. Both find the same matches.

| Rules and names | Machine | Memory before | Memory now | Lookup before | Lookup now |
| --- | --- | --- | --- | --- | --- |
| 807 patterns of the parity test's top lists, 172,085 names | arm64 runner | 4.03 MiB | 0.29 MiB | 198 ns | 187 ns |
| 807 patterns of the parity test's top lists, 172,085 names | x86-64 runner | 4.03 MiB | 0.29 MiB | 260 ns | 249 ns |
| 2,269 patterns made from those | arm64 runner | 11.81 MiB | 0.75 MiB | 205 ns | 194 ns |
| 2,269 patterns made from those | x86-64 runner | 11.81 MiB | 0.75 MiB | 265 ns | 253 ns |
| 80 of the 807 patterns, 172,084 names | x86-64 development machine | 0.65 MiB | 0.25 MiB | 53 ns | 50 ns |
| 2,363 patterns of 114 public lists, 200,000 names | x86-64 development machine | 8.70 MiB | 1.02 MiB | 390 ns | 331 ns |

`patterns.bin` shrinks with it: from 8.08 to 0.40 MiB for the 114 lists.

- What is left is mostly the index over the rules' shortcuts, the rules' own strings and the regex rules'
  automata.
- The index holds at most 32 bytes of a shortcut. Its states list every shortcut that ends there, so
  without the limit shortcuts that end with one another took 20 times the memory they were charged.
- Up to a hundred shortcuts get a table as index, as before, if it fits in what the rules
  leave of the pattern budget. Without the table a lookup with 80 patterns took 108 ns instead of 35.
- A second index over the text rules, by their first letters, cost 100 to 140 ns a name and was not kept.
