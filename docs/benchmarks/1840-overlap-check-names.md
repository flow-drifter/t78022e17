# The overlap check without the names in memory

Core compares a block bundle with its reference and allow bundles. What does it cost to look their names
up in the stored feeds (#1840) rather than hold up to 2,000,000 of them in memory?

**Conclusion.** Nothing in time, and Core's memory no longer follows the number of names. With 1.9 million
names the checks take less CPU time than on `main`, or in a re-check about the same, and Core's peak in a
fresh build is 520 MiB and not 794. With 3 million, which `main` doesn't check, it is 547 MiB.

A run with 10 million names against a full-size block bundle is still to come.

## Results

CPU seconds of the check, and in brackets those of the whole build. Memory is the peak of the process.

| Names, in how many feeds | `main`, 1.9 million in 4 | 1.9 million in 4 | 3 million in 4 | `main`, 1.9 million in 100 | 1.9 million in 100 |
|---|---:|---:|---:|---:|---:|
| Fresh build | 7.5 (49.5) | 4.3 (31.5) | 4.9 (32.4) | 10.1 (50.4) | 4.5 (31.5) |
| Build, 50,000 names changed | 1.9 (3.7) | 0.6 (2.2) | 0.3 (1.8) | 3.5 (5.5) | 0.8 (2.5) |
| Build, 2 names changed | 1.9 (2.0) | under 0.01 | 0.01 | 3.9 (4.1) | 0.03 (0.1) |
| Re-check, two runs | 12.9, 14.9 | 11.1, 10.5 | 15.4, 15.6 | 20.0, 20.8 | 17.6, 19.5 |
| Reading the bundle, names counted | 2.2 | 1.2 | 2.0 | 3.3 | 1.5 |
| Peak memory, fresh build's check | 794 MiB | 520 MiB | 547 MiB | 761 MiB | 613 MiB |
| Longest step of a check | 0.45 s | 0.33 s | 0.07 s | 0.50 s | 0.07 s |

- Each run found the same 2,000 warnings.
- The machine was busier during the runs on `main`: a build takes a third more CPU time there also outside
  the check, so part of that difference is the machine's.
- **Reading ahead matters.** A first version looked every name up in every feed. With 100 feeds the check
  then took 48.9 s. Keys are asked about in order, so 512 of the bundle's own names, read ahead, now tell
  that most aren't there.
- An incremental build read every name again before. The number of names is now kept until a feed of the
  bundle changes.
- A re-check looks each name of the bundle up in the block bundle, so it grows with the names, as before.

## Method

- **Workload:** generated names. The block bundle has 10 feeds of 500,000 `||name^` lines and one of
  50,000, 5.05 million in all. 2,000 names of the reference
  bundle are in the block bundle.
- **Runs:** one process runs core and steps the build itself, and resets the peak before each step. Two or
  three runs went side by side on a shared x86-64 machine, so compare the CPU time, not the clock.
- **Build:** release profile without LTO, 16 codegen units. `main` at `18f77e9e6`.
