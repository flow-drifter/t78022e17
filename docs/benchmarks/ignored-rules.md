# What ignored rules cost a build

For #3070 ([decision 0460](../decisions/0460-ignored-rules.md)).

## Setup

One block bundle with one list of 5,000,000 plain names from a provider, all of them kept; the optimised build; no
edge. GitHub's runners with 4 processors: x86-64 (AMD EPYC 9V74) and arm64 (Neoverse-N2). Each time is one build alone,
from its request to the published version. The peak memory is that of the whole test process.

## Results

| Build | x86-64 | arm64 |
| --- | ---: | ---: |
| From scratch, no ignores (twice) | 32.3 s, 31.7 s | 36.9 s, 37.1 s |
| From scratch, 1,000 ignores (twice) | 33.7 s, 31.7 s | 36.9 s, 36.9 s |
| One ignore added | 0.02 s | 0.02 s |
| One ignore removed | 0.02 s | 0.03 s |
| 1,000 ignores added | 0.08 s | 0.07 s |
| 1,000 ignores removed | 0.12 s | 0.10 s |
| Peak memory, from scratch | 674–834 MiB | 633–713 MiB |

## Conclusions

- Ignores cost a full build nothing that shows: with 1,000 entries it takes what it takes without any.
- An edit of the entries is looked up name by name. One costs what one line in a manual block list does, and no list
  is read again.
