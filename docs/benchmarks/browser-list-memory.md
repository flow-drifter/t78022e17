# Memory of a browser list build

Measured on 27 December 2026 with the 114 public lists of 24 December, read as downloaded feeds are.
The lists belong to their publishers and are kept outside the repository.

**Corpus:** 22 of the lists give browser rules, 901,404 as the feeds store them and 717,846 different
ones, 36 MiB of text. The largest list has 453,798. `filter-capacity-baseline.md` counts 900,803 in
the lists of 22 December.

**One profile's pruned and full list from all of them**, in an optimised build and a process of its
own, one block bundle:

| Peak memory of the process | Before | After |
| --- | ---: | ---: |
| While the lists are built | 1,076 MiB | 257 MiB |
| With the lists compared with the files before and written out | not measured | 277 MiB |

**Other profiles, after the change**, with the lists written out:

| Rules | Peak |
| --- | ---: |
| 345,994 in allow bundles, 555,410 in a block bundle | 314 MiB |
| All but one in an allow bundle | 390 MiB |
| 2,000,000, the most a list reads, 1,632,524 of them different | 453 MiB |

At the same use for each rule, 2,000,000 took about 2.3 GiB before, more than Core's service may use.

**Time:** a build took 1.9 to 3.6 s, where the builder before took 3.2 to 3.9 s on the same machine, in
ten pairs with one to 20 block bundles, with and without allow bundles and names that DNS blocks. In
one pair the new builder was slower, by 0.1 s.

- **What took the memory:** every rule was kept parsed beside its text, each text up to six times, and
  nearly every block was filed under one or two keys of its own size.
- **What changed:** the lists and sets share one text for each rule and the names of its bundle and
  feed. A rule is parsed again where it is needed. Rules are filed only under the keys that an
  exception or `$badfilter` rule has, since no others are looked up.
- **Same lists:** both builders gave the same lines, counts and warnings in all of those pairs, and for
  bundle lists.

Not included: Core's own memory and reading the rules from the store. The blocked names were
simulated.

## In a whole Core, beside five million DNS names

A test process with a real Core took in 5,000,000 generated names, compiled them into a block bundle and
built a profile's lists from 900,000 generated browser rules in one feed. The rules are for 150,000 hosts,
half of them among the names. x86 GitHub runner, optimised build, each case built twice. The peak is that
of the whole process, tests included:

| Profile | Before | After |
| --- | ---: | ---: |
| The browser rules alone | 1,539 and 1,639 MiB | 771 and 750 MiB |
| With the bundle of 5,000,000 names | 1,801 and 1,825 MiB | 760 and 783 MiB |

- **The names cost next to nothing:** the build looks up the hosts of the browser rules in the bundle's
  key set on disk and keeps only those answers.
- **Same lists:** both builders wrote the same files. With the names, the pruned list has 540,000 of the
  900,000 rules.
- **Time:** 12.8 s with the names, before 14.5 to 14.6 s.
