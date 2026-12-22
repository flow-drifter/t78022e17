# Builds after an exception edit

What a build costs when an exception of one feed changes
([decision 0310](../decisions/0310-feed-local-exceptions.md)), for #1710.

## Setup

- One block bundle of eight public block lists, six of them with `@@` rules, imported as manual feeds
  and cut down to what those accept: name blocks and the 264 exceptions a block can carry. The six
  lists' wildcard blocks were in a feed of their own. In all 2,166,280 entries, 1,686,716 keys
  after pruning.
- Two generated feeds: one blocks `wide-parent.example`, the other 10,000 names below it. They are
  hot in the first run and cold in the second.
- The release build of core on a shared 16-thread x86-64 machine, no edge attached. Times are one
  run each, with other builds going on, so read them as magnitudes. `VmHWM` was reset before each
  edit. It includes reading the edited list again (208,000 lines for the first four edits).

## Results

Hot, with the cold run's figure after the slash where it differs by more than noise.

| Edit | Keys compiled | Keys changed | Build | Delta | Peak RSS |
| --- | ---: | ---: | ---: | ---: | ---: |
| First build | 2,165,564 | 1,686,716 | 15.4 s | none | 365 MiB |
| One exact exception added under a block | 2 | 1 | 0.34 s | 170 B | 403 MiB |
| The same removed | 2 | 1 | 0.42 s | 170 B | 477 MiB |
| 200 exceptions removed | 292 | 56 | 0.53 s | 0.9 kB | 485 MiB |
| 200 exceptions restored | 292 | 56 | 0.33 s | 1.0 kB | 502 MiB |
| First exception under the parent of 10,000 | 10,001 | 10,001 | 0.81 s | 7.4 kB / 0.9 kB | 331 MiB |
| Second exception under it | 2 | 1 | 0.40 s | 174 B | 331 MiB |
| Both removed | 10,001 | 10,001 | 0.41 s | 6.9 kB / 0.7 kB | 331 MiB |
| Every key compared (a definition change) | 2,165,564 | 0 | 11.3 s | none | 331 MiB |
| One block added, no exception | 1 | 1 | 0.36 s | 174 B | 502 MiB |

Every edit kept the patterns segment. Besides the delta, each published 12–24 kB of new files: the
head, `rich.json` and the index core keeps for its next build.

## Conclusions

- An exception edit costs what a block edit does. Comparing every key, as a build did before
  bounded discovery, took about 11 s here.
- The first exception under a wide parent makes the parent stop covering its children, so each
  becomes a key of its own. For 10,000 children that is under a second and a few kB, because
  neighbouring names compress well. Special pruning rules aren't worth adding.
- Reading an edited list again sets the peak (400–500 MiB here), not the build: edits to the small
  generated feeds, and the full comparison, stayed at 331 MiB.
