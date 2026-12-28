# Edge build settings

Which release settings `picket-edge` is built with, and why (#476). Measured at
`a892216ec40a7a9beaa64764ed8ab996766f2283` with rustc 1.100.0.

**Conclusion.** Keep the workspace's release profile (`lto = "thin"`, `codegen-units = 4`) and
optimise the edge with a profile of itself under load (PGO). `scripts/check-packages.sh` does that
with `PICKET_PACKAGES_PGO=1`, which `.github/workflows/packages.yml` sets on weekly runs and runs by
hand. Every edge release ships stripped, whatever its settings.

| name | settings |
|---|---|
| `thin-4` | the release profile |
| `fat-1` | `lto = "fat"`, `codegen-units = 1` |
| `pgo-thin-4`, `pgo-fat-1` | the same, with a profile |

## Size

Debug information is most of an unstripped edge: 134.6 MB on arm64 and 129.9 MB on x86_64 with
`thin-4`. Stripped, in MB:

| build | arm64 | x86_64 |
|---|---:|---:|
| `thin-4` | 22.1 | 25.2 |
| `fat-1` | 18.6 | 22.1 |
| `pgo-thin-4` | 19.4 | 21.9 |
| `pgo-fat-1` | 16.9 | 19.2 |

## DNS load in CI

Peak queries a second against `thin-4`, from `tools/workload` on GitHub's 4-CPU runners: medians of
five runs a build, the order reversed every round
([run](https://github.com/flow-drifter/t78022e17/actions/runs/48526489188)). Bold: the two builds'
runs don't overlap. The profiles were trained on the harness's own query mix. The new mix has other
names and proportions: half the queries blocked and 30% uncached, against 20% and 20%.

| machine | edge on | query mix | `fat-1` | `pgo-thin-4` | `pgo-fat-1` |
|---|---|---|---:|---:|---:|
| arm64 | 1 CPU | trained | +2.4% | **+9.5%** | +4.8% |
| arm64 | 1 CPU | new | +5.5% | **+10.1%** | +1.4% |
| arm64 | 4 shared CPUs | new | +6.7% | **+20.2%** | **+16.4%** |
| x86_64 | 1 CPU | trained | **+3.3%** | **+10.4%** | **+7.8%** |
| x86_64 | 1 CPU | new | +6.9% | **+11.5%** | **+9.3%** |
| x86_64 | 4 shared CPUs | new | **+3.3%** | **+18.1%** | **+14.9%** |

No run had a timeout, a refused query or a wrong answer.

## On a gateway

UniFi Cloud Gateway Fiber (4 × Cortex-A73), three rounds a build, against `thin-4` in the same
stage. CPU per query at full load, with the query log off and on:

| build | log off | log on |
|---|---:|---:|
| `fat-1` | -4.7% | -8.4% |
| `pgo-thin-4` | -12.3% | -15.7% |

There the profile was trained and tested on the same queries, which is why CI repeated the test
with others. `opt-level` 2 and `s` cost 5–14% more CPU per query at full load, identical-code
folding changed nothing, and mimalloc and jemalloc took 11–25 MiB more memory. The full tables are
in #476.

## Trained under QEMU

A profile made on arm64 doesn't fit an arm64 edge built on x86_64: the symbol names also depend on the machine
that builds. Such an edge can be trained under QEMU on the machine that builds it. The packages don't need that:
each architecture's edge is built and trained once, on that architecture. Both ways against the same edge without
a profile, on five of GitHub's arm64 runners (mean, lowest to highest, 1,000 queries a second, #2712):

| arm64 edge | CPU per query | peak queries a second |
|---|---:|---:|
| trained on arm64 | -16% (-27 to -9) | +16% (+8 to +29) |
| trained under QEMU on x86_64 | -18% (-28 to -9) | +18% (+7 to +30) |

## Build time

Minutes for `picket-edge` alone from an empty target directory, on the same runners:

| build | arm64 | x86_64 |
|---|---:|---:|
| `thin-4` | 3.3 | 4.2 |
| `fat-1` | 6.5 | 6.5 |
| `pgo-thin-4`: instrumented build, training, final build | 13.1 | 13.2 |

## Limits

- All of the traffic was generated. No household's queries were recorded or replayed.
- A profile fits only the build it was made from. Functions are matched by symbol name, and those
  change with the LTO and codegen-unit settings and with any dependency's version: the `thin-4` and
  `fat-1` profiles had 2 names in common out of 62,233 and 39,958. So the profile is made in the
  run that uses it, never stored, and the build fails if the two don't match.
