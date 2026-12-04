# Codex Cloud and GitHub Actions workload comparison

Issue #203 pinned `78649da7a97e74add12aecbd1756d6248168e981` as the rework build. Both
environments ran the standard profile five times for each of `4b93300`, `8559ef0` and
`78649da`. The reports match on the pinned commits, harness revision `005bad1`, profile,
query mix, input seed and feed hashes. The builds used rustc 1.100.0 and an empty `RUSTFLAGS`.
The harness used Basic authentication and JSON uploads on the historical builds, and a session
cookie and text uploads on the rework build. Issue #203

| Runner | CPU | RAM | Kernel | One-minute load range | Maximum phase-average foreign CPU |
|---|---|---:|---|---:|---:|
| Codex Cloud | 4 effective x86_64 CPUs, Intel Xeon Platinum 8573C | 18,007 MiB, 16 GiB cgroup limit | 6.18.57 | 0.64–5.88 | 0.250 cores (rounded) |
| GitHub Actions | 4 x86_64 CPUs, Intel Xeon 6975P-C | 15,701 MiB | 7.0.0-1018-aws | 0.48–5.03 | 0.173 cores |

Each retained set has zero contended phase windows. Codex Cloud reran flagged slots on the same
machine and retained the first quiet repeat per slot. The initial 15 repeats yielded five
qualifying repeats, and 18 targeted reruns supplied the other ten. A CPU sample during the
Cloud reruns recorded up to 0.63 cores of VM steal time over five seconds. Other visible
processes averaged 0.002 cores during the sample. An earlier Actions batch had four flagged
repeats. The successful Actions job repeated the full batch on one runner and all 15 repeats
qualified in alternating order. Successful Actions run · Earlier Actions run

## Agreement across runners

`4b93300` → `8559ef0` stayed within noise for all 111 metrics judged on both machines.
For `8559ef0` → `78649da`, the runners agreed on 106 of 111 verdicts, with 10 regressions,
13 improvements and 83 metrics within noise on both. The remaining metrics received a call
on one runner and stayed within noise on the other.

- Actions alone called regressions in `churn.core.cpu_peak_1s`, `restart.core.cpu_mean`,
  `steady.core.cpu_mean` and `steady.core.cpu_peak_1s`.
- Codex Cloud alone called an improvement in `import.edge.cpu_mean`.

These are within-runner changes from `8559ef0` to `78649da`. Compare the percentage changes
across runners. Absolute latency and throughput depend on the machine.

| Metric | Codex Cloud | GitHub Actions |
|---|---:|---:|
| `import.effective_s` | 53.2 → 259 s (+386.3%) | 38.4 → 167 s (+334.3%) |
| `churn.change.build` | 296 → 3,140 ms (+961.3%) | 166 → 1,857 ms (+1022.0%) |
| `churn.change.ingest` | 3,091 → 1,292 ms (-58.2%) | 1,857 → 808 ms (-56.5%) |
| `churn.change.commit` | 110 → 13.4 ms (-87.8%) | 52.3 → 7.97 ms (-84.8%) |
| `churn.change.total` | 14,214 → 16,028 ms (+12.8%) | 12,537 → 13,836 ms (+10.4%) |
| `churn.core.rss_peak` | 186 → 136 MiB (-26.8%) | 191 → 142 MiB (-25.8%) |
| `run.core.write` | 3,595 → 2,102 MiB (-41.5%) | 4,334 → 2,603 MiB (-39.9%) |
| `end.core_data` | 454 → 179 MiB (-60.6%) | 492 → 205 MiB (-58.3%) |
| `steady.core.cpu_mean` | 0.288 → 0.339 cores (+17.7%) | 0.169 → 0.218 cores (+28.7%) |
| `steady.dns.p99` | 4,136 → 4,039 µs (-2.3%) | 327 → 321 µs (-1.8%) |
| `saturate.dns.answered_qps` | 23,483 → 22,251 q/s (-5.2%) | 47,897 → 46,516 q/s (-2.9%) |

The largest increases in elapsed time were effective import and incremental build. Ingest and
publication commit individually became faster. Both machines also showed lower core RSS,
fewer bytes written and less core data at the end of the workload. Steady DNS p99 and
saturation throughput stayed within noise on both machines.

## Budget breaks

The committed budgets use the Codex Cloud base. The Actions thresholds below apply the
same rules to the Actions base, so each budget is evaluated on its own machine. Spreads
show `(max − min) / median`.

| Runner | Metric | Base median (spread) | Rework median (spread) | Limit |
|---|---|---:|---:|---:|
| Codex Cloud | `churn.change.total` | 14.214 s (5.4%) | 16.028 s (5.2%) | ≤ 16 s |
| Codex Cloud | `churn.change.build` | 296 ms (87.4%) | 3,140 ms (22.1%) | ≤ 960 ms |
| Codex Cloud | `import.effective_s` | 53.2 s (5.0%) | 259 s (9.6%) | ≤ 58 s |
| GitHub Actions | `churn.change.build` | 166 ms (2.3%) | 1,857 ms (5.3%) | ≤ 180 ms |
| GitHub Actions | `import.effective_s` | 38.4 s (2.0%) | 167 s (1.1%) | ≤ 41 s |
| GitHub Actions | `steady.core.cpu_mean` | 0.169 cores (2.6%) | 0.218 cores (5.5%) | ≤ 0.18 cores |

- Cloud comparisons for the [historical pair](compare-4b93300-8559ef0.md) and
  [rework pair](compare-8559ef0-78649da.md).
- Actions comparisons for the [historical pair](github-actions/compare-4b93300-8559ef0.md) and
  [rework pair](github-actions/compare-8559ef0-78649da.md). Actions artifact
