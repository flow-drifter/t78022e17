# Dependency health checks (#657)

The standalone check runs alongside normal CI and adds no steps to application
builds or the CI job. Once required it can extend merge time if it finishes last.
Each PR and main push runs metadata and reporting jobs. Changes to Rust, the
JavaScript applications or the analysis tools can also run a usage job comparing
both revisions. Runner queues and contention can affect elapsed time.

The three-job check took [61 s on 6e7b113a](https://github.com/flow-drifter/t78022e17/actions/runs/48950487163)
and [51 s on 5341e870](https://github.com/flow-drifter/t78022e17/actions/runs/48953467006)
from the first metadata runner log through decision cleanup, including waits between
jobs. On the second run it finished 6 min 10 s before the
[CI gate](https://github.com/flow-drifter/t78022e17/actions/runs/48953467001/job/150567936296).
That run would have seen no extra merge delay from requiring the check.

Locally, checking the new Knip dependency and lockfile took about 1 s. Comparing
both revisions across Rust and both npm applications took about 10 s including
warm-cache application installs. These figures exclude runner provisioning,
checkout and analysis tool setup.

## Earlier reporting-only workflow

The initial single-job PR report took 17–28 s across seven hosted runs (median
24 s). These measurements predate the separate decision job and base installs.
The shared tool installer change also selected extra existing CI jobs on this PR.

On [the first hosted run](https://github.com/flow-drifter/t78022e17/actions/runs/48938627203/job/150517931173)
at `53de8192`, the job took 28.1 s from the first runner log to cleanup, excluding
queue time. With an empty npm cache, installing tools and dependencies took 12.4 s,
the report took 5.6 s and the other steps took 10.1 s. Required CI was still running
when this job finished. The scheduled issue job skipped as expected on the PR.

Local Linux x86-64 timings against `1a105388` with Node 26.13.1, npm 11.20.0 and
cargo-machete 0.10.1, one run per cache state, rounded to tenths of a second.

| PR work | Empty npm cache | Warm npm cache |
|---|---:|---:|
| Three locked installs, scripts disabled | 3.7 s | 2.9 s |
| Inventory, unused and version checks | 2.3 s | 2.3 s |
| Total before runner setup | 6.1 s | 5.2 s |

## Scheduled work

The daily remote scan took about 5 s. The weekly scan took about 141 s plus npm
installs, mostly registry and repository requests. Crate lookups are paced at one
per second. At seven daily runs and one weekly run this is about three minutes of
local work per week outside PRs. The weekly workflow now runs the local inventory
and authenticated lookups on two parallel runners, adding one runner setup per
week. Daily runs use one scan job. Actual Actions time also includes provisioning,
checkout, tool downloads, caching, network variability and a separate issue job
when scheduled findings or failures need reporting. These measurements exclude
those costs and are not billable-minute estimates.
