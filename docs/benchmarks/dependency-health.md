# Dependency health checks (#657)

The workflow adds one parallel read-only job per same-repository PR run. It adds no
steps to the application builds or required CI job. Queueing and contention for shared
runners can still affect elapsed time. This PR also changes the shared tool installer,
so existing path filters select extra checks for this particular change.

Local Linux x86-64 timings against `1a105388` with Node 26.13.1, npm 11.20.0 and
cargo-machete 0.10.1, one run per cache state, rounded to tenths of a second.

| PR work | Empty npm cache | Warm npm cache |
|---|---:|---:|
| Three locked installs, scripts disabled | 3.7 s | 2.9 s |
| Inventory, unused and version checks | 2.3 s | 2.3 s |
| Total before runner setup | 6.1 s | 5.2 s |

The daily remote scan took about 5 s. The weekly scan took about 141 s plus npm
installs, mostly registry and repository requests. Crate lookups are paced at one
per second. At seven daily runs and one weekly run this is about three minutes of
local work per week outside PRs. Actual Actions time also includes provisioning,
checkout, tool downloads, caching, network variability and a separate issue job
when scheduled findings or failures need reporting. These measurements exclude
those costs and are not billable-minute estimates.
