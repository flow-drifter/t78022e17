# 150-feed case — cancelled, incomplete

The user instructed stopping the rest of the storage matrix during `build-2` because
the incremental scaling finding was already clear. This is **not a completed result**,
a timeout result, or an exhausted-resource failure. The benchmark received SIGTERM; its
observer preserved exit code −15 and the samples gathered so far. No `core-1.json` was
produced. The original store is retained only as scratch.

Completed phase observations below come from stderr and use its rounded values. They do
not supply ending disk, whole-case writes/build time/RSS, completed second-incremental
latency, or final logical-answer validation. Do not insert them into complete-run summaries.

| completed phase | elapsed s | writes MiB | RSS peak MiB | disk after MiB | disk peak MiB |
|---|---:|---:|---:|---:|---:|
| import | 153.13 | 356.1 | 86.2 | 288.3 | 381.5 |
| build-fresh | 297.52 | 1338.8 | 643.6 | 585.2 | 1429.2 |
| settle | 0.42 | 2.2 | 157.2 | 581.5 | 585.5 |
| update-1 | 117.23 | 147.5 | 184.4 | 675.3 | 743.3 |
| build-1 | 2858.84 | 1129.3 | 650.4 | 705.8 | 715.3 |
| update-2 | 33.44 | 52.9 | 195.0 | 741.5 | 803.4 |

The first incremental phase took **2,858.84 s** against the recorded `segments-z`
prototype's **37.080 s**. The production-storage adapter and prototype differ, so this
does not isolate a regression introduced by #153. Profiling and any product fix are tracked
separately in #275, under #149.

`machine-partial-core-1.json` preserves machine/CPU samples through cancellation; its
phase contention is unknown. `machine-partial-core-1.log` preserves the stderr observations.
`passive-150-progress.json` records a five-second `/proc` sample without a tracer.
`live-resource-progress.json` records later CPU/RAM/disk measurements and a best-effort
structurally validated copy of the scratch database: at least 155,707 of 600,561 explicit
changed-key seeds were passed in the first of four bundles. That is **not** an overall
rebuild completion percentage or ETA. Additional subtree work, buffered operations, other
bundles and artifact writing are excluded. Diagnostic reads and a 33 MB snapshot copy
added brief observer work; this is not a formal CPU profile.

At the resource sample the environment used about 1.2 of its four allocated CPU cores,
with about 15 GiB memory headroom and 22 GiB free disk. Resource exhaustion was not
observed. No overall rebuild timeout had been configured; the 120-second SQLite busy
timeout applies only to lock waits.
