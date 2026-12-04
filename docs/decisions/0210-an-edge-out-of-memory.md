# 0210: An edge out of memory

Issue: #56 (split out of #23). Related: the activation plan §3.7 (`docs/plans/153-activation-plan.md`),
#29 (whether `BATCH_RESERVE` covers accounted memory against RSS).

## Context

The activation planner budgets the memory it accounts for (`bundle_budget_mib`, `BATCH_RESERVE`).
Nothing handled an edge the kernel kills anyway: through accounting drift, other processes on the
gateway, or the unit's `MemoryMax` (768 MiB).

What a kill during an activation attempt led to, checked on `main`:

- systemd restarts the edge after 1 s (`Restart=always`, `RestartSec=1`) with no start limit
  (`StartLimitIntervalSec=0`).
- The start from disk (§3.7 Restart) runs the last complete revision O: the target T's config is
  stored only once it runs.
- The convergence loop's backoff and failure record live in memory. Its first round after the
  restart fetches T and tries it again at once.

An attempt that kills the edge every time therefore looped for ever. Each loop dropped DNS for
the restart. Only core's `edge_crash_loop` (more than 3 boots in 10 minutes) could notice, and
only when attempts were quick. A kill while serving was reported nowhere.

## Decision

### Detection

The edge learns how its previous run ended from two sources.

- **systemd.** The unit runs `picket-edge note-exit` after every stop (`ExecStopPost`, its failure
  ignored). It writes `exit.json` with `SERVICE_RESULT`, `EXIT_CODE` and `EXIT_STATUS`. The next
  start reads and removes it. `oom-kill` is a kill for memory, during an attempt or not. systemd
  reports it from the cgroup's `memory.events` (systemd 243+, cgroup v2), which UniFi OS and
  current Debian have.
- **The attempt mark.** Before each attempt, `state.json` records it (`attempt`), with the kernel's
  out-of-memory kill counts: the unit cgroup's `memory.events` `oom_kill` and `/proc/vmstat`
  `oom_kill`. The mark is cleared when the attempt ends, and by a clean stop before anything
  else. A mark found at start means the run ended mid-attempt. When no note says how, a count
  that grew in the same boot says the kill was for memory. This covers an edge without the note
  (no systemd, cgroup v1).

PSI is not a kill signal. `status` shows memory pressure, with the cgroup's `memory.events`, for
diagnosis.

### Reporting

- A start that found a kill for memory holds the condition `oom_killed` for an hour of uptime.
  Its detail gives `at`, `source` (`systemd`, `cgroup` or `vmstat`) and `during` (the config of
  the attempt it cut short). Core raises `edge_oom_killed` at once (warning). It resolves when the
  condition ends.
- A kill mid-attempt also fails that attempt with stage `killed`. The `activation_failed` event
  raises `edge_activation_failed` naming the config. `have.activation` shows `retrying` or
  `blocked`, so the rollout status shows it too.

### A restart after a kill mid-attempt

The edge counts the attempts it didn't live through on the same targets (`state.json`
`killed`). Targets are the config id and the bundle and verdict-set heads. The object id isn't
used: it changes with every flush request and release offer.

- **What counts.** Every end of an attempt the edge didn't choose counts: a kill for memory, the
  watchdog, another signal, a reboot, or an end with no evidence either way. A stop by itself
  doesn't count: a clean stop, or an exit with a status (a critical task's failure).
- **After the first and the second.** The edge serves O and waits 5 minutes per kill. Then it tries
  again *step by step*. Each step of the plan is its own publication, and a revert undoes one
  publication at a time. These are the smallest peaks the plan has, which matters when the
  accounting drifted.
- **After the third.** The targets are refused until core sends others (`blocked`, stage
  `killed`). The edge keeps serving O. Three matches the revert's three tries before
  `recovery_unavailable`.
- **When the count ends.** It ends when the targets run, or when an attempt on other targets
  begins. A failure the edge lives through doesn't end it: the next attempt may kill it again.

A refused target isn't retried on a timer. It killed the edge three times, and a fourth try would
most likely kill it again. Any change the admin makes in core changes the targets and ends the
refusal, for example a smaller `bundle_budget_mib` or fewer bundles.

A start from disk the edge doesn't live through isn't counted. It runs the last complete
revision, and it already falls back to an older stored config only when that one can't run.
`edge_oom_killed` and `edge_crash_loop` report a loop there.

### Freeing RAM: nothing more is dropped under pressure

- **Unnamed resident bundles.** None exist outside an attempt: the config swap drops them. During
  an attempt, the bundles the target drops are still named by the running config and decide its
  queries until the swap (#70). Dropping them early would change answers, which the transition
  gate exists to prevent.
- **Replaced parts held past their deadline.** Queries in flight hold them. They are freed when
  those queries end, and the planner already counts them (`lingering`).
- **Caches.** The DNS answer cache (`cache.size_mib`, 8 MiB by default) and the lookup RAM tiers
  are bounded by the config. They are small beside the bundle budget. Dropping the lookup tiers
  would send a burst of calls to providers that may meter them. An admin can still drop both
  (`picket-edge flush-cache`).
- **The kernel.** On UniFi, `MemoryHigh` (640 MiB) already makes the kernel reclaim page cache
  (the cold pages are file-backed) before `MemoryMax`.

The edge's response to memory is the cautious retry above: the smallest peaks, for the targets
that killed it.

### Controlled reboot: no, on no platform

- The edge runs unprivileged (`User=picket`, `NoNewPrivileges`, only `CAP_NET_BIND_SERVICE`).
  Rebooting would need root or a polkit rule.
- On UniFi the device is the gateway, so a reboot takes down the whole network, not just DNS.
- A reboot doesn't make a target fit. The restart rules above end the loop without one.

An admin who wants a reboot can do it from UniFi.

### Memory reporting

Heartbeats carry `bundle_mem`: the memory the bundle budget accounts for now. Core stores it as
the series `bundle_mem` and charts it beside the edge process's RSS on the edge page ("bundles
(accounted)"). `picket-edge status` shows the following:

- `accounted`, `lingering` and `budget` beside `rss`;
- the cgroup's `events` and `pressure`;
- `killed` and `oom_kill`.

#29's measurement of `BATCH_RESERVE` against RSS can read these.
