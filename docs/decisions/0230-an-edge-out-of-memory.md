# 0230: An edge out of memory

Issue: #56 (split out of #23). Related: [0180](0180-object-level-activation-and-the-revert.md), [0190](0190-exact-membership-and-safe-activation.md),
#29 and #88 (whether `BATCH_RESERVE` covers accounted memory against RSS: it isn't meant to;
`docs/edge-activation.md`, "What the budget counts").

## Context

The activation planner budgets the memory it accounts for (`bundle_budget_mib`, `BATCH_RESERVE`).
Nothing handled an edge the kernel kills anyway: through accounting drift, other processes on the
gateway, or the unit's `MemoryMax` (768 MiB then).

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
  current Debian have. `ExecStopPost` also runs after a start that failed early, so `note-exit`
  doesn't replace a note still there: that note is the end of the last run that got far enough
  to read it. There are two exceptions. A note saying a run stopped by itself gives way to any
  kill: a run that stopped by itself left no attempt marked, so nothing is lost. And any note
  gives way to a kill for memory, which would otherwise go unreported. An attempt the first run
  left marked is still counted, now as a kill for memory. A start reads the note before it
  records itself, so a start that dies in between finds the same note next time.
- Core keeps at most 256 conditions of a hello and cuts only the kinds with the most. `oom_killed`
  is one of its kind, so a welcome counts as delivery when the hello held it.
- **The attempt mark.** Before each attempt, `state.json` records it (`attempt`). That happens
  before the target's config is fetched and parsed, since a parse can run out of memory too. The
  mark carries the kernel's out-of-memory kill counts: the unit cgroup's `memory.events`
  `oom_kill` and `/proc/vmstat` `oom_kill`. The mark is cleared when the attempt ends, and by a
  clean stop before anything else. A mark found at start means the run ended mid-attempt. The
  kernel's counts are read only where systemd couldn't say how the run ended: there is no note,
  or the note gives a plain `SIGKILL`, which is how cgroup v1 reports an out-of-memory kill. Then
  a count that grew in the same boot says the kill was for memory. A watchdog stop or a crash
  stays what the note says, whatever else the kernel killed meanwhile.
- **A trial.** While an update is on trial, `state.json` isn't written, so a start leaves the note
  in place. After a rollback the previous release reads and reports it. If the trial is confirmed,
  the note is removed right after `state.json` is saved with what it said.
- **A rollback.** A start sets aside a note or mark that another release outlived. A rollback to
  a release without them leaves them behind and lives on. A note records the release that had
  bound its listeners when the run stopped (`ready_version`). It doesn't record the release of
  its own helper, which during an update is already the new one. A mark records the release
  that made the attempt. Either is set aside when another release has bound its listeners since.
- **Another release counts from zero.** A start drops a count of killed attempts, and so a refusal,
  that another release made, in an update as in a rollback. The new release may be the one that
  doesn't die of those targets any more. If it does, it is held back as before, after three kills
  of its own.

PSI is not a kill signal. `status` shows memory pressure, with the cgroup's `memory.events`, for
diagnosis.

### Reporting

- A start that found a kill for memory holds the condition `oom_killed` for an hour of uptime.
  Its detail gives `at`, `source` (`systemd`, `cgroup` or `vmstat`) and `during` (the config of
  the attempt it cut short). Core raises `edge_oom_killed` at once (warning). It resolves when the
  condition ends.
- Core raises condition alerts only from a hello or a heartbeat, not from the condition's log
  record. The start sets the condition before any hello goes out. Core applies a hello's
  conditions before it sends its welcome, so the welcome is the receipt. A heartbeat sent is no
  proof, because core can drop or rate-limit it. Until a welcome arrives for a hello that carried
  the condition, every start holds it again. A restart, or an hour without core, therefore
  doesn't lose the kill. Once delivered, the condition holds for another hour of that run, so an
  alert core raises late doesn't resolve at the next heartbeat.
- A kill mid-attempt also fails the next attempt on those targets with stage `killed`.
  - The failure names the config when the config changes. Otherwise it names the first bundle or
    verdict set whose head changes. So `edge_activation_failed` stays open until that head or its
    replacement runs, or core no longer names one for the edge, not just until a heartbeat names the
    same config.
  - `have.activation` shows `retrying` or `blocked`, so the rollout status shows it too.
  - Another object with the same targets (a flush request, a release offer) reports nothing new.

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
- **When nothing is held.** The edge doesn't hold back targets it already serves, judged as their
  config takes them, and only when nothing of them is left to load. A pending revert, detached
  verdict sets, or parts waiting to load all mean the targets aren't fully served yet. Parts that
  no usable SSD keeps out don't count: nothing loads those until there is an SSD. A kill can come after their config swap, or an older release can run them
  meanwhile; their count then just ends. A kill in an attempt that *began* with them served is
  the exception: nothing was to change there, so it is counted and held like any other kill. The
  edge doesn't wait while a revert is pending either, because only an attempt retries the revert.
- **A refusal holds even over a leftover.** A start from disk may serve a leftover, a bundle
  left out or an older head. A refusal then keeps that leftover until core sends other targets,
  instead of retrying the targets that killed the edge three times. The leftover is safe for both
  revisions, labelled, and the refusal is alerted, so the admin decides.
- **A refusal holds every round.** Not just for the object it was made on: an object core can't
  serve in between doesn't clear it.
- **Where the hold sits.** The target is known from the manifest, so the hold comes before the
  config is fetched or parsed.
- **A mark that can't be written** doesn't stop the attempt. Otherwise a `data_dir` that takes no
  writes would keep the edge from ever converging, which is worse than going without this
  protection while it lasts.
- **The staged group.** "Step by step" doesn't split it. Its changes must go live together, so a
  staged step's peak is the same in a cautious attempt.

A refused target isn't retried on a timer. It killed the edge three times, and a fourth try would
most likely kill it again. Any change the admin makes in core changes the targets and ends the
refusal, for example a smaller `bundle_budget_mib` or fewer bundles. So does another release.

What this leaves out:

- **Loads outside an attempt** aren't counted: the storage follower loading a cold part or a
  verdict set once the SSD passes its checks. A kill there is reported (`oom_killed`, from
  systemd's note). It isn't held back, though, because there is no target to refuse.
- **A start from disk the edge doesn't live through** has a count of its own:
  [0340](0340-a-start-from-disk-that-crashes.md).
- **A kill whose target core replaced while the edge was down** is reported only as
  `oom_killed`, and only when the kill was for memory. Other causes are counted against targets
  that are no longer sent.
- **A target that only removes a bundle or verdict set** names the config in its hold. Its alert
  then resolves at the next heartbeat, though the status stays `blocked`. A removal is the least
  likely change to run out of memory.

### Freeing RAM: nothing more is dropped under pressure

- **Unnamed resident bundles.** None exist outside an attempt: the config swap drops them. During
  an attempt, the bundles the target drops are still named by the running config and decide its
  queries until the swap (#70). Dropping them early would change answers, which the transition
  gate exists to prevent.
- **Replaced parts held past their deadline.** Queries in flight hold them. They are freed when
  those queries end, and the planner already counts them (`lingering`).
- **Caches.** The DNS answer cache (`cache.size_mib`) and the lookup RAM tiers are bounded by the
  config. The answer cache is 8 MiB by default, small beside the bundle budget, but the config
  accepts up to 1 GiB. A size near the unit's limit is a config problem, which validation should
  catch; dropping the cache under pressure is the wrong place to deal with it. Dropping the
  lookup tiers would send a burst of calls to providers that may meter them. An admin can still
  drop both (`picket-edge flush-cache`).
- **The allocator.** glibc can keep freed heap in its arenas, so RSS can stay above what is
  accounted. Trimming it between the steps of a cautious attempt (`malloc_trim`) would need
  `unsafe`, which the workspace forbids, so it isn't done. The unit fixes glibc's mmap threshold at
  256 KiB (`MALLOC_MMAP_THRESHOLD_`), so freed shards go back to the system without code. This
  record first rejected that, because it didn't lower RSS across #88's cases. Those bundles were
  small. With two full-size bundles, 13 of 16 edges without it got stuck or were killed within
  eight updates, and none of 16 with it (#1752, `docs/benchmarks/edge-allocator.md`).
- **The kernel.** On UniFi, `MemoryHigh` already makes the kernel reclaim page cache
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

They show how far RSS sits above the accounted bundle memory. The cgroup's events and pressure
stay in the local status. Core gets what it alerts on: the kill, and the activation it cut short.
