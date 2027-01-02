# 0420: Lookup modules as processes of their own

Issue: #2993. Builds on [0400](0400-download-modules-as-processes.md) (the plugin as a process), [0380](0380-modules-that-can-be-missing.md)
(a module that can be missing) and [0410](0410-uploading-plugins.md) (uploading). Measurements: [lookup-modules-as-processes](../benchmarks/lookup-modules-as-processes.md).

## Context

A download plugin is started for each check. A lookup has to answer in milliseconds, and many are under way at once, so
starting a program for each isn't an option. And a lookup carries a name that somebody looked up.

## Decision

**One process for each module, which stays.** It is started by the first lookup and answers those of all providers of the
module, up to 64 at once. Answers come in any order. After 10 minutes without a lookup it ends, so a plugin that nobody uses
any more takes no memory. The next lookup starts it again, which takes about 2 ms.

**One task in Core owns the process,** its calls and its questions. A lookup's time limit is the caller's, as for a built-in
module, and includes the way to the plugin. A caller that stops waiting holds up nobody: the plugin is told, and an answer that
comes too late is dropped. Requests and DNS queries of the plugin are Core's, on the provider's own route, as in 0400.

**A plugin is asked after the answer only.** The gateway doesn't run plugins. Saving a profile that attaches one
`before_answer` is refused, and Core's rules check it, not only the console.

**No call is no failure.** Three outcomes are kept apart:

- *The plugin was asked and failed* (a crash, a hang, an error of the module): the lookup has no answer. It is never taken for "not
  listed" and isn't stored. It counts for the provider's breaker, and as one of the name's attempts
  (`after_answer_max_attempts`). So a name that crashes the plugin is given up after its last attempt.
- *Nothing was asked* (the plugin is missing, in the pause after a crash, or has 64 lookups under way): the name waits, without
  losing an attempt, and the provider's health isn't touched. While the plugin is missing or in its pause, the queue leaves the
  provider's names where they are, as for a provider that is paused. So names that wait for weeks cost no writes, and an upload
  has them asked at once.
- *The provider refused* (rate limit, credentials): as for a built-in module.

**A crash ends all open lookups.** The next process waits 1 second after the crash, then 2, 4, up to 5 minutes, until one has lived for
10 minutes or ended as it should. A name that crashes the plugin can take others with it, those of its batch each time, up to
the last attempt. They are asked about again with their next query.
Between its starts a plugin that keeps crashing is asked nothing, so the breaker might never open. So three processes in
a row that ended without answering anything count as a provider that is down, with the alert that this has.
One that answers and crashes on gets an alert of its own (`plugin_crashing`, #3147) once the pauses are at their longest, until a
process has lived for 10 minutes. While that one is open, its crashes don't also count as a provider that is down; an open breaker still
does. The alert has no name that was looked up, and nothing of the plugin's log.

**A sign of life after a timeout.** When a lookup runs out of time, the plugin has 5 seconds to answer a ping. A module that waits for its
service answers; one that blocks all four threads doesn't, and is ended. Without a timeout nothing is pinged.

**Names stay out of what others keep.** What a lookup plugin writes to stderr can hold them. Its lines go into the log that Core has in
memory for Diagnostics, which administrators read, and never to Core's own stderr, which journald or Docker would keep, whatever the
level. The same goes for its failed calls. The error of a lookup that a crash ended leaves them out, as such an
error can get into an alert.

**Stored answers, uploads and removal** work as for download modules (0380, 0410). The answers (batch size, self-test) are in the rows of
the lookup providers. The plugin is asked about a configuration with placeholders for the secrets. An
upload replaces the module without losing lookups: those under way end with the old process. A lookup module doesn't name the hosts it asks, so
the summary of an upload can't warn that a provider moves to another one, as it does for downloads.
Answers that are already in the lookup cache stay after an upload of another build, until they expire or somebody clears the
provider's cache. A lookup plugin can't take the place of a built-in module, as a download plugin can (0430).

## Not chosen

- **Plugins on the gateway.** It has less memory, its helper is privileged, and a lookup before the answer delays every query. A module for
  that is linked into the edge.
- **A process for each provider.** Two providers of a module would take twice the memory, and nothing separates them better: a
  plugin is trusted.
- **Several processes for each module.** Async lookups wait for the network, not for the processor. The benchmark shows no need.
- **A new kind of error for "nothing was asked".** The one for a missing route has the same meaning to everything that reads it.
