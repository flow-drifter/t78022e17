# 0340: A start from disk that crashes

Issue: #2304. Related: [0230](0230-an-edge-out-of-memory.md) (crashes during an activation).

## Context

An edge that crashed while it started from its disk started the same way again, for ever. systemd
restarts it after a second, without a limit, and the connection to core starts only after the start
from disk. The home had no DNS, core showed only `edge_offline`, and no change in core could help.

## Decision

**Three crashes in a row lead one step further:**

| Crashes in a row | The next start runs |
|---|---|
| 0 to 2 | the newest stored config |
| 3 to 5 | an older stored config, whole (skipped when there is none) |
| 6 or more | nothing stored: the edge is closed |

**Closed, not open.** The owner's rule is that Picket closes when it can't protect. So there is no
step that answers DNS without the block lists. An older config also runs only with every bundle,
cold part and verdict set it names. (A set core hasn't built yet isn't waited for: those names are
looked up at the provider.) An ordinary start still leaves out a bundle it can't load, as before;
and so does an activation of what core sends, also the one that ends a fallback. This record doesn't
change that.

The edge keeps the bundle files of its newest config and the last head before it, not those of every
stored config. An older config whose files are gone is fetched from core if core is reachable and
still has them. Otherwise the edge is closed.

An older config can ask for less than the newest: a list or `enforce` added since isn't applied.
That is also what an ordinary start does when the newest config can't be built. The alert names the
older config's date and says so.

**Closed means no listener.** A SERVFAIL would tell clients more than silence, but the addresses,
ports and certificates are in the config that can't be loaded. The firewall rules, redirects and
block policies stay: without a config the edge doesn't connect to the helper or the controller.

**What counts.** `state.json`'s `start` marks a start. It is part of a write every start makes, and
one small write clears it. An end counts when the mark is still there and the end was a crash's
signal, a panic (exit status 101), the watchdog, systemd's start timeout, or a kill for memory
(whoever used the memory). An end without systemd's note doesn't count, unless the kernel's counts
show a kill for memory. A stop, an exit with another status (a full disk), a reboot or power cut, a
plain SIGKILL that the kernel's memory counts don't explain, and an update's trial don't count. An
end during an activation attempt counts for that attempt only. Another release starts its own count.

**The mark goes right before the config goes live**, not after. The listeners open once it is live.
A client that knows a query that crashes the edge could otherwise repeat it during the write and
take the newest config away. If that write fails, as on a disk that filled up since the start began,
the mark stays, and a crash of that run counts.

**The way back.** Nothing stored is deleted. Core's current config is tried at once, as any
activation, with 0230's limits; once it runs, the fallback is over. Without core, the start after a
fallback tries the newest config once more, and one crash leads back.

**Why no finer steps.** Finding the one bundle that crashes the edge needs a write before each
bundle's load, and more state. Leaving bundles out would open what they block.

## What this doesn't end

- A crash right after the config is live, in opening the listeners or loading their certificates. It
  may come before core is reached. No case is known. Counting it would let clients cause counted
  crashes.
- A crash before the mark is written, while `state.json` or the edge's own settings are read, or in
  what a closed edge reads too: its keys, `active.json`, `allows.json` and the UniFi assignment.
- A crash in opening the secrets core sent, on a closed edge: that comes before the attempt on the
  config is marked. No case is known.
- A crash that reboots the gateway. It looks like a power cut.
- Crashes systemd's note says nothing about, because it couldn't be written.
- A loop of exits with a status other than a panic's, such as a data directory that takes no writes.
