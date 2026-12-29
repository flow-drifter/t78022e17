# 0340: A start from disk that crashes or can't run

Issues: #2304, #2392, #2403, #2562, #2567. Related: [0230](0230-an-edge-out-of-memory.md) (crashes during an activation).

## Context

An edge that crashed while it started from its disk started the same way again, for ever. systemd
restarts it after a second, without a limit, and the connection to core starts only after the start
from disk. The home had no DNS, core showed only `edge_offline`, and no change in core could help.

## Decision

**After three crashes in a row the edge is closed.** It runs nothing it has stored, answers no DNS
and connects to core.

**Closed, not open.** The owner's rule is that Picket closes when it can't protect. So there is no
step that answers DNS without the block lists.

**No start runs an older stored config** (#2392), neither after crashes nor because the newest can't
run. Nobody would get DNS from it: the edge answers a client only by the assignment that core paired
with its newest config, and refuses everyone under another. Pairing the assignment with an older
config would let it grant profiles that config defines differently. An older config would also give
the firewall helper rules the newest one replaced: it could let through destinations that the newest
leaves to UniFi's block, or drop an IPv6 DNS reject. The edge stores one config. Core has any it
goes back to.

**A config is stored right before it goes live** (#2403), with the bundle heads it names, once
everything it needs is loaded. Stored afterwards, a crash in between would bring the config before
it back, without a block list that only the new one has. A new version of a bundle under the same
config is still recorded just after it goes live: a crash in between starts with the version before
it, and core's is loaded again. A config that can't be stored, as on a full disk, goes live all the
same, since it is the newest, and the write is tried again. A crash before that works brings the
config before it back.

**A stored config that can't run** without a crash closes the edge in the same way. It is tried
again after five seconds, then less often, up to once a minute, and whenever the SSD's state
changes. So one that waits for the SSD, the interfaces or the helper comes up by itself.
`edge_start_fallback` is raised at once for a config that can never run on this edge, and at the
first try after two minutes for one that waits. From then on the run's end doesn't count as a crash
at start. A damaged config stays named in `state.json`, so that the reason is still known after a
restart.

**A verdict set that can't be fetched doesn't stop the start.** If files of a lookup provider's set are
gone and core can't be asked for them, the config runs without the set, as it does without the SSD: the
provider is asked instead, about the query types in its scope, its fail mode decides when it can't
answer, and the set is loaded once core gives the files. A set that is invalid or doesn't fit the memory still stops the start. So does
a page, index or delta file that core has lost, unless the edge has a copy that it can't read just now.

**Closed means no listener.** A SERVFAIL would tell clients more than silence, but the addresses,
ports and certificates are in the config that can't be loaded. The firewall rules, redirects and
block policies stay: an edge without a config writes nothing to the controller and applies nothing
to the helper. It may ask the helper what it holds before it tries the stored config. If the config
that opens the edge again needs no helper, the edge then has the helper remove its rules, and asks
again until it has. The config doesn't wait for that.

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
the mark stays on the disk until a write works, and a crash of that run counts.

**A disk that takes no writes doesn't stop the start** (#2562), as when the data directory is full or
read-only. The home would have no DNS until someone frees space at the gateway, although all that DNS
needs is stored. What the start would write to `state.json` stays in memory, with a warning, and is
written as soon as the disk takes it:

- *The mark, and how the last run ended.* The third crash in a row closes the edge even if its count
  can't be stored.
- *The time that UniFi leases are judged by.* A run that stopped cleanly stores the time it had
  reached, and the next boot goes on from there without the allowance for a run that didn't. That
  boot has to note first that the time is no longer a stopped run's. If it can't, it judges leases
  by the same time all the same, so nothing opens in this run. A lease could last longer only if
  this run then ends before any write works, and the clock is set back at the next start as well.
  That is worth less than DNS for the whole network.

**Nor does it end DNS later** (#2567), when core renews the UniFi assignment's lease or names another
assignment. The edge goes on in memory under what core sends now, and stores it once it can. What a
restart would apply is kept right all the while:

- An assignment stays stored until the edge has the one that replaces it (#2870). Then its lease leaves
  `state.json`. If that write fails, its file is deleted, which
  works on a full disk.
- After a renewal that can't be stored, a restart applies the same assignment under the earlier end.
  If core made the lease shorter, the file is deleted as well.
- If the deletion fails too, as on a read-only disk, DNS goes on all the same. A change that can't be
  stored must not stop a home's DNS (#2870). A restart then has the assignment or the end that was stored
  last, and with it access that was taken away since, until the edge reaches core or that lease ends. On a
  full disk the edge can choose, and a restart has none. The edge tries both writes again every round. An
  assignment that core withdraws, or that another controller ends, stops at once here too, after a restart
  as soon as core says so.

**Core says so** (#2587). While `state.json` can't be written, the edge reports the condition
`state_not_saved`, from its first hello on, and core raises an alert. Requested changes
to UniFi and new redirect rules wait until a write works, since a restart couldn't tell which of them
it had made. An update usually waits too, since its handoff is written to the same directory.

If `secrets.key` is lost and a new one can't be stored, the edge starts without its secrets and says
so. The next start, or `secrets-key rotate`, makes the key. An unreadable `state.json` and a new
identity that can't be stored still end the start.

**The way back.** Nothing stored is deleted. Core's current config is tried at once, as any
activation, with 0230's limits; once it runs, the edge is open again. Without core, the start after a
closed one tries the stored config once more, and one crash closes the edge again. A closed edge
doesn't restart itself for that try: it would drop the connection it waits for.

**A closed edge takes an update.** A release that crashes with every configuration is replaced from
core, as nobody may be at the gateway. The updater checks that the new release runs what the old one
ran. Here that is nothing, so the trial is closed as well and loads nothing it has stored. Once the
updater confirms it, it tries core's configuration, and counts crashes and killed attempts from zero.
A trial that fails brings the old release back. An edge closed because its stored config can't run,
without a crash, doesn't take one: there a configuration that can run helps.

**Why no finer steps.** Finding the one bundle that crashes the edge needs a write before each
bundle's load, and more state. Leaving bundles out would open what they block.

## What this doesn't end

- A crash right after the config is live, in opening the listeners, loading their certificates or
  anything else it brings about there. It may come before core is reached, and as the config is
  stored by then, every start ends there again. Before #2403 the first such crash still brought the
  config before it back. No case is known. Counting it would let clients cause counted crashes.
- A crash before the mark is written, while `state.json` or the edge's own settings are read, or in
  what a closed edge reads too: its keys, `active.json`, `allows.json` and the UniFi assignment.
- A crash of a closed edge in what it does with core before the attempt on the config is marked:
  fetching the manifest, and applying its release offer, secrets, assignment and requests. No case is
  known.
- A crash that reboots the gateway. It looks like a power cut.
- Crashes systemd's note says nothing about, because it couldn't be written.
- A loop of exits with a status other than a panic's.
- Crashes at start while the data directory takes no writes. Neither the mark nor the count
  outlives the run then, so they don't add up, unless two in a row were stored before.
- What [0230](0230-an-edge-out-of-memory.md) leaves out: a load outside an attempt, and an attempt
  whose mark couldn't be written.
