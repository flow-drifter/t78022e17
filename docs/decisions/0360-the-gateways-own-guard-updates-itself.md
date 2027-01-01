# 0360: The gateway's own guard updates itself, on trial

Related: [0030](0030-release-mismatch-and-staging-failures.md) (the edge's own updates),
[0250](0250-production-upgrades.md) (what old releases must be able to do), #2357 (a guard that kept
networks from coming up).

## Context

An update of Picket brought the edge and the guards on access points up to date. The
`picket-unifi-guard` on the gateway itself stayed at the version somebody once installed by hand, and
nothing said so. A bad guard there does more harm than one on an access point: it can let the gateway's own
traffic out, cut Picket off from DNS and Core, or keep the networks from coming up at the next boot.

## Decision

**The guard updates itself; the edge only brings the release.** Once an edge has passed its own trial, it
downloads the signed guard of its release and asks the updater, which checks the signature as root and runs
`picket-unifi-guard update`. The trial and the way back are in the guard. So a guard installed by hand
with `update` has the same protection, it all works without the edge, Core or the Internet, and each release
can improve it.

**A version never judges itself.** The *proven* guard, the one installed before, prepares the update and
judges it, as a copy in a unit of its own (`picket-unifi-guard-update.service`). A guard becomes the proven
one with its first good boot. Until then a further update keeps the way back to the proven one. A guard
that somebody installed by hand meanwhile ends the trial and is the way back for the next one.

**The rules are never taken out.** `apply` replaces the chains of a table in one step, so between two
guards the kernel always has the rules of one of them. Nothing here runs `remove` or `uninstall`. If neither
guard starts, the rules loaded last stay, and Core shows an alert. At a boot there are none yet: if neither
guard can load its rules then, the gateway comes up without them, as it does without an update when the
installed guard can't. That takes a proven guard that worked at every boot before and now fails with
both the current `egress.json` and the copy.

**One boot is part of the trial**, because some faults show only there. In that boot the judge starts before
the guard and before UniFi's networks. It loads the proven guard's rules first, so the traffic is blocked
even if the new guard crashes or hangs. `apply` has two minutes for that, as in the guard's own unit, and gets
further tries for a minute; the networks wait for it, but not for ever. It then lets the new guard start and looks at the result some
minutes later. If that boot isn't shown to be good, because of a fault or because the gateway restarts again
before, the proven guard's files are back before the networks of the next one start.

**A guard whose rules are wrong is taken back within seconds.** Whether the gateway's traffic gets out, or
Picket's doesn't, is what the judge tries first, and it doesn't wait for that to get better. Units, networks and
the check have five minutes. After the first look a fault of the traffic counts if it is still there ten seconds
later, as UniFi replaces its tables now and then and the guard's watcher repairs that.

**A guard that has fallen back to its basic rules isn't updated.** An installation would end them, and with them
what lets the networks come up at the next boot.

**What counts as bad** is what was not wrong before the update: the guard's units, a LAN network without an
address, the guard's own check, a probe as another user that gets out (in monitor mode: that doesn't), a
probe as Picket that doesn't, and SNAT rules in UniFi without the exemption for Picket. After the boot it also
counts if the guard didn't start at the first try, or if its unit doesn't make UniFi's networks wait: without a
judge they would come up before its rules.
A missing Internet connection is no fault, and so a TCP connection of Picket's that only times out is none. But
a boot in which no probe had a result isn't a good one either: nobody has seen that the rules work. The trial
then stays open, with the way back. The guard's check, which runs every ten minutes, starts the judge as soon as it
passes with a result of its own probes, or finds a leak. The judge tests the traffic and ends the trial. If the gateway
restarts before that, the boot is judged like the first. A further restart during that boot takes the new guard back
too, but the edge may offer it again. An open trial holds nothing up: a further update replaces the guard on trial.

**Going back is the proven guard's own `install`**, which writes its units and its entries in the ledger. If it
can't read `egress.json` or the ledger any more, but can read their copies from before the update, those come
back, with the mode as it is set now. The copy also comes back if `egress.json` is gone, before any `install`,
as that would make a new one that enforces. So does the ledger's, at a trial's boot before the guard starts, as
that would make an empty one. If the disk is full, the copy of the new guard makes room for the way back.

**A guard that somebody switched off stays off**, also while the judge runs. The judge takes a unit that isn't enabled
for that, and looks again before it loads rules by a restart of that unit and after the last unit that it starts. A new
guard whose own `install` leaves its unit disabled is a bad one: the unit still runs a moment later, while whoever
switches it off stops it. The proven guard's files come back, as the new one wasn't shown to be good. The result is
always `interrupted`, so the edge offers that version again once the guard is on. What the judge saw before may come
from switching off, as a watcher that was stopped first. So it is only named in the reason. If the version is bad, its
next trial shows that. An `install` enables the units, so whoever switches the guard off during the second that the
judge's takes has to do it again.

**An attempt ends before it changes anything** if the old guard's check or watcher can't be stopped, as both
versions would then work on the same rules. Going back doesn't wait for that.

**Nothing restarts the gateway.** The trial waits for the next restart, whenever that is. Only if no LAN network
has an address after going back, and one had before the update, does the judge restart UniFi's network service, which
may have given up.

**A failed version isn't tried again** by itself, only the next one, or this one by hand. An installation that a
power cut interrupted is tried once more. A guard that somebody replaced by an older one
by hand stays, with an alert: `install` never overwrites the result of a newer version, and `update` refuses an
older one. One that is newer than the edge stays, so a downgrade of Picket
doesn't take the guard along, and `updates_enabled: false` stops this update too. The first installation
and the switch to `enforce` stay manual.

## The first update

A guard of 1.0.2 has no `update`. For that one step the new guard judges itself, but the rules at the boot and the
way back are still 1.0.2's. An edge of a release without this feature installs the first one that has it;
the new edge then asks for the guard's update.

## Smaller designs that don't do

- **`install` from the updater, and `install` of the old guard if the check fails**, misses what shows only at
  a boot, and a power cut in between leaves a mix.
- **The trial in `picket-edge-update`** leaves a guard updated by hand without protection. A downgrade of the
  edge would remove its units in the middle of a trial.
- **Going back through `boots.json`** takes three boots without a network, and asks the guard that may be the
  cause.
