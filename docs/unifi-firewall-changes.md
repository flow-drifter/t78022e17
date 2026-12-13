# Changing UniFi firewall rules on an Enforce network

In Enforce, picket-edge-helper inserts a jump to `PICKET-FWD` directly above each network's
block, in each address family. `PICKET-FWD` accepts destinations from eligible DNS answers.
Administrator denies below the block are re-checked first. They're copied into `PICKET-FWD` as
guards that send the packet back to the block. The helper reads both filter tables every two
seconds and again soon after UniFi writes its state file. It repairs the jumps and guards and
reports each network and family.

## What the helper refuses to do

A network gets no accepting jump in a family, and reports `unavailable` with a reason, when:

- that family's filter table can't be read, or a change to it can't be read back. Nothing
  learned from an earlier read is reported for that family until a read succeeds. The other
  family keeps its own results.
- no block refuses the network's traffic. The state is `no_block` and UniFi decides.
- on UniFi, a deny of all of the network's traffic isn't a Firewall Policy or an Object Manager
  block. A rule added by a script or by hand is never taken for the network's block, above it or
  below it.
- a rule below the block can't be re-checked by a copy:
  - a `MARK`, `CONNMARK` or other rule that changes what later rules match;
  - a deny with a rate limit, random sampling, address history or another stateful match;
  - a `RETURN` or a jump to another chain.

Monitor accepts nothing, so it keeps counting what would miss in these layouts.

DNS interception follows the same rule: a family whose nat table, or whose gateway addresses,
can't be read is reported unverified with the reason. Coverage proven earlier is never kept.

## Changes the helper can't guard against in between

Until the next pass, the kernel keeps the jumps and guards written for the old rules. A deny
that an administrator inserts below a network's block doesn't hold against a grant until then.
That's at most a few seconds while the tables can be read. It lasts longer if reads keep
failing. A rule that UniFi inserts while the helper is writing can also shift a new jump by one
position. The read-back moves it again and the network reports `unavailable` until it does.

When a deny must hold from the moment it exists, change rules in this order:

1. On the edge, run `picket-edge-helper disable`. It removes Picket's jumps and Picket accepts
   nothing. UniFi's blocks keep refusing the networks' traffic.
2. Make the firewall change in UniFi, in both address families if it applies to both.
3. Run `picket-edge-helper enable`. It reads both filter tables, places the jumps and guards for
   the new rules and reads them back. It then prints the state of each network and family under
   `fw_networks`. Check that each one is `active` with the expected `guards` count. An
   `unavailable` network gives its `reason` and stays without an accepting jump.

To change rules for only some networks, set them to Monitor in Picket first instead. Wait until
the edge has applied that, make the change, then set them back to Enforce.

Changes that only remove a deny, or only add rules above the block, need no such step.
