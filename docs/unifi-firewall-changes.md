# Changing UniFi firewall rules on an Enforce network

The helper verifies IPv4 and IPv6 independently. In Enforce it places a jump
to `PICKET-FWD` just before the network’s block and its logging rules. Inside
that chain it checks applicable administrator denies before accepting a
temporary destination permission. A matching deny sends the packet back to
the network’s block.

Give the block the action **Reject** and every connection state, and keep it below the zone's other
policies for the internet. *Block* protects the network just as well, but sends no reply, so refused
connections time out instead of failing at once. Picket raises a warning for it. With a block for only
some connection states, or without one as the last policy, Enforce opens nothing itself and the alert
is critical. It is a warning if a complete Block All above the other policies is sure to refuse
everything.

## Reading the result

Check `fw_networks` for each network and address family.

- `active` in Enforce means the helper verified the placement and the required
  checks on the last pass.
- `no_block` means there was no matching block. The helper leaves destination
  access to UniFi and plans no accepting jump.
- `unavailable` means the helper could not establish safe placement. Inspect
  the reason. A failed table read or an unverified update can leave earlier
  rules in the kernel. The last successful report cannot establish current
  coverage.

An unrecognised deny covering the entire network can make placement
ambiguous. So can a later rule that changes a packet mark, consults a rate
limit or address history, samples packets, returns to the calling chain or
jumps to another chain. The helper withholds a new accepting jump in these
cases. Monitor can count misses without granting access. An existing UniFi
block still applies in Monitor and Off.

Check DNS interception separately. Redirect proofs never reuse cached gateway addresses, so an
unreadable NAT table or any failed address read immediately withholds redirect proof even when
the destination block stays active. For filter scopes (source-scoped destination blocks and IPv6
DNS reject proofs), the helper refreshes gateway addresses every 60 seconds on filter-only
re-assert passes and may reuse cached addresses for up to 180 seconds (inclusive) after a failed
refresh; past 180 seconds without a successful address read, those filter scopes become
unverified too.

## Editing rules safely

On legacy `iptables` hosts the helper watches `/run/xtables.lock` and normally
checks the tables within about a second of a firewall change, with a 10-second
backstop if a notification is missed; when the watch is unavailable, unhealthy,
or on `nf_tables` hosts, it checks every two seconds. A new deny below a block
can be skipped by an existing permission until the next successful repair.
An edit made during a repair can also shift the jump. There is no fixed
upper bound on this interval if reads or updates keep failing.

When a deny must take effect immediately, arrange local management access
and complete the following steps. These steps stop new connections from
using Picket's temporary permissions; already-established connections can
continue under conntrack (`RELATED,ESTABLISHED` rules in UniFi's zone
chains and `PICKET-FWD`) until they close or their tracked states are
cleared.

1. On the gateway, run `/data/picket/bin/current/picket-edge-helper disable` as root. This affects every network.
   Confirm the helper reports disabled, there are no pending removals and
   the jumps have been removed in both families. Leave the UniFi blocks in
   place. If the command lists `persist` as pending, it couldn't store the change,
   which then holds only while the helper runs: keep it running and correct the
   cause, such as a full disk. The helper tries again by itself. Reboot or update
   only once `persist` is no longer listed.
2. Make the firewall change in UniFi. Check both address families.
3. Run `/data/picket/bin/current/picket-edge-helper enable`. Check for pending repairs, then check
   `fw_networks` for each expected block, state and guard count. Investigate
   any unavailable family before relying on enforcement.

For a change affecting only selected networks, switch those networks to
Monitor first. Wait until the edge confirms the change and verify the
accepting jumps are gone. Restore Enforce after updating UniFi, then wait
for the edge to confirm the change, check there are no pending repairs and
verify `fw_networks` reports `active` with the expected block and guard
count in both address families before relying on enforcement.
