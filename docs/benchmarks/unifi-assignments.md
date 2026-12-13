# UniFi assignments and DNS performance

## Comparison plan

Keep the same build profile, dataset, traffic mix, cache warm-up and query rate
on the baseline and proposed revision. Run the workload harness at least three
times on each revision. Compare medians and report variation. Run a second
comparison with one simulated controller, two sites, 100 clients per site,
ten groups, five networks and a five-minute reconciliation period. Include a
quiet interval, client moves, an unavailable controller and a reconnect. Capture
the number and maximum concurrency of controller requests in the simulator.
Measure the edge and Core separately.

## Proposed rollout limits

| Measurement | Limit for the simulated inventory |
| --- | --- |
| Idle CPU added per process | 0.02 CPU cores averaged over 15 minutes |
| Loaded CPU added per process | 0.05 CPU cores at 500 queries/s |
| Peak resident memory added | 32 MiB per process |
| Steady DNS p99 increase | At most the larger of 10% and 50 µs |
| DNS requests lost due to collection | Zero |
| Synchronous requests to the controller from a DNS query | Zero |
| Concurrent requests across all sites, including writes | One |
| Periodic reads without changes | At most 20 per site per five minutes, excluding initial capability checks |

Count recovery and movement reads separately. Compare a fixed input trace at
idle and under load. A higher DNS query rate alone must not increase requests
to the controller. Check verifier expiry without treating a policy refusal as
a dropped DNS request.

## Initial measurement

Three quick runs of the workload harness at `21160ec6` answered 500 queries/s
each. The median steady DNS p99 was 127 µs (123–235 µs). The slowest run also
started under considerably higher system load. Repeat under comparable load
before attributing a change to the assignment code.

| Baseline, median across runs | Core | Edge |
| --- | ---: | ---: |
| Steady mean CPU, cores | 0.02 | 0.02 |
| Steady peak resident memory, MiB | 88.0 | 31.7 |

Three more release runs at `c9064e7f` used the same seed and quick profile.
Each revision used its own workload harness because the metrics listener
changed. Steady DNS p99 was 121 µs (112–137 µs). The harness flagged CPU
contention in the first run. Median steady CPU stayed at 0.02 cores for
each process. Median steady peak RSS was 89.1 MiB for Core and 32.6 MiB
for the edge, increases of 1.1 and 0.9 MiB respectively.

The quick workload has no controller. It cannot validate the inventory budget
or establish the cost of refreshing assignments.

See the [controller capability checks](unifi-network-api.md) for the limits
of the network observations.

## Collection overhead

Two concurrent debug runs used Core at `9d104351` and the edge at `74968963`.
Each had a standalone DNS listener and two additional edges. One enabled
collection on the standalone edge for the two simulated sites above. The
other left collection disabled. The load was a repeated UDP A query to the
standalone listener over loopback, with three 30-second samples at 500
queries/s after warm-up, followed by 15 minutes idle.

| Measurement | Collection off | Collection on |
| --- | ---: | ---: |
| Idle CPU, Core / collector in cores | 0.0017 / 0.0005 | 0.0019 / 0.0006 |
| Loaded CPU, Core / collector in cores, median | 0.0447 / 0.0440 | 0.0457 / 0.0453 |
| Peak RSS sampled each second, Core / collector in MiB | 114.0 / 48.8 | 115.0 / 50.6 |
| Loaded p99, median in µs | 169.3 | 204.0 |
| Loaded p99, range in µs | 149.7–199.2 | 175.1–211.9 |
| Successful replies during load | 45,000 | 45,000 |

The simulator counted 14 requests at startup, zero during the load and 42
during the three idle refreshes. At most one request was in flight. In a
separate check, both integrated edges refused unverified local TCP and UDP
sources without a controller request. An authenticated hint triggered a
fresh read and left both unchanged assignment IDs intact.

These observations fall within the proposed limits for collection. The
timing samples exclude a simultaneous refresh and do not measure profile
selection on an integrated edge or the cost of fetching port history and
images. Repeat the comparison after integrating those paths.

A repeat with the network policy and port history readers enabled used
the same load, a simulated empty timeline and NAT list, and no icon downloads.
The controller received 60 requests during the three idle refreshes and
none during load. Concurrency peaked at one. The samples again exclude a
simultaneous refresh.

| Measurement | Collection off | Collection on |
| --- | ---: | ---: |
| Idle CPU, Core / collector in cores | 0.0015 / 0.0005 | 0.0016 / 0.0005 |
| Loaded CPU, Core / collector in cores, median | 0.0500 / 0.0483 | 0.0493 / 0.0490 |
| Peak RSS, Core / collector in MiB | 115.7 / 50.1 | 119.1 / 50.8 |
| Loaded p99, median in µs | 195.4 | 193.8 |
| Loaded p99, range in µs | 194.1–197.0 | 186.4–202.7 |
| Successful replies during load | 45,000 | 45,000 |

## Integrated DNS over virtual Ethernet

At `3d487523`, two simulated sites and three edge processes shared a Core
instance. Two edges received assignments. The third served as a standalone
control. A client in another Linux network namespace used the same virtual
Ethernet link to reach the standalone and integrated listeners. After 500
warm-up queries per listener, three 30-second samples per listener alternated
in pairs at 500 UDP queries/s.

| Debug build, with concurrent tests | Standalone | Integrated |
| --- | ---: | ---: |
| DNS p99, median in µs | 223 | 290 |
| DNS p99, range in µs | 208–252 | 226–292 |
| Median CPU, Core / edge in cores | 0.0499 / 0.0539 | 0.0539 / 0.0676 |
| Highest sample-end RSS, Core / edge in MiB | 116.0 / 49.5 | 116.0 / 51.6 |
| Replies / requests | 45,000 / 45,000 | 45,000 / 45,000 |
| Controller calls during the samples | 0 | 0 |

The 67 µs difference exceeds the 50 µs budget in this debug run. The
sample-end RSS observations cannot establish a peak memory bound.

A separate functional check used UDP and TCP over IPv4 and IPv6, two
networks and two edges. The same 16 decisions held across a cold restart
with the simulated controller unreachable and the last assignment still
valid. After deliberate controller removal reached both edges, all 16
queries were refused. On a restricted network, changing the neighbour
binding to another MAC at the same address lost the original group grant.

The same comparison with optimized binaries built at `c9064e7f` gave the
following results, again alongside the Rust suite.

| Release build | Standalone | Integrated |
| --- | ---: | ---: |
| DNS p99, median in µs | 102 | 85 |
| DNS p99, range in µs | 61–124 | 66–143 |
| Median CPU, Core / edge in cores | 0.0223 / 0.0130 | 0.0230 / 0.0130 |
| Highest sample-end RSS, Core / edge in MiB | 71.4 / 28.8 | 70.8 / 30.2 |
| Replies / requests | 45,000 / 45,000 | 45,000 / 45,000 |
| Controller calls during the samples | 0 | 0 |

The median stays within budget. Variation between runs exceeds the difference
between medians. These samples measure steady policy only.

Under a separate continuous 500 queries/s load at `3d487523`, adding an
unrelated group binding caused 68 refusals in 22,500 requests. The edge
reported a missing assignment for 136 ms while replacing the old revision.
Check continuity during activation separately from steady DNS latency.

Repeating the same virtual Ethernet test at `a37ede3d` returned 22,500
successful replies and zero refusals. The replacement reached the edge
during the load without a missing-assignment warning. All 30 queries before
and all 30 after the run succeeded. This check changes only the assignment
while the active configuration remains the same.

## Standalone network rules

At `a37ede3d`, one standalone edge with a local client rule covering two
networks selected the intended profile for four source addresses across
two clients. All eight combinations of link, family and transport succeeded
both before and after restarting the edge with Core unavailable. No UniFi
controller was configured.

A separate test set the per-device rate to one query per second, with the
minimum burst of 300. The first routed source using the shared rule got
300 successful replies and 10 refusals. The second routed source received
eight refusals on its first eight queries. A directly connected client
with a known MAC using the same rule received eight successful replies.
The range correctly chose a profile but also shared a rate limit between
routed sources whose MACs the edge could not see.

At `8aaa5cf5` the first routed source again received 300 successful replies
and 10 refusals. The second routed source and the directly connected
client each received eight successful replies. The shared rule selected the
profile while each source had its own limit. All eight standalone checks
also passed before and after a cold restart without Core or a controller.

## Packet checks in isolated namespaces

At `0afa57ca`, the debug helper ran with iptables-nft in a private network
namespace. Two dual-stack networks shared a zone chain with separate
source-scoped blocks. One destination had an earlier administrator
exception. A second had a later administrator deny. A third was subject to
the network block alone. After warming neighbour discovery, a client on
each network sent one echo request per destination and family at each step.

| Step | First network could reach | Second network could reach |
| --- | --- | --- |
| Enforce, empty sets | Exception | Exception |
| Grant second and third destinations on both networks | Exception and third | Exception and third |
| First network in Monitor | Exception | Exception and third |
| First network Off, second in Monitor | Exception | Exception |
| Enforce on both | Exception and third | Exception and third |
| Disable helper rules locally | Exception | Exception |
| Enable helper rules locally | Exception and third | Exception and third |

All 84 outcomes matched. The grants came through the helper’s normal
socket. This checks packet ordering for these particular blocks and
modes. The separate opt-in Rust kernel test still expected empty
per-network status at this revision.

In a second namespace experiment, two running edges received assignments
through Core from a simulated HTTPS controller. Rules installed directly
in the namespace redirected port 53 to a running listener. All eight
combinations of gateway or off-network destination, TCP or UDP and IPv4
or IPv6 returned the expected DNS answer. Moving the target to the other
edge’s port made the old target fail both coverage checks. All eight
queries succeeded again at the new target. Removing the IPv6 rules left
IPv4 coverage intact and all four IPv4 cases passed. Removing IPv4 left
both families uncovered. There were zero controller requests during these
20 queries. Provisioning through a real controller and automatic listener
retirement were outside this experiment.

## Managed DNS redirect exercise

At `bdcaa93d`, Core, two edges and the helper ran with two sites and a
simulated HTTPS controller. The fixture translated the controller writes
into kernel DNAT rules in a private network namespace. The client was in a
separate namespace. A wildcard listener served both address families.

| Change | Controller operations | DNS result |
| --- | --- | --- |
| Enable Manage on one network | Two creates | 8 of 8 replies |
| Move the listener to a different port | Two updates using the original rule IDs | 8 of 8 replies |
| Turn redirection off | Two deletes | Both rules removed |

Each set of eight covered TCP and UDP over IPv4 and IPv6, addressed to the
gateway and to a destination outside the network. For the first two rows,
both the controller readback and the helper’s coverage check succeeded.
Deletion in the fixture preceded Core learning that cleanup had finished.
The fixture exercises the application and kernel paths. The request body
still needs verification against the supported controller firmware.

Two failure cases at that revision are important for regression testing.

- When the controller accepted the new IPv4 port but refused the IPv6 change,
  the old listener initially answered the remaining IPv6 traffic. Within
  about ten seconds IPv6 stopped working while IPv4 continued. Retiring
  the old port requires proof for every affected family and network.
- With separate listeners bound to the network’s IPv4 and IPv6 gateway
  addresses at the same port, the edge offered only the IPv4 target.
  Each family needs its own check of the bound listeners.

## Overlapping source addresses

At `e70c7593` the helper reported Enforce active on two interfaces with
separate UniFi blocks. Each of two client namespaces had the same additional
source address. A third namespace recorded the datagrams it received,
so the test did not depend on the return route. Both clients could reach
an administrator exception. Neither reached the blocked test destination.

After a single helper grant for that source and destination, the receiver
got datagrams from **both** interfaces. The experiment reproduced the
problem independently over IPv4 and IPv6. The helper grant identified
the address pair only. Isolation requires proving that only the authorised
link can use a grant, or withholding it when the source is ambiguous.

Each per-device entry now names the interface it is granted on, and each
protected interface has its own kernel set, matched only on traffic that
interface receives. The helper refuses an entry without an interface. The
helper's kernel test (`apps/picket-edge-helper/tests/kernel.rs`,
`kernel_grants`) repeats this experiment with Debian-style rules. A grant on
one client's interface lets only that client reach the blocked destination,
over IPv4 and IPv6, and nothing remains for it after the address moves or the
interface stops being protected.

Repeating the original experiment with the per-interface helper and a
simulated UniFi layout allowed only the authorised sender through in both
families. The administrator exception stayed reachable from both links.
A separate restart test interrupted removal after saving the new policy,
leaving kernel entries behind. Re-enabling that interface originally
restored its old permissions. Clearing its abandoned sets before activation
removed those entries and preserved the other interface's grants.

## A move ahead of the inventory

A simulated controller reported a wired move only in the port timeline.
The regular inventory continued to report the old port. A new neighbour
triggered a refresh. An IPv4 UDP query before the move and an IPv6 TCP
query after it kept the same device key and applied assignment. After
both queries arrived, Core returned the original port for the earlier
query and the new port for the later query. The earlier observation had
history coverage. The later query was beyond the last read, so Core
marked the new location stale and showed an explicit gap. The controller
saw at most one concurrent request across both sites.

## Delayed feed alerts

With Core at `436619d5` and the edge at `8aaa5cf5`, two clients asked for
the same name on the first edge. One also asked on the second edge. Each
query had a different pair of edge and device keys. After stopping the
edges, the test restarted Core with its clock advanced and added the name
to the profile’s manual block feed.

At both 24 and 48 hours, the three records produced **one** alert with a
count of three. Its saved context described just one device. The 48-hour
test used two labelled switch ports. The alert showed only the first
port, marked stale because collection stopped before a later observation
could confirm coverage. At 96 hours the three queries were outside the
log API’s window and the alert still returned the same context. This
checks visibility after expiry, independently of physical deletion.

After grouping by device and edge, the same experiment at 24, 48 and
71 hours produced three alerts in each run. Each had a count of one, its
own edge and device, and evidence from only that pair. All three showed
the original labelled port with stale confidence. At 96 hours each saved
context was unchanged and the query API returned none of the three records.
A separate provider test keeps device-free answers in their own alert.

## Gateway and controller recovery

At `fe5f62f3` the helper ran in a private network namespace with a simulated
UniFi gateway block, a LAN client and a separate uplink. Under Enforce the
gateway reached the granted destination in each family. An administrator
deny still blocked a second granted destination. A third destination
without a grant stayed blocked. The forwarded client could not use the first
gateway grant. After the management endpoint stopped responding, the
watchdog removed Picket’s gateway rules. Restoring the endpoint and
restarting the helper left both families rolled back.

A separate run at `d6e7f266` followed rollback with a helper restart,
a switch to Off and a changed set of management endpoints. The next
Enforce request still left both families rolled back. Monitor verified both
families and cleared the saved rollback. A subsequent Enforce request
succeeded.

A separate test mapped a profile to the gateway tag on one of two edges.
The trusted local owner received answers on that edge alone. The test then
opened a DNS resolver socket under the same owner. All four immediate
queries (TCP and UDP, IPv4 and IPv6) returned REFUSED, as did the next
four after 2.5 seconds. A LAN client still received its own answer.
All four local queries succeeded again after the resolver closed and the
owner information refreshed.

In a simulated controller, a NAT rule without an ID caused reads for both
families to fail. Returning a valid administrator rule covering the same
traffic then produced a conflict in both families. The controller saw no
writes in either case or when redirection was switched off.

A separate edge and helper ran under different user IDs in a private
namespace. After both redirects were verified, eight DNS probes reached
Picket over both transports and families, for gateway and external
destinations. A second resolver answered with NXDOMAIN on the gateway’s
port 53 so the test could distinguish it from Picket. The test killed the
edge and stopped Core and the simulated controller.

| Local recovery step | Four gateway probes across UDP, TCP, IPv4 and IPv6 |
| --- | --- |
| Before outage with both resolvers available | Four Picket answers |
| Edge, Core and controller offline | All unreachable |
| Local DNS bypass on | Four NXDOMAIN replies from the second resolver |
| Restart helper | Four NXDOMAIN replies from the second resolver |
| Local DNS bypass off | All unreachable |

The existing redirects stayed in place. The helper reported both families
uncovered during bypass. After bypass ended, the helper could verify the
rules even though the listener was down. Check the edge’s availability
separately from the firewall rules.

With the same user separation and a wildcard listener, a second run
moved the listener to a new port. The controller updated both rules by ID.
All eight probes succeeded on each side of the move. Turning redirection
off deleted both rules and cleared the outstanding cleanup in Core.

With separate listeners for the two families, four direct probes and all
eight redirected probes succeeded. In a second run the simulated
controller accepted the IPv4 change but refused the IPv6 update. Eight
rounds of eight probes all succeeded, including four rounds after restarting
the edge while IPv6 still used the old listener. The new configuration
did not gain verified coverage during the partial update.

Replacing the controller suspended the network policy and its DNS profile
binding. No rule was written until confirmation under the new controller.
A policy for a network absent from the new read could still be turned off.

A same-port test started with separate IPv4 and IPv6 listeners. It changed
the IPv4 listener from a specific gateway address to an interface-restricted
wildcard and back. After each change the kernel showed the requested TCP
bind and all eight redirected probes passed across both address families.
The test checked each completed change and did not measure the interval
between closing and reopening the overlapping sockets.

## History expiry under load

A disposable SQLite database used the schema and five retention rules from
`7e2c48b4`. The synthetic history included devices that left and returned,
replaced controller generations and sites where collection had stopped.
The cutoff was seven days. Each statement removed at most 5,000 rows.

| Topology rows | Address rows | Membership rows | First pass | Second pass |
| ---: | ---: | ---: | ---: | ---: |
| 160,000 | 113,000 | 48,000 | 3.8 s | 0.07 s |
| 540,000 | 377,000 | 163,000 | 21.9 s | 0.08 s |

With 160,000 topology rows, the final rows matched an independent model.
A repeat with 997 rows per statement checked every deletion. Rows at the
cutoff survived. So did the starting state and the last address snapshot
of each device still in use, even when a newer port event preceded the
cutoff. The larger run measured time only.

The final row for a departed device can survive until the next hourly
pass when the preceding rows disappear in the last batch. Subsequent
passes deleted nothing. The larger run averaged about 175 ms per topology
delete statement. Total cleanup time spans many separate transactions.

## Controller write revocation

At `7e2c48b4`, a fixture held the first of two membership updates in flight
while the edge activated a configuration that either disabled writes or
changed the controller endpoint. Core's separate write grant stayed on.
In both cases the first request completed, the second never went out and
the operation reported `writes_disabled`. No write reached the replacement
endpoint. Removing the permission check in a disposable build made the
second request reach the original controller. This exercise covered
membership updates. A configuration change between the final permission
check and sending a request was not simulated.
