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
