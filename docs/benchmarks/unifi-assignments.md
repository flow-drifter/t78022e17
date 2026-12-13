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

A single quick run of `tools/workload/baseline.sh` at `21160ec6` answered
500 queries/s with a steady DNS p99 of 235 µs. This is a smoke test of the
baseline harness. It cannot establish a regression or validate the limits.
