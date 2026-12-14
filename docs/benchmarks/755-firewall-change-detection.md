# Firewall change detection on UniFi gateways (#755)

Before #755, `picket-edge-helper`'s main firewall engine (`engine.rs`) dumped `filter` (IPv4 and IPv6) — and `nat` plus `ip -j addr show` whenever a DNS redirect or local DNS bypass was configured — every 2 seconds, alongside a `notify` watch on UniFi's `ubios-udapi-server.state` file. The separate gateway-egress thread (`gateway/mod.rs`) also polls both `filter` tables and `ip route` every 2 seconds (even when its mode is `off`); per #755, reducing that thread's polling is tracked separately, so the CPU and spawn reductions below apply to the main firewall engine only.

This note records measurements taken on a UniFi Cloud Gateway Fiber (UCG-Fiber, UniFi OS 6.0.19, Linux 5.4.213 aarch64, 4× Cortex-A73 @ 2.2 GHz, `iptables v1.8.7 (legacy)`), explains why `/run/xtables.lock` inotify with a 10 s healthy backstop was chosen, and documents why the alternatives were dropped.

## Target environment and kernel capabilities

- **Tables and sets on the gateway:** 147 IPv4 / 154 IPv6 `filter` rules, 27 IPv4 / 10 IPv6 `nat` rules, and 102 `ipset` sets.
- **Kernel config (`/proc/config.gz`):** `CONFIG_INOTIFY_USER=y`, `CONFIG_NETFILTER_XTABLES=y`, `CONFIG_IP_SET=m`. `CONFIG_NF_TABLES`, `CONFIG_AUDIT`, `CONFIG_FANOTIFY`, `CONFIG_KPROBES`, `CONFIG_FTRACE`, and `CONFIG_CONNECTOR` are all unset.
- **Legacy lock semantics:** `iptables-legacy` / `iptables-restore` opens `/run/xtables.lock` with `O_RDONLY | O_CREAT`, acquires `flock(LOCK_EX)`, commits via `IPT_SO_SET_REPLACE`, and closes the fd — emitting `IN_OPEN` and `IN_CLOSE_NOWRITE` (never `IN_CLOSE_WRITE`). `iptables-save` never opens `/run/xtables.lock`.

## Per-operation control-plane cost (idle gateway)

| Operation | Wall (ms) | Child CPU (ms) |
|---|---:|---:|
| `iptables-save -c -t filter` | 4.51 | 3.69 |
| `ip6tables-save -c -t filter` | 4.50 | 3.97 |
| `iptables-save -t nat` | 3.72 | 3.19 |
| `ip6tables-save -t nat` | 2.34 | 1.85 |
| All 4 table dumps (`filter` + `nat`, v4 + v6) | 15.14 | 12.67 |
| Bare `iptables-save -c` + `ip6tables-save -c` (all tables) | 15.11 | 12.09 |
| `ip -j addr show` | 2.85 | 2.31 |
| Netlink 8× `ipset_header` | 0.156 | — |
| Netlink `read_local_set` (v4 + v6) | 0.193 | — |

Combining `filter` and `nat` into bare `iptables-save -c` saves nothing on this kernel because it also dumps `mangle` and `raw`.

## Isolated forwarding benchmarks (idle and saturated GB+ load)

Tests ran in three isolated network namespaces (`client ↔ fw ↔ server`, `veth` GSO/TSO/GRO disabled via `ethtool -K`, cloned 102 ipsets and ~340 `UBIOS_*` rules, isolated `XTABLES_LOCKFILE`, pinned to 3 of 4 cores).

### Control-plane CPU and pass latency

| Strategy | Idle 20 s CPU (% of 1 core) | Idle p50 pass (ms) | Saturated TCP CPU (% of 1 core, 2×16 s) | Saturated p50 / max pass (ms) |
|---|---:|---:|---:|---:|
| Current (4-table dump every 2 s) | 0.823% | 16.27 | 1.598% | 86.47 / 109.75 |
| Filter every 2 s, NAT every 60 s | 0.537% | 9.81 | 1.022% | 49.18 / 85.96 |
| Lock watch + 10 s filter backstop (2 s netlink sets) | 0.074% | 0.35 (set tick) | 0.147% | 0.38 / 2.11 (set tick) |
| Empty marker ipset refcount check every 500 ms + 10 s backstop | 0.137% | 0.39 (fast tick) | 0.203% | 0.41 / 2.15 (fast tick) |

Notes and caveats:

- Adding `nat` + `ip -j addr show` to the 10 s healthy backstop (when DNS redirects are configured, so wildcard DNAT target addresses stay proven within 10 s) adds ~7.35 ms per 10 s (~0.074% of 1 core idle, ~0.15% total idle, ~0.28% under saturated load — still a ~5–6× reduction in **engine** CPU and subprocess spawns vs. every 2 s; the separate `gateway` thread's 2 s polling is out of scope for #755).
- The 2-round saturated TCP runs (~3.3–3.5 Gbps) had high run-to-run throughput variance across all variants (including baseline dips to 0.46 Gbps on shared saturated cores). These numbers establish the control-plane CPU and spawn-count reduction, not a statistically significant TCP throughput difference.

### Data-path cost of extra `ipset` marker match (evaluated and rejected)

Testing an extra negated `-m set ! --match-set <empty> src` on the `PICKET-FWD` jump across 4×4 s 1500 B TCP (~3.45 Gbps) and 4×3 s 128 B UDP (~99 kpps):

- Empty `hash:ip` marker: -0.57% TCP / -0.03% UDP (within noise; no clearly measurable penalty).
- Empty `list:set` marker: -3.24% TCP / -2.58% UDP.

### Repair latency during a simulated 3-table UniFi burst

| Trigger mechanism | Median repair latency (ms) |
|---|---:|
| Lock watch (`IN_CLOSE_NOWRITE`, 100 ms trailing debounce) | 164.6 |
| Lock watch (`IN_CLOSE_NOWRITE`, 250 ms trailing debounce) | 314.7 |
| Marker ipset refcount poll (500 ms) | 264.8 |
| Pure 2 s polling (no state-file event) | 1011.2 |

Simulated Block All (`REJECT icmp-port-unreachable`) exposure windows on active flows showed established TCP survived up to 5 s gaps, while new-connection failures and UDP disruption scaled directly with gap duration (150 ms: 225 ms TCP stall / 1 new failure / 6 UDP impacted; 500 ms: 862 ms / 2 / 9; 1500 ms: 1766 ms / 4 / 24; 5000 ms: 6972 ms / 13 / 75).

## Live UniFi operation correlation

A 20 ms `getsockopt` ground-truth poller across all 8 legacy tables (`filter`, `nat`, `mangle`, `raw` × v4/v6) was correlated against `inotify` on `/run/xtables.lock` and `/data/udapi-config/ubios-udapi-server/` during real UniFi controller operations (custom firewall policy add/edit/delete, port-forward add/delete, and WAN link down/up):

- **`/run/xtables.lock` matched 27 / 27 (100%)** kernel table changes, with matching `IN_OPEN` → `IN_CLOSE_NOWRITE` events within milliseconds. The lock file inode did not change.
- **`ubios-udapi-server.state` matched 21 / 27 (78%)**: it missed all 5 table rewrites on WAN link down (`v4/mangle`, `v4/nat`, `v6/nat`, `v4/filter`, `v6/filter`), missed the DHCP-bound `v4/mangle` rewrite after link up, fired 262–336 ms *before* the table rewrites on WAN link up, and lagged UI policy/port-forward edits by +17 to +340 ms.
- Real UniFi write bursts consisted of 10–40 short (0.3–12 ms) lock holds spaced 2–25 ms apart, spanning 50–170 ms per table group (347 ms when both `nat` and `filter` changed together).

## Chosen design

1. **Direct `/run/xtables.lock` watch (`apps/picket-edge-helper/src/watch.rs`):** Armed before `Engine::startup()` when both `iptables-restore --version` and `ip6tables-restore --version` report `(legacy)`. Watches only `/run/xtables.lock` (never the whole `/run` directory) for `CLOSE_NOWRITE`, `CLOSE_WRITE`, `REMOVE`, `MODIFY_NAME`, and `MODIFY_META`, with `(dev, ino)` verification and automatic re-arm.
2. **Coalesced wakes and debouncing (`shared.rs`, `engine.rs`):** External triggers (`LockWatch`, `ubios-udapi-server.state`, and fast-path `no_set`) coalesce via an atomic bitmask in `Shared` so bursts occupy at most one or two slots in the 16-slot command queue and cannot saturate it behind emergency `disable`/`enable`/`dns-bypass` commands. Lock closes use a 250 ms trailing debounce capped at 500 ms. Lock closes within 100 ms of the helper's own `iptables-restore` schedule a triggered verification pass (checking both filter and nat) at 2 s rather than spinning immediately or deferring concurrent foreign writes to 10 s / 60 s.
3. **Decoupled healthy cadence:** While the lock watch is healthy and the engine has no pending/unverified work, netlink `ipset_header` checks run every 2 s (escalating immediately to a full pass if a set is missing, incompatible, or unreadable), and full table passes run on watcher triggers plus a **10 s** backstop (with `nat` + fresh addresses included when redirects/bypass are configured, and every 60 s for `DNSFILTER` otherwise). Any watch loss, file deletion/replacement, degraded rule state, incomplete `disable`, or non-legacy backend (`nf_tables`, e.g. Debian or a future UniFi OS migration) automatically uses the 2 s table re-assert interval.

## Trade-offs and limitations

- **Worst-case repair time:** Under normal legacy operation, external `iptables` writes repair in ~250–350 ms; if a notification were ever missed, worst-case repair time increases from 2 s to **10 s** (falling back to 2 s whenever the watch is unavailable or degraded).
- **Packet counters:** `PICKET-FWD` and `PICKET-MON` packet counters are read from `iptables-save -c` on full table passes. Normal UniFi chain wipes are now caught faster (~250–350 ms instead of ~1 s), while quiet-period counter updates lag by up to 10 s (and up to 10 s of counter deltas before a wipe could be lost on a missed notification).
- **`ipset` membership changes:** Netlink `ipset` edits do not touch `/run/xtables.lock`. Picket's own timed sets are still verified over netlink every 2 s (and `fast.rs` triggers immediately on `no_set`); UniFi's `local_dst` sets are refreshed on lock/state triggers and on the 10 s backstop.
- **Sustained lock writers:** Because lock triggers are bounded by `MIN_GAP` (500 ms), a hypothetical external process continuously writing iptables could trigger full engine passes every 500 ms instead of every 2 s. Real UniFi bursts are episodic (50–347 ms) and coalesce into one pass.
- **Untested event classes:** UniFi OS firmware upgrades were not measured; if a future firmware switches `iptables-restore` to `nf_tables`, the startup `(legacy)` check automatically keeps the helper on 2 s polling.

## Rejected alternatives

- **Relying on `ubios-udapi-server.state` alone:** Missed 6 / 27 live kernel table rewrites (notably WAN link down) and fired hundreds of milliseconds early on link up.
- **Raw `IPT_SO_GET_ENTRIES` `getsockopt` in Rust:** Blocked by workspace `unsafe_code = "forbid"`, lacks in/out `getsockopt` support in `rustix`, exposes non-atomic `GET_INFO`+`GET_ENTRIES` snapshots and `libiptc` internal footer differences, and risks autoloading legacy kernel modules on `nf_tables` hosts.
- **Empty marker `ipset` reference counts on jumps:** Blind to foreign rules inserted between Picket's jump and the catch-all block (`Misplaced`) and to NAT redirect edits, while adding packet-path state and marker lifecycle complexity.
- **Kernel audit / fanotify / eBPF kprobes / proc connector / nftables:** Disabled in the UCG-Fiber 5.4 kernel configuration.
- **UniFi controller webhooks:** Controller-layer events miss local `ubios-udapi-server` restarts, WAN bounces, and manual CLI edits, and would add an HTTP listener and credential surface to the privileged helper.
