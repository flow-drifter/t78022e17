# Edge storage: SSD and eMMC

On a UniFi gateway, `data_dir` (default `/data/picket/var`) is on the gateway's eMMC, which UniFi
OS shares and which wears with every write. An edge configured with `ssd_dir` writes its bulky,
frequent data to the SSD instead, while the SSD passes its checks: the mount, the marker
`<ssd_dir>/.picket-ssd`, writability and free space. When the SSD doesn't pass, the edge falls
back to `data_dir` (or memory) and reports why.

| What | On the SSD while it passes | Otherwise |
|---|---|---|
| Bundle files, verdict sets | `<ssd_dir>/bundles`, `<ssd_dir>/verdicts` | memory, or the `data_dir` copy |
| Log spool | `<ssd_dir>/spool` | `<data_dir>/spool` |
| Diagnostics | `<ssd_dir>/logs/edge.log` | stderr: the system journal (the eMMC) |

## Diagnostics

The edge service decides where diagnostic lines go. This covers its own lines, the lines that
`picket-edge-helper` and `picket-edge-update` send it, and panics in all three.

- The service writes `<ssd_dir>/logs/edge.log` while the SSD passes. Otherwise lines go to stderr.
  It rotates the file at 64 MiB or 24 h, deletes rotated files after 72 h, and then deletes the
  oldest above 1 GiB.
- The service refuses a `logs` directory that isn't owned by `picket`, or whose mode lets the
  group write or others do anything (`0755`, say), and reports `dir_refused`.
  `picket-edge-update install` creates a missing one as `picket:picket` `0750`. It never changes
  the mode of an existing one: if `picket` owns it but the service would refuse its mode, install
  warns and gives the command that restores SSD logging,
  `runuser -u picket -- chmod 0750 <ssd_dir>/logs`. It runs as `picket` because that account can
  replace `logs` with a link, which root's `chmod` would follow.
- The helper and the updater don't check the SSD themselves. They send each line as one datagram
  to the service's relay socket, `/run/picket/diag.sock` (mode `0660`, in the service's runtime
  directory). The helper reaches it through its group `picket`; the updater runs as root. A line
  the socket doesn't take goes to the sender's own stderr. This happens when the service isn't
  running or isn't routing (no `ssd_dir`), or when its queue is full. Only the update the
  service runs relays its lines; `install` and `units` keep stderr.
- A panic is written like any other line. This includes a start-up failure, and in the helper
  and the edge, a panic on any thread.
- A run on a terminal keeps its lines on the terminal.

The heartbeat's `diag_log` block reports where the lines go now. Core shows it on the edge's
Overview, under Diagnostics:

| Field | Meaning |
|---|---|
| `destination` | `ssd` or `journal` |
| `reason` | Why not the SSD: `not_configured`, `not_routed`, `not_checked`, an `ssd_unavailable` reason, or a `diag_off_ssd` reason (`dir_refused`, `floor`, `write_error`, `backlog`) |
| `lost` | Lines lost since the edge started, because stderr refused them too |

The edge can't count lines lost in the helper or the updater, for example when both the relay and
their own stderr fail. It also can't count a datagram that arrives just as the service stops,
after it last reads the socket.

## Accepted exception: `next-segment`

`<data_dir>/spool/next-segment` stays on `data_dir` even while the SSD passes. It reserves the
log spool's segment numbers. Keeping it on `data_dir` keeps segments in order across locations
and runs: when the edge starts before the SSD mounts, a segment written to `data_dir` still sorts
after the SSD's older backlog. One small write reserves 1,024 segment numbers, so the file is
written to the eMMC about once per 1 GiB spooled.
