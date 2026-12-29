# Edge storage: SSD and eMMC

On a UniFi gateway, `data_dir` (default `/data/picket/var`) is on the gateway's eMMC, which UniFi
OS shares and which wears with every write. An edge with an SSD writes its bulky, frequent data
there instead, under `<ssd_dir>` ([below](#choosing-the-ssd)), while the SSD passes its checks: the
mount, the marker `<ssd_dir>/.picket-ssd`, writability and free space. When the SSD doesn't pass,
the edge falls back to `data_dir` (or memory) and reports why. A check that takes over 20 s fails the
SSD as `stalled`, so a drive that wakes up in 15 s passes. The rest can come from memory while a drive
hangs, so the marker is dropped from the page cache before each read. On btrfs and f2fs, which keep
such small files with their metadata, a drive that hangs can still pass.

| What | On the SSD while it passes | Otherwise |
|---|---|---|
| Bundle files | `<ssd_dir>/bundles` | memory only for 5 minutes, then `<data_dir>/bundles` until the SSD has passed for 10 minutes ([rules and limits](decisions/0031-cold-reads-under-a-failing-drive.md)) |
| Verdict sets | `<ssd_dir>/verdicts` | none: lookups ask the provider, for the query types in its scope |
| Log spool | `<ssd_dir>/spool` | `<data_dir>/spool` |
| Diagnostics | `<ssd_dir>/logs/edge.log` | stderr: the system journal (the eMMC) |

## Choosing the SSD

`ssd_dir` in `edge.json` has three states. `/data/picket/bin/current/picket-edge setup --ssd-dir <value>` sets them:

| `--ssd-dir` | `ssd_dir` | The edge uses |
|---|---|---|
| `auto` | absent or `null` | `/srv/picket`, once `install` has found a drive |
| `none` | `"none"` | no SSD, even with a drive |
| a path | the path | that folder |

UniFi OS mounts its drive at `/volume/<uuid>` and keeps `/srv` as a link to `.srv` on it. With no
`ssd_dir`, `picket-edge-update install` uses the drive if `/srv` is `/volume/<uuid>/.srv`
on a mount at `/volume/<uuid>`, and that mount's source is a block device other than internal flash
or a virtual one (`/dev/mmcblk*`, `/dev/mtdblock*`, `/dev/loop*`, `/dev/zram*`). It then prepares
`/srv/picket` and records the drive in `<data_dir>/ssd-id`:

- Only `install` looks for a drive, so run it again after adding one. An automatic update never
  picks up a new drive.
- `picket-edge-update units` and the edge use `/srv/picket` only if `<data_dir>/ssd-id` exists.
  `units` gives the edge write access to the drive only if it also holds the folder `install` made.
- If `install` finds no usable drive and none is recorded, it says nothing, except about a directory
  it refuses (below), and the edge runs without an SSD. Use `--ssd-dir` with a path for a drive that
  doesn't meet the rules above.
- Every directory on the way to the SSD directory, links followed, must belong to root and be writable
  by root alone, as UniFi OS makes them. Otherwise `install` names the directory in a warning and the edge
  gets no SSD.
- If a drive is recorded but missing, `install` warns and the edge reports `ssd_unavailable`. After
  replacing the drive, run `install` again: the new drive gets the recorded id. If the gateway no
  longer has a drive, run `/data/picket/bin/current/picket-edge setup --ssd-dir none`.
- If the drive holds another gateway's `.picket-ssd`, `install` warns and leaves it, and the edge
  doesn't use the drive (`foreign`). To give the drive to this gateway, delete that file and run
  `install` again.

`setup --ssd-dir` without `--core`, `--core-key` or `--name` changes only `ssd_dir`. It also works
before the first `install`, for example to opt out. In that case, run
`./picket-edge setup --ssd-dir none` in the unpacked release. It checks the path itself as `install` does: its
form, and that it overlaps neither `data_dir` nor a directory root owns. Only `install` checks the
drive; it warns, and doesn't prepare the directory, if the path isn't on a usable mount. To apply a
change:

1. Run `/data/picket/bin/current/picket-edge-update install` as root; before the first install,
   `./picket-edge-update install` in the unpacked release. It prepares the directory and updates the units, and
   restarts the edge if its unit changed.
2. If `install` didn't say it restarted `picket-edge.service`, run
   `systemctl restart picket-edge.service`. The edge reads `edge.json` only when it starts, and the
   unit doesn't change if, say, the new path is on the same drive.

`/data/picket/bin/current/picket-edge status` shows the edge's SSD directory as `ssd_dir`, or `-` without one (`null` with
`--json`), and whether the SSD passes its checks now as `ssd`. Data in the previous directory isn't
moved or deleted.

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
  running or isn't routing (no SSD), or when its queue is full. Only the update the service runs
  relays its lines; `install` and `units` keep stderr.
- The updater's lines take the same way through the edge. It sends the journal no copy of a line the edge
  took. The outcome of each update is also in `update-result.json` in the install directory's `bin`, which
  only root can change.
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

## Accepted exceptions on `data_dir`

- **`next-segment`**: `<data_dir>/spool/next-segment` stays on `data_dir` even while the SSD passes.
  It reserves the log spool's segment numbers. Keeping it on `data_dir` keeps segments in order
  across locations and runs: when the edge starts before the SSD mounts, a segment written to
  `data_dir` still sorts after the SSD's older backlog. One small write reserves 1,024 segment
  numbers, so the file is written to the eMMC about once per 1 GiB spooled.
  If the file is missing or damaged, new segments may be sent before the SSD's older ones; none is lost.
  The edge doesn't list the SSD for the number at a start, because a drive that hangs would hold DNS up.
- **`unifi-state.json`**: `<data_dir>/unifi-state.json` (mode `0640`) records the UniFi controller
  NAT rules tracked or released by this edge so `picket-edge cleanup-unifi` works even without an
  SSD. Saves skip writing when the on-disk bytes and permissions already match and remove the file
  when empty, resulting in no steady-state ledger rewrites.
