# 0030: Core and edge on different releases; staging failures

Issues: #184, #167.

## 1. A core rollback never downgrades a healthy edge (#184)

**Context.** Picket has one release version. Core and an edge differ only for a while, after one
of them was updated or rolled back alone. Core offered its own release to every edge and marked
the offer `rollback: true` whenever the edge reported a newer version; the edge's `auto_update`
installed an older release when the offer carried that flag. So rolling core back (to get out of
a bad core release) made every edge with `auto_update` restart into the older release at once,
including edges that were healthy on the newer one. The operator saw neither version nor what
would happen.

**Options.**

- (a) Core stops offering its release to a newer edge.
- (b) Core keeps offering, never asks for a downgrade on its own; the edge never downgrades on
  its own; an operator can ask for the downgrade per edge.
- (c) Core decides per edge from a compatibility table of releases.

**Decision.** (b), on both sides.

- *The operator's intent travels in the request.* `release.install_now` gains
  `downgrade_from`: the release the edge ran when an operator asked for an older one. The offer
  has no `rollback` flag any more; nothing about an offer by itself asks for a downgrade.
- *Edge.* `auto_update` installs a newer release and nothing else (`release::auto_due_for`).
  An older release is installed only for an `install_now` whose `downgrade_from` equals the
  release the edge runs now (`update::decide_install`). A request made against another release,
  or one without the field, installs nothing and counts as applied. `picket-edge update
  --install` installs a newer release only.
- *Core.* `POST edges/{id}/update` with `downgrade: true` records the request with the release
  the edge reports (`edge_requests.downgrade_from`), and the rendered `install_now` carries
  `downgrade_from` only while the edge still reports that release. `Update` without `downgrade`
  on a newer edge is refused (409), so a click meant as "update" never downgrades.
- *Visibility.* `EdgeStatusView.release_state` gives `core_version`, `offered`, `running`,
  `relation` (`same`, `edge_older`, `edge_newer`, `unknown`) and `next` (`none`, `automatic`,
  `update`, `downgrade`, `updates_disabled`): what brings the two back together and who has to
  act. The UI needs no version comparison of its own.

**The edge-side rule is the one that protects.** A core that was rolled back is the old binary.
One from before this change still sends `rollback: true` to every newer edge, and an "Update"
clicked there sends an `install_now` beside it. Nothing in the new core can change that. The
edge ignores the flag altogether and downgrades only for a request that names its running
release in `downgrade_from`, a field such a core never sends: so it can't downgrade a newer
edge, by `auto_update` or by a click. This protects from the first edge release that carries
it. The core-side change matters for the next mismatch, when the older core is one that already
has it.

**No downgrade on the device alone.** There is no `picket-edge` command that installs an older
release. The edge only ever installs the release core offers, downloaded from core, so a
command on the device could not pick a release anyway; what it could skip is the operator's
request in core, which is one API call (or one confirmed click). With a core too old to send
`downgrade_from`, a newer edge is brought back by updating that core, or by installing the
edge's release by hand as for a first install.

**While the releases differ.** Config keeps flowing: each side ignores settings its release
doesn't know (README §2 Compatibility), so a change that needs the newer release takes effect
only where that release runs. Bundles and verdict sets keep flowing while their formats are ones
the edge reads; a head in a format the edge doesn't know blocks that bundle's activation and is
reported as such (decision 0033), the running head keeps filtering. Logs from a newer edge are
ingested as far as core knows their fields. Nothing is repaired automatically; the status says
which side is behind.

**An old "Update now" can't be replayed.** A core restored from a backup offers its stored
requests again. The edge remembers the last eight `install_now` ids it applied
(`state.json` `installs_seen`): a request with one of them is answered as applied and installs
nothing. Without this, restoring core's database could reinstall a release on every edge that
had since moved on.

**Consequences.** After a core rollback, edges stay on the newer release until an operator
downgrades them one by one, or core is updated again. That is deliberate: the edge is the part
that answers DNS, and it was working. The updater is unchanged: the edge marks the handoff
(`pending.json` `rollback`) for a downgrade request it accepted, and the updater installs an
older release only when the handoff is so marked. The UI's Update button needs a confirm step
that sends `downgrade: true` when `release_state.next` is `downgrade`.

## 2. A release that couldn't be staged is not a release that failed verification (#167)

**Context.** The updater copies the handed-over release into its own staging directory and
verifies the copy. Every failure there was reported with stage `verify`, and the edge blocks a
release that failed `verify` until core offers another. A full disk or a read error during the
copy therefore blocked a good release for good.

**Options.** (a) Keep one stage and stop blocking on it. (b) Split the stage by what failed.

**Decision.** (b). `stage` is a local fault while staging (missing source, no space, I/O error,
permissions): nothing was learned about the release, and it is handed over again on the next
request or `auto_update` round. `verify` is a finding about the release itself (no usable key,
signature mismatch, larger than the bound): it stays blocked until core offers another. The
updater classifies each error where it occurs (`release::StagingError`), so a new failure path
has to choose.

**Consequences.** `update_failed` events and `update-result.json` carry `stage: "stage"` for
local faults. `blocks_reinstall` doesn't list it. A source that is missing or a symlink counts as
local (the handoff was damaged, not the release); a tarball over the size bound counts as
`verify`, because no retry makes it smaller.
