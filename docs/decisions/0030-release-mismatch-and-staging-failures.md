# 0030: Core and edge on different releases; staging failures

Issues: #184, #167, #2139.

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
that answers DNS, and it was working. The edge passes the approved
`downgrade_from` to the updater, which checks the source version again against
`bin/current` and requires a request ID before installing an older release.

## 2. Transfer failures and release verification (#167, #683)

The [live transfer](../edge-release.md) starts when the edge writes `pending.json`.
A pending file alone cannot retire an install request. The updater acknowledges
handoff after verifying and syncing every executable, publishing the version
directory, storing the source's offline policy fingerprint, generating the
new units and saving the rollback snapshot. A snapshot fault closes the
socket without a receipt, so the edge backs off even for an explicit core
request. The edge records the request
on acknowledgement or on a terminal updater result. A restart during download
leaves the request eligible for another attempt. If activation is interrupted
after handoff, socket closure lets the serving edge change policy. The updater
rechecks the local files and needs fresh approval from the serving edge before
switching. Without a sender it reports a retryable staging failure. If recovery
cannot clean up the old snapshot, the updater keeps the request pending and stops before
another switch. Systemd waits 15 seconds before restarting a failed updater,
longer than the service's 10-second start limit interval.

The transfer task records the acknowledgement before releasing the download
slot. If an updater result or another install acknowledgement arrived during
the transfer, the edge leaves that state intact and relies on the updater
result for this request. A delayed socket receipt therefore cannot undo a
retryable failure. If the receipt arrived first, importing the failure reopens
only the matching acknowledgement. Each retry checks the offer again,
including the approved source version for a downgrade. An unrelated DNS flush
leaves the current install acknowledgement intact.

A terminal result can supply a missing acknowledgement. Request IDs carry no
ordering information. When a different ID is already acknowledged, the edge
reports the outcome and remembers the completed ID in its bounded history.
Only a matching offer from core can make that ID current, without installing
the same release again.

- Before handoff the edge checks the manifest digest and retries a mismatch
  with backoff. If the signature, architecture, version or signed format fails
  verification, the running service remembers the refusal by version and digest.
  It suppresses both automatic updates and core's `install_now` for that offer.
  Core can replace the detached signature without changing the digest. A local
  `picket-edge update --install` fetches both files again and repeats every
  check. It still requires updates to be enabled and a newer release. Once
  the manifest verifies, the edge clears that offer's refusal. A later
  transfer or staging failure follows the normal retry backoff.
- The privileged updater independently verifies the manifest. A failure at
  `verify` blocks that version even for a local install until core offers
  a different version.
- A timeout, short transfer, corrupt payload, full disk or local I/O error during
  staging fails at `stage`. The same applies if the serving policy cannot yet
  restart from disk or the updater cannot capture the installed units and
  save their rollback snapshot. No switch takes place. The edge retries with
  backoff, keeping the request ID.
  The updater rechecks all retained executables and restarts an incomplete
  file from byte zero.
- Only the installation lock owner writes results or retires requests. On a
  lock timeout the updater exits unsuccessfully and systemd retries. This keeps
  the previous run's confirmation visible to the candidate.
- A failed unit generator or invalid unit output is a terminal `units` failure.
  A failure while applying units or checking readiness rolls back locally.
  A duplicate request with a terminal result leaves that result in place and
  does no work.

### Repeated interruptions (#2139)

An attempt that ends after the switch without a recorded result, such as in a power cut, is
rolled back and tried again. A power cut must not block a release. But a release that hangs or
restarts the gateway looks the same, and without a limit it would take the gateway down on every
attempt.

So the first interruption after the switch is allowed. After the second, recovery restores the
previous release and the updater records an `interrupted` failure, which blocks the release as a
failed readiness check does. Interruptions before the switch don't count: the new release wasn't
running.

- The count is in `bin/.update-interrupted.json`, outside the version directories. It survives a
  reboot and the return to the previous release. It holds the run ID of each attempt, so
  a recovery that is itself cut short counts its attempt once.
- The updater counts before it points `bin/current` back. Afterwards nothing shows that the
  switch took place.
- A successful update, an install by hand, a result that blocks the release and a result for
  another release clear the count. A retryable failure keeps it.
- While the count can't be read, the updater leaves the file alone and still restores the previous
  release, but starts no attempt: the request fails at `stage` and can be retried. The same goes for a
  release whose latest interruption can't be counted, before or after the previous release is back. That
  interruption isn't counted later. A count that stays unreadable holds every offered release; installing
  another version by hand clears it.
- The edge reports the release it blocks. Core shows it on the edge's page and in the
  `edge_update_failed` alert. As with every blocked release, another offered release ends the block,
  and an operator can install the blocked one on the device with `picket-edge-update install`.
- After a failed update, for whatever reason, an install by hand of the same or a newer release is
  recorded as a good result, which closes the alert (#2319). An older one isn't: the release that
  failed is still missing. A result doesn't say whether it was a downgrade that failed, so installing
  the newer, running release again closes that alert too. The older release stays blocked.

## 3. Offline readiness (#684)

A candidate must load the policy that was working at handoff before binding DNS.
The candidate must restore every previously bound listener. When the source
had no bound listeners, the candidate must have a working admin socket, even
if the edge already has a policy. The updater accepts a report only for the target
version and its current run ID. Each candidate start clears the previous readiness report before
loading the policy. The updater checks that systemd reports the edge active
and the report still matches. The candidate waits for success before replacing
stored state or reclaiming policy files. If the updater cannot record success,
it keeps the snapshot and request for interrupted-run recovery. After recording
the result, it keeps the snapshot until the request is durably removed or
replaced. This lets a cleanup retry preserve the trial's result ID even for
automatic updates without a core request ID. If rollback cannot restore the
link or restart the unmasked helper and edge services, the updater keeps the
request and snapshot. If the interrupted update has no result yet, failed
recovery records a rollback failure under the saved run ID. Further failures
preserve that result and any pending request. Systemd retries even across a
reboot. A persistent local failure requires operator repair.
The [release protocol](../edge-release.md)
describes the checks and the two socket acknowledgements.
