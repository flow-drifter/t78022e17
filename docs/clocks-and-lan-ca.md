# Clocks, initialization and the LAN CA

This page is the maintained statement of picket-core's clock rule, its bootstrap exceptions and
the LAN CA rotation rule. Source comments that cite "README §2 Clocks" or core.md §11 refer to
the rules written here.

## The clock rule

Anything that writes a wall-clock time core can't take back waits until the clock is
synchronised: systemd-timesyncd's flag, or `timedatectl`'s `NTPSynchronized`
(`apps/picket-core/src/clock.rs`). That covers dating certificates (edges' CSRs), a rotation
of the LAN CA, whose new root signs them all, the end of a new temporary allow, retention's wall-clock deletes (also of the
instances kept after a recovery or an upgrade, whose time starts only then), expiry sweeps and the
other jobs that check
`clock.synced()`. Until then they are refused or deferred and change nothing: a CSR gets `503`
with code `clock` and the edge keeps serving the certificate it has; a rotation (`lanca.zones`
change) gets `503` and no root is staged.

Even a synchronised clock can be wrong for a moment. For an hour after core sees its wall clock
step by more than a minute (`Clock::just_stepped`), nothing is deleted or dropped for its age:
retention's wall-clock deletes and the expiry of list entries wait, queued checks and lookups get
their turn, and a batch of logs that holds a record past the window or from a later hour waits as it
does without synchronisation. The DNSSEC checks wait as well, or a clock that is ahead would make every
signature look expired, and a UniFi read that looks old raises no alert. On a host whose clock steps
again and again, this ends after a day, so that the disk doesn't fill up. If the clock is still wrong
after that hour, or core starts with a wrong one, core can't tell.

### UniFi controller reads

An edge posts what it reads from its UniFi controller (`POST /v1/unifi/inventory`), and the time of
a complete read decides when the edge's assignment ends (`max_age_s` later). While core's clock
isn't synchronised, core takes a read only when both hold:

- the edge says its own clock is synchronised (`clock_synced`);
- the read's `observed_at` is within 60 seconds (`MAX_SKEW_S`) of core's clock, either way.

Any other read gets `503` with code `clock_unsynced`, and so does every topology upload
(`POST /v1/unifi/topology`). The edge reads again and retries.

Without this exception, core and the edge can wait for each other for ever after core has been off
for longer than `max_age_s`: the assignment has expired, so the edge refuses DNS; core can't look up
its time servers through that edge, so its clock stays unsynchronised; and it refuses the reads that
would renew the assignment.

A wrong clock can't extend an assignment or bring back an older read:

- The read is dated by the edge's synchronised clock alone, so an error in core's clock moves neither
  the end of the assignment nor the order of the reads. (Synchronised, core never dates a read later
  than its own time.)
- Normally a stored read dated ahead of core's clock gives way to any new one, because core's clock
  must have been set back. While the clock isn't synchronised, core can't tell which is newer, so it
  refuses the new read with `clock_unsynced` and keeps the stored one.

The edge never answers from an expired assignment, so when core's clock is further off, DNS stays
refused until the clock is corrected. The edge's `edge_unifi_assignment` alert then names core's
clock as the cause, and the edge logs a warning when core first refuses a read.

To avoid depending on that, make sure the core host can synchronise its clock without the edge's
DNS: configure at least one NTP server by IP address, or give the host a second DNS resolver that
doesn't go through the gateway.

### Log batches

`POST /v1/logs` uses the clock for two decisions it can't take back: a record older than the log
retention window is dropped, and one from a later hour than the clock is clamped to now, which
fixes its partition. (An `answer` record's own time decides neither: it goes with the records that
reference it.) While the clock isn't synchronised, or has just stepped, a batch holding such a record gets `503` and
nothing of it is stored. The edge keeps the batch, spools behind it and retries (at most a minute
apart), so soon after the clock synchronises it is stored once, each record in its own hour. By
then the usual limits apply again: a record that passed the retention window meanwhile is dropped.

Core stores any other batch it receives, because the clock can't move those records to another
hour. A record later than the clock but in the same hour still gets the clock's time. Refusing
every batch would cost logs in a long outage: the edge's spool is bounded and evicts its oldest
records when full (counted as dropped). The edge ships in order, though, so once a batch is
refused, the ones behind it wait in the spool too, until that batch is stored or evicted.

## Initialization doesn't need the clock

`picket-core init` must work before the clock is synchronised, offline included, so nothing in it
waits for network time. `picket-core-init.service` is ordered `After=time-set.target`, which only
helps the local clock be roughly right when the platform provides it; it isn't the correctness
mechanism, and the unit doesn't use `time-sync.target`, which can delay startup until a time
server answers.

Two things are created regardless of the clock, on every path that creates or recovers them, not
only on the first start. With the UniFi reads above, they are the only exceptions to the rule:

### The bootstrap root

`init` creates the LAN CA's first root (`lanca/ca.{key,crt}`). Its dates, as those of every root, don't
come from the clock (`lanca::ROOT_NOT_BEFORE`):

- `notBefore` is 2026-01-01T00:00:00Z, earlier than any release, so a client with a correct clock
  never sees the root as not yet valid;
- `notAfter` is 9999-12-31T23:59:59Z, RFC 5280's value for "no well-defined expiration"
  (§4.1.2.5).

A clock far ahead or far behind at `init` or during a rotation therefore doesn't change the root's
dates (a rotated root's name has the time of the rotation in it). Synchronising the clock later never regenerates or re-dates it: its key and fingerprint stay, since it may
already be trusted by devices.

Lifetime: the root never ends by date. It is replaced only by a rotation, today a change of
`lanca.zones` (an explicit same-zone replacement is a separate follow-up). Trust-anchor dates are
handled differently by different TLS stacks (rustls doesn't keep them at all: a trust anchor is a
subject, a public key and name constraints), so what matters for interoperability is that the
root's dates are fixed and plausible, not that they bound its use. Leaf certificates, which every
client does date-check, keep short lifetimes (397 days) and are dated by the clock that signs
them.

### The bootstrap web certificate

With managed web TLS (`web.tls: managed`, the default), core needs a certificate for its web port
before it can serve anything. When there is no usable `lanca/web.{crt,key}` pair (the first
start, or a pair that is missing, mismatched or doesn't load), core issues one from the LAN CA
even if the clock isn't synchronised, and dates it with the clock it has.

Before synchronisation only the certificate's names decide whether it is kept, so a wrong clock
never replaces a good certificate with a badly dated one. Once the clock is synchronised, the
minute refresh re-issues a certificate that starts in the future, has less than 30 days left
(including one that has already ended), or wasn't signed by the current root.

## LAN CA rotation

A change of `lanca.zones` makes a new root (`apps/picket-core/src/lanca/rotation.rs`). It is
planned, disruptive maintenance: nothing waits for edges or devices, and nothing they do can hold
the next change up (#160, `docs/decisions/0041-lan-ca-rotation-without-a-previous-root.md`).

- The rotation commits the new root with the settings and replaces the old one: core keeps no
  previous root and trusts the current one alone. (Core's DNSSEC audit doesn't go through an
  edge: it resolves through `dnssec.group` from core, #72. A rotation touches it only
  when a member of that group is checked against a trust store holding the old root; install the
  new root there, as for any pasted trust store below.)
- Each edge replaces its DoT and DoH certificates from the new root: an online edge within moments,
  an offline one when it reconnects, straight from the root current then, however many rotations
  it missed. Until it has re-issued them, clients that trust only the new root reject it.
- The edges' name for encrypted DNS follows the first zone unless it is set (`edge_dns.name`).
  Devices set to the old name lose DNS until they are given the new one.
- Each edge reports what its DoT and DoH serve (`cert_roots` in `hello` and every
  heartbeat). Core keeps the last report in memory and shows each as
  `current`, `other_root`, `none` or `offline` (`GET settings` `lanca.listeners`; `lanca_served`
  UI events tell of changes). An online edge left on another root raises
  `lanca_listener_other_root` after its delay (10 min by default): most often core's clock isn't
  synchronised, so every certificate request gets `503`.
- Edge certificates say nothing about devices. Every device that trusts the LAN CA needs the new
  root installed, whatever the edges serve; so does a browser using the extension against an
  edge's HTTPS API, and any `trust_store` an operator pasted with the old root (an upstream or a
  lookup provider pointing at an edge).
- A rotation needs a synchronised clock (above), and an interrupted one is recovered at start.
