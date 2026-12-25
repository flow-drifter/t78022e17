# 0330: Names seen by a sensor

## Context

An app with a hard-coded address can reach something Picket wouldn't allow. The address is open for
the client because an allowed name shares it, as on a CDN, so `destination: enforce` lets the
connection through, and DNS never sees the forbidden name.

Most connections still show the name: the SNI of TLS and QUIC, and the Host of HTTP. A Suricata
sensor at a mirror port reads them reliably. Picket knows what the client may have.

## Decision

A sensor reports the names it saw to the edge, and the edge decides. A connection that got through
to a name Picket blocks for that client raises an alert, whatever the category of the list. Nothing
is cut, held or changed: what a sensor says is advisory. This is off until a sensor has a token.

It is built in steps. Each section says what it covers.

### The question

`apps/picket-edge/src/dns/reached.rs` answers "would this client get this name now?" with the
functions a DNS query uses, in the same order: the client's profile, the names the edge answers or
forwards itself, temporary allows, allow bundles, block bundles. It asks nobody, counts and logs no
query, and raises no condition. A block bundle's cold part is read as for a query.

| Answer | When |
| --- | --- |
| Blocked | A, AAAA and HTTPS queries for the name would all be blocked, from every address the client has and under every profile it may use |
| Not blocked | The first of those queries, for A, wouldn't be blocked by its name |
| Uncertain | See below |

A connection doesn't show which profile its client asked under. **A device allowed to name a laxer
profile over DoH or DoT is judged by the laxest profile it may use.** So a block that such a
profile doesn't have is never reported for the device, even when the device used its ordinary
profile.

Uncertain, so no alert:

- a client that isn't a device verified on its network: routed, on a VPN, or behind another router;
- a private server address, or the address the profile sends blocked names to;
- a name the edge answers itself or forwards to a zone's resolver;
- a rewritten name, or one answered with the address a hosts file maps it to;
- a block for some query types, profiles or addresses of the client only;
- a bundle part that couldn't be read, where no other bundle blocks the name: DNS refuses it then
  (0031), but nothing says that a list has it;
- no current read of the network interfaces, as queries are refused then too;
- a name blocked by a recent change, as described under [Recent changes](#recent-changes).

`picket-edge explain` shows the answer as `connection`, for a public server and without the recent
changes, which only the intake follows.

### The intake

`POST /v1/sensor/names` on an edge's DoH listener takes a JSON array of
`{time, client, server, port, kind, name}`, `kind` being `tls`, `http` or `quic`
(`crates/picket-api/src/sensor.rs`). The format is Picket's own, so the tool that reads the names
can be exchanged.

- **Access.** A bearer token of the sensor's own. Core makes it and keeps only its BLAKE3 hash, as
  does the edge. Without a token the path doesn't exist. A wrong one is refused before the body is
  read, and counted. It takes nothing from the budget DoH clients share for their bodies, and the
  number of connections is limited for each source.
- **Limits.** 256 names and 128 KiB a request, one body at a time, a queue of 1024 names. A
  request that doesn't fit gets a 503 and is sent again. One task judges the names, at most 200 a
  second. Reading a batch and judging a name are each followed by a rest ten times as long, so
  either takes at most about a tenth of a CPU core, whatever one name costs. DNS never waits for it,
  except for the drive when both read a cold part.
- **The reply** is empty and doesn't depend on what is decided about any name.
- **Time.** A name seen more than 5 minutes ago or over 30 seconds ahead is dropped and counted.
  Without a synchronised clock everything is uncertain.
- **Allowed names** are dropped at once. Only their number is kept.

The worst a sensor that was taken over can do: raise false alerts in the name of any device on the
network, up to the limits below, which can crowd out real ones; or keep silent. It can't open,
block or change anything, and no reply tells it a decision. (How long the queue takes may hint at
one, but any client can ask the edge by DNS.) So an alert says that a sensor reported it.

### Recent changes

A client may go on using an address it got before its name was blocked. So a block isn't reported
until the change it could rest on is older than the longest TTL of the profiles asked, plus 5
minutes: by default 10 minutes in all. Changes are:

- a new version of any allow or block list of a profile the device may use, or a new config;
- other groups or tags of the device, or another assignment of a network;
- a temporary allow of the device that ended or was narrowed;
- the client's address, when another device had it before.

After a new config or network assignment the longest TTL of all profiles counts, as it was before the
change. So a profile with a TTL of a day holds every block back for a day after such a change.

A list with fast feeds can change every few minutes, which would hide its blocks for good. So the
edge remembers which names it held back for which device. If the device still reaches the name when
that time has passed, it is reported although a list changed again. The other changes always hold a
block back.

What this costs: one single connection right after a list changed isn't reported, only counted as
uncertain (`recent_change`). The edge knows of changes only since it started, so everything is
uncertain for the first minutes after a start. The console says so, so that nobody takes the silence
for "nothing found". A device that moves to a stricter network isn't noticed as a change: an address
it got on the other network can raise an alert once the old network has forgotten the device.

### The event

A blocked name is a `blocked_name_reached` event with its source, the device, the server, the
profile, the rule, and the number of connections. A device and name get one at once, then at most
one an hour with the connections since. A device can have 32 names at a time, all devices together
512. Connections beyond that are counted as left out.

**Allowing a name silences it.** The next connection is judged with the allow. Connections counted
before it are judged again when their event is due, so they don't raise the alert again either.
A connection made while the name is allowed drops them at once. They are also dropped when the
device can no longer be found at that address by then.

The heartbeat carries the totals since the start, without names: received, blocked, left out,
uncertain by reason, invalid, late, refused, the time of the last batch, and how long everything
stays uncertain after the start.

### The alert

The event raises a `blocked_name_reached` alert: one for each edge, device and name, whatever the
profile's `query_log` says, with the number of connections and when the events came. It names the
server, the profile, the rule and the time of the latest connection, and says that a sensor reported
it. It copies no DNS records.

It stays open until someone resolves it, and another connection opens it again, which its
description says. That usually takes up to an hour, and the connection can be one from before it was
resolved, as the edge sends the later ones of a name hourly. Core has no mute: allowing the name is what ends it. Core keeps at most 1,000 of
them for an edge, resolved ones included. The edge's status shows how many there are, so that a full
table is noticed.

### The token

Core makes a token for an edge's sensor (`POST edges/{id}/sensor-token`), shows it once and keeps
its hash. Having a token is what turns the sensor on. A new token replaces the old one, and taking
it away (`DELETE`) turns the sensor off, also while Core holds a newer config back from the edge.
Only an edge that Core offers nothing but an update, as its release is no longer supported, keeps
the old token until it is updated. An offline edge keeps it until it is back. All a token allows is
reporting names. Restoring a backup restores the token's hash with it, so make a new token if the
old one had leaked.

### The reader on the gateway

A sensor needs a second machine and a mirror port. The gateway sees every routed connection anyway, so it
can read the names itself, for the same alerts. A trial on a Cloud Gateway Fiber (#2233, part AA) found
0.2 to 0.4% of a core and 27 MB in ordinary use, 22% and 71 MB at 1,000 new connections a second, no change
in throughput or DNS, and no failed connection when Suricata was killed, frozen or out of memory.

**The program.** Suricata reads the names. The gateway's own can't be used: its output passes on only
events with an alert, it runs only with UniFi's intrusion detection on, and a firmware update replaces it.
`packaging/suricata/` builds one static program instead, and it is the fourth file of the edge's signed
release.

- So it is updated, rolled back and removed with the edge, and the gateway downloads nothing itself. With
  the egress guard enforcing it couldn't. The price: a fix in Suricata is an edge update, which restarts
  the edge. A signed release of its own would avoid that, but needs a second updater.
- Debian's package would bring some 60 libraries, and a firmware update removes installed packages.
- It is under the GPL, version 2 only. It stays a program of its own: the edge's helper starts it and reads
  its output. Its licence and complete source are published with the packages
  (`packaging/suricata/README.md`).

**The service** (`picket-edge-names.service`). Its main process is `picket-edge-helper read-names`
(`apps/picket-edge-helper/src/names.rs`), which runs Suricata as its child.

- **On and off.** `picket-edge-names.path` starts it while the edge's socket `/run/picket/names.sock` is
  there, and it ends when the edge lets go of the connection. So the edge needs no right over systemd,
  and nothing runs once the edge is gone.
- **A frozen Suricata** prints no counters any more. One that hangs on a packet goes on printing them,
  but reads nothing while the kernel drops new packets. After a minute of either it is killed, and the
  service starts again.
- **What goes on to the edge** is the client, the server, its port, the kind and the name. Suricata's events
  also have the path and the browser of a plain HTTP request. They end here.
- **Confinement.** A user that systemd makes for the run, `CAP_NET_ADMIN` only, no network sockets but
  netlink, and a file system without Picket's data. It isn't in group `picket`, which may use the edge's
  admin socket. That is why the installed programs may be read by all users.
- **Limits.** 128 MB, half a core, the lowest priority. With the edge's own soft limit of 720 MB that is
  the 850 MB planned for Picket.
- **Nothing reaches the drive.** UniFi OS has swap on the SSD of some models. The service gets none, and it
  locks its memory too, as not every kernel enforces the first. There is no log of names and no core dump.
- **The kernel's default netfilter logger** is left alone: Suricata usually takes it over, which receiving
  copied packets doesn't need.

Nothing opens the socket yet, so the reader never starts. The rule that copies the packets, the switch in
Core and the alert when the reader doesn't work come next.

## What can't be seen

- An encrypted name: with ECH only the provider's outer name is visible. A list that blocks the
  outer name therefore raises an alert although the client asked for another name. The connection
  doesn't tell, as browsers send the ECH extension as a decoy too.
- A connection without a name, or with a false one.
- A browser using an open connection for another host.
- A name DNS would block only by its answer (an alias or an address) or by a lookup provider. It
  counts as not blocked.
- A device connected directly to the gateway, unless the mirror port covers its port.

## Alternatives

- **Give Suricata the block lists as rules.** It knows neither the device nor its profile, allow
  lists and temporary allows.
- **Link Suricata into the edge.** A fault in it would stop DNS, and its licence would cover the edge.
- **Ask Core.** Every name a client reached would go to Core, the allowed ones too.
- **Report a block under the ordinary profile alone.** A device using its laxer profile as intended
  would raise alerts all day.
