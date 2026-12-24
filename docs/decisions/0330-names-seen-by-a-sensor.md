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
- a bundle part that couldn't be read, where no other bundle blocks the name;
- no current read of the network interfaces, as queries are refused then too;
- a name whose list, profile or temporary allow changed only recently, as the client may still hold
  an old answer. The edge remembers such changes only since it started, so everything is uncertain
  for the first minutes after a start. The console says so, so that nobody takes the silence for
  "nothing found".

`picket-edge explain` shows the answer as `connection`, for a public server and without the recent
changes, which only the intake follows.

### The intake, the event and the alert

Planned, and described here as each is built:

- the edge takes batches of names over HTTPS with a token of the sensor's own, and its reply says
  nothing of the decision;
- names that aren't blocked are dropped at once: never logged, stored or sent to Core;
- one alert for each device and name, with a count, and with limits whose overflow is counted, also
  for a profile with `query_log: none`: that setting saves traffic and work, and isn't for privacy;
- the event names its source, so that a later one can feed the same question and the same alert.

### Later: a source on the gateway

If the first version finds enough, a reader on the gateway itself could report names too. From the
public firmware of the Cloud Gateway Fiber (6.0.19):

- UniFi's own Suricata can't be the source: its output passes on only events with an alert, and it
  runs only with intrusion detection on.
- A Suricata of our own could read the first packets of each connection through NFLOG, which the
  kernel supports. Groups 0 to 4 are taken.
- Hardware acceleration takes a connection over after 25 packets. Cutting one before that is an
  ordinary firewall case. Afterwards, deleting its conntrack entry alone probably doesn't end it.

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
- **Ask Core.** Every name a client reached would go to Core, the allowed ones too.
- **Report a block under the ordinary profile alone.** A device using its laxer profile as intended
  would raise alerts all day.
