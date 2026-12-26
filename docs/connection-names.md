# Alerts for blocked names reached by address

An app with a hard-coded address doesn't ask DNS. If an allowed name shares the address, as on a CDN, the
connection gets through and Picket's DNS never sees the forbidden name. The connection itself nearly always
shows it in its first packets.

The gateway can read those names and compare each with what the device may have. **It only alerts. Nothing is
blocked, held or changed.** It is off by default. How it works is in
[decision 0330](decisions/0330-names-seen-by-a-sensor.md).

## Switch it on

1. In UniFi, switch on **Traffic Identification**. The reader needs the kernel to count each connection's
   packets, which UniFi does only then. Picket doesn't switch it on by itself.
2. In Core, open the gateway's settings and switch on **Names of connections → Alert when a device reaches a
   blocked name**.
3. The gateway's page then shows **Names of connections**. After some seconds its state is **Working**, after a longer
   failure only once it has worked for a minute.

No blocked name is reported for the first minutes after a start of the edge, by default 10. It can't tell a blocked
name from one that was allowed until just now.

## What you get

A device that only tries, because the firewall drops the connection, raises nothing. One that reaches a
blocked name raises one alert, **Device reached a blocked name**, with the device, the
name, the server, the profile and the rule. Later connections are added to it about once an hour. To end it,
allow the name for the device, or block the app's way in UniFi.

| On the gateway's page | Meaning |
|---|---|
| Names read | The names seen in new connections. Those that aren't blocked are dropped at once, neither stored nor sent. |
| Not certain, so not reported | For example a device behind another router, or a name blocked only recently |
| Not judged, too many at once | The gateway judges about 200 names a second, and up to 16,384 wait |
| Times packets were lost | Shown if it happened: more packets came than the reader could take, so names are missing |

If names were skipped because too many new connections came at once, the alert **Names of connections skipped**
says how many and since when. DNS blocking and the firewall aren't affected. It stays open and counts on until
you resolve it, and opens again if more are skipped later.

## When it says "Not working"

After about four minutes an alert says so too, also if the reader keeps stopping. DNS filtering isn't affected in any case.

| Reason | What to do |
|---|---|
| UniFi doesn't count connections | Switch on Traffic Identification. The reader starts by itself. |
| The firewall helper doesn't answer | `systemctl status picket-edge-helper` on the gateway |
| The firewall helper was disabled | `/data/picket/bin/current/picket-edge-helper enable` on the gateway |
| A rule before Picket's takes every packet | Another program put it into `mangle/POSTROUTING`: see `iptables-save -t mangle` and `ip6tables-save -t mangle`. Picket moves its rule to the front again at most every 10 minutes. |
| The reader doesn't run | `journalctl -u picket-edge-names` on the gateway. It never contains names. |

To switch Traffic Identification off again, switch the reader off first. Otherwise a change of UniFi's rules
in the seconds before Picket notices can switch the kernel's counting back on.

## What it costs

On a Cloud Gateway Fiber 0.2 to 0.4% of a core in ordinary use, and 22% at 1,000 new connections a second. The
reader may use at most half a core and 128 MB, at the lowest priority. Throughput and DNS didn't change. If it
fails, connections go on as if it weren't there.

## What it can't see

- Which device sent a packet: an alert goes by the source address alone, which doesn't prove it. Confirm the
  device before you act.
- Encrypted names: with ECH only the provider's outer name is visible. A list that blocks the outer name
  raises an alert although the device asked for another name.
- A connection without a name, or with a false one.
- A browser that uses an open connection for another name.
- Traffic within one network, which the gateway doesn't route, and other ports than 80 and 443.
