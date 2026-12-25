# Reporting the names devices reach

An app with a hard-coded address can reach something Picket blocks, because the address is open for
an allowed name that shares it. DNS never sees that. A network sensor does: it reads the name off the
connection, and Picket raises an alert when the name is one it blocks for that device. Nothing is
cut. The reasons are in [decision 0330](decisions/0330-names-seen-by-a-sensor.md).

This guide uses Suricata to read the names and [Vector](https://vector.dev) to send them. Any other
tool will do if it can post the same JSON.

## What the sensor must see

- **A mirror of the LAN side, before NAT**, with every VLAN whose devices you want to watch. After
  NAT every connection comes from the gateway, and the edge counts it as "the device is not known on
  its network".
- Devices connected directly to the gateway aren't on a switch's mirror port, unless the mirror takes
  the gateway's port.
- The sensor itself must reach the edge, with a correct clock: names more than 5 minutes old or over
  30 seconds ahead are dropped.

## Set the sensor up in Picket

1. The edges need a name for encrypted DNS: **Encrypted DNS hostname** under Administration → HTTPS and
   DNS. It is set unless you emptied it.
2. Open the gateway's page, choose **Set up a sensor** and copy the token. It is shown once.
3. Copy the address under **Sends to**, such as `https://dns.home.arpa:9853/v1/sensor/names`.
4. Install the LAN CA's root on the sensor as in [suricata-sensor.md](suricata-sensor.md).

Each gateway takes the names of its own networks and has its own token. The sensor has to reach that
gateway under the name in the address, so it needs an entry in its `hosts` file or that gateway's DNS.

## Suricata

Use 8.0.9 or later, which fixes 33 vulnerabilities. Add an output of its own to `suricata.yaml`:

```yaml
outputs:
  - eve-log:
      enabled: yes
      filetype: regular
      # A new file every hour: without the date in its name Suricata goes on with the same one.
      filename: names-%Y-%m-%d-%H.json
      rotate-interval: hour
      filemode: 640
      types:
        - tls: {custom: [sni]}
        - http: {extended: no}
        - quic
```

- A `tls` event is written once the server has answered, so it stands for a connection that got
  through. A refused or unanswered attempt isn't reported.
- **The file holds more than Picket needs:** an `http` event always has the URL, and `quic` more than
  the name. Only the six fields below leave the sensor. Let only Vector read the files, and delete old
  ones every hour, or they stay as a record of what was visited:
  `find /var/log/suricata -name 'names-*.json' -mmin +120 -delete`
- **The stock `eve.json` holds the same and more**, DNS queries among it. If you don't use it, set
  `enabled: no` on that output. If you do, delete its old files too.
- Give Vector's user the group Suricata writes the files with, and nobody else.
- Write to a file, not a socket: Suricata drops events without counting them while nobody reads the
  socket.

`dns` events aren't needed: Picket answers the queries itself.

## Vector

Put the token alone in `/etc/vector/secrets/picket_token`, readable by Vector only, and set the
address in `/etc/vector/vector.yaml`:

```yaml
data_dir: /var/lib/vector
secret:
  picket:
    type: directory
    path: /etc/vector/secrets
    remove_trailing_whitespace: true
sources:
  eve:
    type: file
    include: ["/var/log/suricata/names-*.json"]
    read_from: end
transforms:
  names:
    type: remap
    inputs: [eve]
    drop_on_error: true
    drop_on_abort: true
    source: |
      e = object!(parse_json!(.message))
      # Written when Suricata gave up on the connection: perhaps nobody answered.
      if e.pkt_src == "stream (flow timeout)" { abort }
      kind = string!(e.event_type)
      name = if kind == "tls" { e.tls.sni }
        else if kind == "http" { e.http.hostname }
        else if kind == "quic" { e.quic.sni }
        else { null }
      if !is_string(name) || name == "" { abort }
      t = parse_timestamp!(string!(e.timestamp), "%Y-%m-%dT%H:%M:%S%.f%z")
      . = {
        "time": format_timestamp!(t, "%Y-%m-%dT%H:%M:%S%.3fZ"),
        "client": string!(e.src_ip),
        "server": string!(e.dest_ip),
        "port": int!(e.dest_port),
        "kind": kind,
        "name": name
      }
sinks:
  picket:
    type: http
    inputs: [names]
    uri: https://dns.home.arpa:9853/v1/sensor/names
    method: post
    encoding: {codec: json}
    batch: {max_events: 200, max_bytes: 100000, timeout_secs: 5}
    auth: {strategy: bearer, token: "SECRET[picket.picket_token]"}
    tls:
      ca_file: /usr/local/share/ca-certificates/picket-lan-ca.crt
      verify_certificate: true
      verify_hostname: true
    request: {concurrency: 1, retry_max_duration_secs: 30, timeout_secs: 30}
    buffer: {type: memory, max_events: 10000, when_full: drop_newest}
    healthcheck: {enabled: false}
```

Picket takes at most 256 names and 128 KiB in a request. `vector validate` checks the file.

## Check it

1. Open any website on a device. **Last report** on the gateway's page changes, and **Names received**
   goes up within a minute or two.
2. **Wait about 10 minutes after you set the sensor up**, longer with a long TTL in a profile. The token
   changes the edge's configuration, and the edge reports no block that could rest on a recent change.
   The same goes for every later change of a token, a list, a profile or an allow. The page shows the
   wait only after a start of the edge.
3. Connect to a blocked name over the address of an allowed one, for example
   `curl --connect-to blocked.example:443:allowed.example:443 https://blocked.example/` with two names
   of the same CDN. The first time, an alert appears within a minute. Later connections to the same
   name are told of once an hour, so a resolved alert opens again only then. An HTTP error from the
   server doesn't matter, but one that refuses the TLS handshake probably leaves no event.

| What you see | Usual cause |
| --- | --- |
| No report at all | Vector's log says why: `client error (Connect)` for a gateway it can't reach or whose certificate it doesn't trust, `404 Not Found` when the sensor was removed |
| Requests with a wrong token | The token was replaced. Vector doesn't send refused names again |
| Most names "not judged: the device is not known on its network" | The mirror sits after NAT, or shows networks of another gateway |
| Too old, or ahead of the edge's clock | The sensor's clock |
| Received, but no alert for a name you expect | It isn't blocked for that device, or a change was recent |

To quieten an app, allow the name for its profile, as **Allow permanently** on the alert does. The alert
then doesn't open again after you resolve it.
