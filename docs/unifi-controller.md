# Connecting UniFi Network

A Picket edge runs on a UniFi gateway and connects to that gateway's own
UniFi Network: one edge, one controller. Picket supports only single-site
controllers, such as the Network application built into a UniFi Cloud
Gateway, which always has exactly one site (`default`). A self-hosted or
CloudKey controller that lists more than one site is not supported: the edge
refuses it with `multi_site_unsupported` and reads nothing from it. You can
run several edges, each connected to its own gateway's controller.

The UniFi connection lets Picket read inventory and send changes through the
UniFi API. Both applications run on the same gateway. The edge's DNS profiles
come from the assignments built from its controller's site, so an edge whose
controller is not connected yet refuses DNS.

Changing a profile itself affects every edge using it. Changing a binding
affects only its edge. Changing a membership in UniFi affects every consumer
of that object, including other applications.

## Supported versions

UniFi OS 6.1.13 and UniFi Network 11.1.69, or later (`packaging/firmware.json`). Picket works with older ones as
far as it can and warns: Core raises `edge_firmware_unsupported` or `unifi_version_unsupported`, and
`picket-edge-update install` prints a warning about UniFi OS.

- **The Network application is updated apart from UniFi OS.** A factory reset brings back the version the
  gateway came with, 10.6.109 with UniFi OS 6.0.19.
- **Updating Network 10 to 11 with Picket running is fine.** It takes about five minutes, and DNS goes on. UniFi gives
  its objects new ids then, and Picket keeps the old ones ([0350](decisions/0350-unifi-ids-that-change.md)).
- **Behind `picket-unifi-guard`** the console can't reach Ubiquiti's update server, so it offers no update. Download
  the packages from Ubiquiti on another machine, copy them to the gateway and install them there with
  `apt-get install ./<package>.deb`. For Network 11.1.65 on UniFi OS 6.0.19 these were `unifi-native` and
  `unifi-matter-controller`, which it needs.

## First connection

1. Give the edge a route to the console HTTPS address and a way to resolve its
   hostname while local DNS is unavailable. Avoid a resolver that depends on
   this integration starting first.
2. If Picket Core runs on a host behind this gateway, create its DoH/DoT bypass in UniFi now,
   before you connect. Connecting with write authority immediately arms `PicketEdge:DNS-Ext:*`
   and `PicketEdge:DNS-App:*`, which reject Core's direct DoT and DoH to the upstream groups it
   queries itself (such as its resolver, DNSSEC validation, the cross-check and lookup providers).
   See
   [Administrator DoH/DoT bypass rules](unifi-dns-redirection.md#administrator-dohdot-bypass-rules).
   The same section covers routing those groups through an outbound proxy instead.
3. Create an API key with an account that administers Network, and save it in
   Picket’s secret store. Then open the gateway in **UniFi Devices**. On its **Settings** tab, under
   **UniFi controller**, enter the console URL and choose this API key; approving a gateway doesn't
   ask for them. There is no site to choose: the edge reads the controller's one site.

   Picket needs that role to change group membership, tags and DNS redirects.
   A view-only key is refused like a wrong one: the edge reports the condition
   `unifi_controller` (`forbidden`) and reads nothing until the key's account can
   administer Network, or you save another key.
4. Verify the console certificate. Under **Console certificate**, leave **PEM** selected and
   paste the console's certificate or its SHA-256 fingerprint. For a private CA, select **CA**
   and choose its trust store. Check the fingerprint independently. After certificate
   replacement, verify the new fingerprint before updating it.
5. Under **UniFi controller** on the **Overview** tab of the gateway's page, check the site and the
   last complete read, and that there is no warning about a failed read or unavailable capabilities.
   Expect DNS to be refused until a valid assignment grants access. Plan this change with local
   management access available.
6. In **Networks**, select the network, assign an ordinary DNS profile and
   save it. Add named profiles only where needed.
   As soon as the edge connects with write authority, Picket arms zone-wide UniFi firewall policies
   blocking direct Gateway `:53`, external `:53`/`:853`, and DPI DoH/DoT across every non-Gateway,
   non-External zone (`docs/unifi-dns-redirection.md`). Unassigned networks therefore fail closed
   until assigned a profile. If only some of a network's clients should use DNS, give the network a
   profile that blocks everything and those clients their own in **Client Devices**. Do the same in
   **UniFi Devices** for infrastructure, including the gateway: it has no DNS until it has a
   profile. If Picket Core runs on a host behind this gateway, check that its bypass from step 2
   sits above Picket's `PicketEdge:DNS-Ext:*` and `PicketEdge:DNS-App:*` policies in Core's
   `<Zone> → External` ordering, and assign Core's network or host a profile if Core uses the
   system resolver.
7. Compare the offered revision with the revision the edge reports as applied.
   An accepted write still needs a matching controller read and activation on
   the edge. Check the applied revision again after a reconnect.

Use the [assignment rules](decisions/0260-network-assignments.md) to interpret
a refusal. A known client is not proof that a current source address belongs
to that client. A later observation cannot establish an earlier location.

## Controller changes

If the controller refuses the API key, or reports that it can only read, restore the
account's permissions or save a new key under the same secret. Until then the last complete
read stays in force, and once it expires the edge refuses DNS. If a read times out or a write is interrupted, inspect the object in
UniFi and check the next complete read before retrying. Membership changes
must preserve unrelated groups, and Picket changes only existing clients and
devices, and only its own groups and tags.

Renaming a client or UniFi device in Picket renames it in UniFi. A UniFi
device provisions again for a moment afterwards. Without a name, UniFi shows
it by its model.

UniFi keeps the group memberships of a client that was forgotten, and the
group's policy still applies if the device returns. Once two complete reads in
a row find no saved or active record of a group member, Core raises **UniFi
group member has no client record** under **Alerts → System health**. Each
membership can be removed there, also from a group that isn't Picket's. The
edge checks for a record again right before it removes one. Resolving the
alert changes nothing in UniFi.

A write is verified by a complete read that started after the edge made it,
even when that read reaches Core before the edge reports the write. It is
active on an edge only while that edge applies the current, unexpired
assignment from a read that still shows it.

A request already sent may still finish. Core records the first result the edge reports
for that request, even after it expires. If the API key changes, collection pauses
until the active configuration and the secret refer to the same key revision.

## Picket's groups and tags

Within a few minutes of a connection, Picket creates four objects for each profile on the
controller: a client group and a device tag named `Picket:Default:` and the profile's ID, and one of
each named `Picket:Allow:` and the ID. `Default` gives its members the profile as their default
(and `Picket:Default:none` refuses default DNS while keeping named access intact). `Allow` lets them ask
for it by name over DoH or DoT besides (using the profile's editable DNS name, which starts equal to
its ID; changing the DNS name does not rename these UniFi objects). Change them on a client's or
UniFi device's page in Picket, or add and remove members in UniFi.

Leave the names as they are. Picket reads the profile from the name, so renaming
`Picket:Default:kids` takes that profile from its members, and Picket creates a new, empty group.
If there are two with exactly the same name, Picket keeps the one with the lowest ID, moves the
other's members into it and deletes the other, whoever made them. Before you use one in a UniFi
firewall or traffic rule, check that it has no duplicate: a rule can be left naming a group that is
gone.

Saving a client's or device's profiles in Picket puts it in exactly those groups or tags, and takes
it out of every other one whose name starts with `Picket:Default:` or `Picket:Allow:`. Its other
groups and tags stay.

A group or tag with one of these prefixes and anything else after it, such as
`Picket:Default:Kids` with a capital, raises the alert **UniFi group or tag needs attention**.
Picket does not use, merge or delete it. Rename or delete it in UniFi.

Deleting a profile in Picket deletes its groups and tags on every edge's controller, even if they
have members. On an edge that is offline this happens once it reconnects. The page lists who loses
the profile before you confirm. A profile that a network uses cannot be deleted.

## A network that UniFi doesn't list

A complete read that lacks a network isn't yet taken for its deletion, as UniFi may leave one out by mistake.
DNS on the network is refused meanwhile. Its profile, destination access and redirect stay, and apply again with the
first read that lists it. Networks shows it as "Not in inventory".

Once every read for an hour has lacked it, the network counts as deleted and its settings go, without an alert. The hour
is Core's own, and a restart of Core starts it anew. If UniFi leaves out the network's redirect rule too, for more than ten
minutes, the edge no longer knows the rule as its own: delete it in UniFi once the network is back. For a day after UniFi called the site by another id nothing goes.
UniFi refuses to delete a network that a NAT rule names. To delete one, first set it to *Unmanaged* in Picket, which
removes its redirect at once.

## Replacing the controller

Changing an edge's API key secret, trust store or pin starts a new
generation of its controller, also together with the console URL. Changing only the URL
[can keep it](#changing-only-the-address). Another edge's controller is unaffected.
Replacing the key value in Secrets has the same effect, even if the name
stays the same. Changing the trust store's certificates or Mozilla roots also
starts a new generation. Renaming the store keeps its existing approvals.
A controller can't be removed on its own: it goes when its edge is deleted.
Plan for DNS refusals while you confirm assignments and network policies. Clients of guest and
DMZ networks can get timeouts instead: UniFi no longer lets their redirected DNS in, while the old
redirect rules stay.

Picket discards the old generation's snapshot and reads and refuses any read
or write made under it. Network bindings remain but grant nothing until you confirm
each one against the new console's snapshot, even when its object IDs match
the old ones. Picket's groups and tags need no confirmation: those on the new
console apply by their names, and Picket creates the missing ones. In **Networks**, check the edge, object ID and previous name. Save the assignment to confirm it. For networks,
confirm the ordinary profile before reviewing each additional named profile.
Remove obsolete assignments in **Inactive network assignments**, on the
network's Settings tab. Until each is confirmed or removed, the alert `unifi_profiles_lost` names the networks that
had a profile or destination access. Changing only
the refresh period or the maximum age keeps the generation. See the
[capability checks](benchmarks/unifi-network-api.md) for version and permission
limits.

### Changing only the address

If only the console URL changes and the same console answers there, network bindings,
network policies, redirect rules and firewall policies stay in force, and DNS goes on.

- **Proof.** Core compares the first complete read at the new address with what it recorded
  before: the site's ID, and the MAC of the console's gateway. A copy of the site restored on
  another console has the same ID but another gateway.
- **Until then,** the edge changes nothing in UniFi, and the last snapshot keeps its ordinary
  lifetime: if no read proves the console before the maximum age, DNS is refused as it is when
  the console can't be reached.
- **Another site or gateway,** with a gateway connected, is another console. It starts a new generation, as above.
- **New ids:** when UniFi calls the same site by another id, as after the update to Network 11, Core asks for the same
  proof.
- **No gateway connected** in that read tells nothing, even if it shows another site. The last snapshot stays, and
  the edge reads again until a gateway is connected. Until then the alert "UniFi controller request failed" names the
  reason, as does the last read's error (`console_unproven`). If it lasts beyond the maximum age, DNS is refused.
- **No gateway recorded,** because no read ever showed exactly one connected: the change starts a
  new generation at once.
- **Back to the old address** before the new one is proven costs nothing.

## Assignment lifetime and recovery

By default the controller is read every five minutes and each complete read
can authorise access for up to 24 hours. Choose a shorter maximum age when
prompt revocation matters more than continuity during an outage. A longer
maximum age applies from the next complete read. Temporary permissions have
their own expiry and still require access to the authorised profile.

If a read fails, is truncated, or loses a previously available group, tag or
adoption capability, Picket retains the last complete snapshot until its
original deadline. Check the last successful read and the expiry shown in
**Networks**. Core refuses future-dated reads and withholds snapshots that
appear to come from the future after a clock correction. It also refuses connection
history dated more than a minute ahead of its own clock. The edge keeps its place and
reads that history again.

**A change that the edge can't take doesn't stop DNS.** If a new configuration or UniFi assignment can't be
fetched or activated, the edge goes on with the old ones, also after a restart. **Access that the change takes
away lasts that much longer.** Core doesn't renew the old assignment, so without the change DNS on the UniFi
networks stops when its lease ends, 24 hours after the last complete read by default. After a minute the alert
`edge_activation_failed` says what can't be used and when DNS stops. Another controller still ends the old
assignment as soon as the edge has the configuration that names it.

The edge checks both its synchronised wall clock and elapsed time since
boot, including time suspended. A service restart in the same boot keeps
that elapsed time. After a reboot or when the boot identity is unknown,
the edge allows for up to 15 minutes and 15 seconds of unsaved elapsed
time. Access can expire that much earlier. Restore time synchronisation
and check for a new complete read before assuming a new expiry.

A clock set back can't bring back access that has ended: the edge goes by the
latest synchronised time it has seen, carried on by the time since boot. Only a
complete read since the boot can show that this time was wrong, as the time since
boot shows how old the read is. No read gives access for longer than its maximum
age.

If the gateway's clock is ahead of the end of access, the edge refuses DNS, and
the alert says that the clock seems to be ahead. After a restart of the edge it
only says that the assignment expired. Once the clock is right again, DNS comes
back within 15 seconds. If the edge restarted or the access ended meanwhile, it
comes back with the next complete read that reaches Core, or later if Core holds
a new configuration back for the edge (see below). After a restart, if
access hasn't ended by the corrected clock, the edge plans that read
within about 15 seconds. If it fails, the usual retries follow.

### Sites with very many clients

Picket lists at most 8,192 clients of a site. Every connected client and every
member of a client group is listed, and of the other, offline clients the ones
seen last. The gateway's page and the client list say how many are left out. That
makes no difference to DNS: when a client that isn't listed connects, its
network's DNS policy applies, and the next complete read lists it. Until then it
can't be renamed or given a profile of its own. A preview by address alone can't
tell which device is meant on such a site; choose the device instead.

If the connected clients and the group members alone are more than that, the site
can't be read, and its assignment runs out. The `edge_unifi_controller` alert and
the gateway's page then name their number, the limit and the time from which DNS
is refused. In UniFi, take clients that are no longer used out of their groups
until there are at most 8,192; the next read renews the assignment by itself. A
site with more connected clients than that is too large for Picket.

### Alerts during a gateway reboot

After a gateway reboot the edge starts before the UniFi Network application,
which can take more than a minute to answer. Until it does, the edge reports
the controller as unreachable. With its default one-minute delay,
`edge_unifi_controller` then counts from no earlier than two minutes after
Core first hears from the restarted edge, so it is raised three minutes after
the restart if the controller still doesn't answer. A failure that begins later
waits only the minute. A delay set through Core's settings API
(`alerts.delays.edge_unifi_controller`) always counts from when the failure
began, including after a restart.

`unifi_snapshot_stale` is raised when no complete read arrives within three
refresh periods. A reboot leaves the controller unread for up to one refresh
period before it, then for the reboot and the application's start. The default
refresh of five minutes gives a 15-minute window, which covers a normal reboot.
A one-minute refresh gives a 3-minute window: in field tests it raised the
alert on two of four reboots, while a two-minute refresh (6 minutes) raised
nothing. With a refresh below two minutes, expect this alert on reboots. It
resolves at the next complete read.

A controller outage differs from a failed assignment download. When Core
offers a replacement for the same controller, the edge serves the unexpired
assignment until it has downloaded and verified the replacement, also after a
restart. A replacement for another controller ends access until it is there.
Check connectivity to Core and the applied revision on the affected edge before
creating a new temporary permission: one that needs the replacement waits for it.

Core can also hold an edge's new configuration back, for example when its lists
need more memory than the edge may use. If you then assign a profile the edge
doesn't have yet, all assignment changes on that edge wait, including ones that
take access away. **Networks** names the missing profile, the reason and how long
Core keeps the previous assignments in place: until one fifth of the previous
lease's lifetime before expiry, at least two minutes and at most twenty minutes
(twenty minutes before expiry for the default 24-hour lifetime, and three
minutes before expiry for the shortest 15-minute lifetime). After that the
changes apply, and clients of the missing profile lose DNS until the edge has
it. An edge that cannot reach Core at that point refuses DNS to every client
until it reconnects.

## Movement and inventory refreshes

An edge can request another inventory read when it learns a
device address or sees the device on another link. The hint to Core carries
a random request ID without the address or device identity. A second hint
follows after about ten seconds if a newer assignment read has not arrived.
New IPv6 addresses on their own and unresolved adoption or network
decisions are paced so that a burst does not cause a read per query.

The edge reads the wired port timeline separately from the client event
list. It spends at most 16 timeline requests per pass, splitting large windows until they fit or reach one minute. After
Core acknowledges a partial batch, the next read resumes at the last
processed boundary. Complete reads overlap by ten minutes to catch late
events. A still-full minute is marked as a gap.

Port events take precedence over contradictory wired snapshot locations
for 15 minutes. This allowance is an estimate for delayed controller
updates. Unsupported or forbidden timelines, unrecognised replies and
partial results leave explicit gaps. A working inventory alone cannot
prove that a device was on a particular port at query time.

The client event list may take five seconds in all. If a read of more than a
day, such as a site's first, takes longer, the edge keeps the pages it has and
marks the older part as a gap. A shorter one is tried again as a whole.

On restart and on the first complete read at least an hour after the last
full snapshot, the edge sends Core the full list of connected devices.
Between these snapshots it sends changes. This rechecks departures that a
recent port move may have hidden. It uses the same controller reads.

## Optional refresh hints

Periodic reconciliation works without a webhook. To request an earlier read,
configure `unifi_webhook` in the edge’s `edge.json` with a `listen`
address and a random `token` of 32–128 letters, digits, hyphens or underscores.
Use a separate token for this purpose. Protect the configuration file and
exclude the token from logs.

The hint listener speaks HTTP. Bind it to loopback and terminate HTTPS at a
trusted local reverse proxy if the sender is remote. Forward only
`POST /unifi/hint` and set the `Authorization` header to `Bearer` followed by
a space and the token. Limit inbound access to the controller. The edge drops
the payload and schedules an authenticated API read. A 202 response means
the hint was accepted. A 429 response means the rate limit was reached.
Neither response changes membership or confirms policy activation.

## Changes and replay

When using the API to create, update or remove a binding, send as `base` the
network's bindings that the change started from, each `id` with its `profile`
(`{}` for a network without any). Core refuses the change with `intent_changed`
when they are others by now: read them again before saving.

A query preview with a source address alone cannot prove
which interface or device sent a request. It then reports
**Unverified identity**. Use a retained query to see what the
edge actually decided.

Replay uses the MAC and profile from the query. Renaming a client or
changing its group today cannot supply yesterday’s identity.

A filter rule can name the profile that answers with `$ctag=picket_` and the
profile’s ID, each `-` written as `_`: `||example.com^$ctag=picket_kids`
applies only while the `kids` profile answers.

### What logging changes

**Query log** limits internal traffic, processing and storage. Choosing
**Blocked and problem queries** stops the records of ordinary allowed queries
for that profile. Configured checks still run. A lookup check sends Core the name, type and profile without
identifying the device.

During a rule update, Core also checks queries that the log skips. The
edge sends the device key once, along with the assignment revision
and DNS decision. This lets Core evaluate `$client` without a second MAC
field or a topology lookup.
These records follow the [temporary replay retention rules](decisions/0043-transition-replay-without-query-records.md).
A replay alert can keep a copy as evidence.

**External privacy** applies independently of logging. An upstream resolver
or lookup service may learn a queried name even when the log leaves the query out.
Review the configured destinations and lookup scopes before enabling them.
Picket keeps UniFi device identity and topology out of those requests.
See [what leaves Picket](decisions/0042-checks-without-query-records.md#internal-processing-and-external-privacy).

## Investigating a query or a replayed alert

Delayed feed and provider matches are grouped by device and serving edge.
Each alert counts and retains only its own matches. Provider answers without
a retained query stay separate and anonymous.

Start with the alert’s **Device context at first alert**. Use the
individual query details to investigate a later match. Check the edge, time,
source, profile and assignment revision before looking up the device in the
current inventory. The profile describes the decision at the edge. Membership IDs describe what the controller last reported at or before
that time. A change between reads can make these differ.

A switch port identifies a place to investigate. Several bridged guests can
appear there alongside their host. If the host translated the traffic, only
the visible host can be identified. For a wireless client, distinguish its
access point from the switch port serving that access point. The panel lists
up to four reported parents and sixteen other devices sharing the port.

| Evidence | How to interpret it |
| --- | --- |
| Observed | The edge saw the device identity, or a controller observation covers the query time. Check identity and location separately. |
| Inferred | An address binding identified a single device in the historical network. Address reuse can prevent that inference. |
| Stale | An earlier location exists, but a gap prevents confirming it at the time of the query. |
| Unknown | There is insufficient evidence. A device’s current location cannot fill this gap. |

Check for clock ambiguity around a move. Core keeps location changes for
the query retention window or six hours, whichever is longer. For devices
still present or seen during that window, it also keeps the starting location
and address snapshot. Departed devices and old controller generations age
out once their history no longer covers that window. After an
interruption the edge looks back at most 72 hours. While evidence is missing,
Core can update the saved alert context from earlier observations arriving
within six hours of the query. The saved context stays with the alert when
history expires. Suppressed queries and temporary transition checks do not
gain an identity from this history.

## Local device images

UniFi devices show the picture that your UniFi console has of their model. Picket
asks no server on the Internet for one, and neither does your browser. After a
complete read, Core tells the gateway which pictures it needs. The gateway asks
the console it already reads, with the same API key, and sends them to Core. A new
device shows its picture after the next read. Core asks about each picture once a
day, and takes a changed one. [Decision 0350](decisions/0350-unifi-device-pictures.md)
has the reasons.

A device shows a drawing when the console has no picture of its model or runs an
older Network version without the list of models. This is no fault: it raises no
alert and has no effect on policy. While the console can't be reached, the
pictures Core has stay. Clients, such as phones and printers, always show a
drawing: their pictures are not on the console.

UniFi Devices and the UniFi device inspector show a device's current picture.
Alert and query details show the one saved with their device context. The browser
loads pictures only from Core, by content hash, and only for a signed-in
administrator.

`DATA/unifi-icons` holds the pictures and is not part of backups. On a fresh host
Core gets them again after the first reads; alerts from before the backup may then
show a drawing. Core deletes a picture once no console, current read, alert or
history uses it. It keeps at most 2,000 pictures and 32 MiB.
