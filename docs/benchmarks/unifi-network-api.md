# UniFi Network API capability checks

The observations below apply to Network 11.1.61. They establish what the
controller can expose. A Picket deployment must still verify the selected
site, credentials, response shape and effective rules. The internal Network
API can change independently of Picket. Never infer write access from a
successful read.

## What the controller exposed

| Capability | Evidence | Limits |
| --- | --- | --- |
| Active and saved clients | Site reads of `stat/sta` and `rest/user` included group IDs. A saved client could exist without a current attachment. | A saved client alone cannot establish a current address binding. |
| Group assignments | `network-members-groups` returned stable IDs and offline members. The same client could join two groups. Renaming a group preserved its ID. The API accepted a second client group with a name already in use; only the web form refuses it. | A controller read has to cover every referenced object. A name can belong to several groups. Duplicate device tags were not tested. |
| Client rename and group writes | A saved client could have an alias. Empty client groups with a Picket prefix, membership edits and removal worked with write access. Deleting a device tag worked at `DELETE /v2/api/device-tags/<id>` (200 with an empty body); the site-prefixed DELETE route returned 405. | Check the result by reading the object again. Avoid unrelated membership changes. Not tested: what deleting a client group does to a UniFi rule that uses it. |
| UniFi device rename | `PUT rest/device/<_id>` with a `name` alone renamed an adopted switch and returned the updated device. `stat/device` then showed the new name and, live statistics apart, only a new `cfgversion`, `known_cfgversion` and `provisioned_at`. About 10–15 s later its `state` was 5 for 1–2 s. It did not restart, and its wired client stayed connected. | `rest/device` answers no reads (404): find the `_id`, here a UUID, and read back in `stat/device`. An empty name is accepted, but `stat/device` then shows the model's, so only the reply shows it cleared. Samples were 1–5 s apart. Not tested: an access point with wireless clients. |
| Infrastructure | `stat/device` returned uplinks and port metadata. A temporary tag update was confirmed by reading back membership before cleanup. | Test the API key's permissions and adoption fields separately. |
| Device images | Network 10.6.109 and 11.1.65 listed the models of the adopted devices at `v2/api/site/<site>/models`, on 11.1.65 as `{"model_list": […]}`, each with an `id` and a `default_image_id`. With the API key, `/app-assets/network/react/images/uidb/<id>_default_<default_image_id>_64.png` returned the picture, and a repeated request with its `ETag` returned 304. Without a valid key both returned 401. Clients exposed fingerprint IDs. A saved client's `ai_icon` held an uploaded icon: an ID and image addresses. The controller refused addresses outside `ui.com`. `icon_filename` was the ID of a UniFi product's icon in Ubiquiti's public catalogue. The same catalogue gave one icon for each adopted device's `model`. | `icon_filename` is not a custom upload. The `ai_icon` was written through the API with a public image. An upload made in the web UI was not tested. 38 of 245 models had no picture (404). |
| Wired movement | A site-wide `ports/history/timeline` read with millisecond bounds returned cable moves. Narrow overlapping windows also returned the events. | Topology could show the old switch port after a move. Use it for parent relationships, prefer port events for location, and show uncertainty. |
| Network interception | The site NAT endpoint accepted a network-scoped rule per family and supported read, in-place port change, disable, re-enable and delete. | Test the resulting rules and listener. A successful API write alone cannot establish interception. |
| Object Manager block | The generated policy referenced the object and source network. The effective rules used source sets and a drop before the zone default in each family. | Packet-flow checks for the block were IPv4 only. Verify IPv6 independently. |

Network 11.1.61 uses `device-tags` with `member_device_macs` (listing, creating and updating
under `/v2/api/site/<site>/device-tags`, deleting at `/v2/api/device-tags/<id>`). Membership
edits send additions and removals. A site-wide NAT rule index must be unique
across both address families. A port-only filter must omit the destination
address. An empty address was rejected.

These rules are built into the fake controller that the tests share
(`crates/picket-unifi/src/testkit.rs`):

- A source or destination NAT rule needs a translated address. A masquerade
  rule may not have one, including an exclusion.
- A firewall group filter may not also set an address, port or network, even
  an empty one. The groups it names must exist.
- A firewall group name is unique and has at most 64 characters. The API set
  no limit on NAT rule descriptions or WAN SLA names up to 256. The
  32-character limit belongs to the web UI.
- Deleting a firewall group succeeded while an enabled NAT rule still named
  it. The rule stayed and could no longer be updated. Delete the rules first.

In the wired timeline, `source_mac` identifies the reporting switch. Both
ends can report a link, so use the parent's port. Wireless connect and
disconnect entries came from `system-log/all`. These formats were checked
against redacted responses. Wireless roaming, pagination limits and live
moves still need verification on the intended firmware.

## The rule Picket sends

On UniFi OS 6.0.19 with Network 11.1.61, the NAT endpoint took the IPv4 DNAT rule Picket sends
(`apps/picket-edge/src/controller/nat.rs`, `desired_body`) with 201 and returned it as a bare
object. Reading it back added `_id` and `is_predefined` and changed nothing. An update kept the
`_id`. Creating, updating and deleting each reached iptables 4 to 5 s later. The rules were in
`UBIOS_PREROUTING_USER_HOOK`, one each for UDP and TCP on the network's bridge, without a comment or
the rule's ID. A client's queries to the gateway and to an outside resolver reached the redirect's
target over both. The admin's key had the role `admin` on the site.

On that gateway nginx held TCP 443 on every address and dnsmasq held port 53. Ports 5335, 853 and
9853 were free, and a client on the network could reach them.

Not tested: IPv6, a guest or isolated network, and whether real devices stay connected while a rule
is applied. The client was a virtual one on the gateway, and UniFi detached it when it applied the
rule.

## Packet-flow observations

A temporary responder received TCP and UDP queries for both the gateway and
an off-network destination over IPv4 and IPv6. The original client address
was visible. After the listener port changed, the two rule IDs stayed the
same and all eight cases still reached the responder. Disabling the IPv6 rule
removed IPv6 coverage alone. Deletion removed interception.

With an Internet block, a permission at the zone default was never reached.
The same permission immediately before the block and associated logging
allowed the intended IPv4 traffic. An earlier administrator exception still
worked. Multiple blocks, overlapping denies and stale source sets need
separate tests.

An ingress redirect left locally generated DNS on the gateway resolver.
Local redirection preserved loopback addresses for both transports and
families. That observation cannot distinguish a forwarded request from the
gateway's own request. It provides no evidence for enabling gateway
destination enforcement.

## Gateway policy checks

On Network 11.1.61 the UI excluded Gateway as a source. An equivalent
API-created policy appeared enabled but left the IPv4 and IPv6 filter
tables unchanged, including after a UI edit. The gateway could still
connect over IPv4. An Internal to External control policy installed rules
in both families and blocked the client over IPv4. The gateway output path
stayed unchanged throughout. IPv6 connectivity was unavailable for this
test, so only rule placement was checked for that family. These observations
cover one installation. Check effective rules on other releases.

## Integration API v1 firewall policies and DPI DNS blocking

Checked on UniFi OS 6.0.19 with UniFi Network 10.6.109 using the same `X-API-KEY` header under
`/proxy/network/integration/v1`:

- **Site IDs:** `GET /integration/v1/sites` returns paginated sites whose `id` is a UUID and whose
  `internalReference` matches the legacy/v2 site slug (`default`).
- **Zones and DPI apps:** `GET /integration/v1/sites/{siteId}/firewall/zones` returns system zones
  (`Internal`, `External`, `Gateway`, `Vpn`, `Dmz`, `Hotspot`, `metadata.origin: "SYSTEM_DEFINED"`)
  and custom zones. `GET /integration/v1/dpi/applications` lists DPI application IDs by name
  including `"DNS over HTTPS (DoH)"` and `"DNS over TLS"`. The site DPI toggle is readable at
  `GET /api/s/<site>/rest/setting` under `key == "dpi"` (`enabled`).
- **Policy CRUD and strict `PUT` schema:** `POST /integration/v1/sites/{siteId}/firewall/policies`
  returns `201` with `id`, `index`, and `metadata`, accepting `action: {"type": "REJECT"}` for
  both `PORT` and `APPLICATION` destination filters across `Internal`, `Vpn`, `Dmz`, and `Hotspot`
  zones (`IPV4_AND_IPV6`, `loggingEnabled: true`). `PUT .../policies/{id}` returns `200` on a
  clean request body but rejects response-only fields (`id`, `index`, `metadata`) with HTTP `400`
  (`api.request.unknown-property`). `DELETE .../policies/{id}` returns `200`.
- **Ordering and admin `ALLOW` bypasses:** `GET`/`PUT .../firewall/policies/ordering` (query params
  `sourceFirewallZoneId`, `destinationFirewallZoneId`) orders user-defined IDs in
  `beforeSystemDefined` and `afterSystemDefined`. Newly `POST`ed policies append to the end of
  `beforeSystemDefined`. Placing an administrator `ALLOW` policy for one external resolver ahead
  of Picket's `PORT` (`53, 853`) and `APPLICATION` (DoH/DoT) `REJECT` policies restored both DoT
  and DoH to that resolver while keeping DoT and DoH to other resolvers rejected.
- **Effective iptables, DPI behavior, and logging:** Policies appeared in both IPv4 and IPv6
  `UBIOS_<ZONE>_LOCAL_USER` and `UBIOS_<ZONE>_WAN_USER` chains ~4–6 s after API write. The
  `APPLICATION` policy emitted `-m dpi32 --cat-app ... -j REJECT` and requires omitting
  `connectionStateFilter` (all states) so DPI can inspect TLS ClientHello/SNI on established TCP
  streams; SNI-based DoH resolvers were rejected and logged in UniFi Flows (`nflog-group 1`),
  whereas IP-literal DoH (no SNI) was not matched by `dpi32` and requires `Enforce` destination
  mode. Because `dpi32` is not in the helper's `PURE_MODULES`, Picket orders its DPI policies
  above any enabled zone-wide or per-network `Block All` catch-all so they never enter
  `PICKET-FWD` guards.

## Access required for verification

Use a protected key limited to the selected sites. Read access must cover site
and network inventory, adoption, active and saved clients, membership, tags
and the histories used for attribution. Verify historical coverage separately
from current inventory. Missing history leaves a gap in location evidence.
Missing policy-critical inventory prevents activation of a new snapshot.

Membership and alias writes require the corresponding client or device permissions.
Redirect provisioning also requires site NAT management. Treat missing endpoints, denied operations and incomplete lists as
distinct outcomes. Never probe write support by changing a production object.
