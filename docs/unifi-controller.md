# Connecting UniFi Network

Use one designated Picket edge for the controller. Other edges receive their
own assignments over their authenticated connections to Core. Changing the
profile itself affects every edge using it. Changing a binding affects the
selected edge and site. Changing a membership in UniFi affects every consumer
of that object, including other applications.

## First connection

1. Give the designated edge a route to the console HTTPS address and a way to
   resolve its hostname while local DNS is unavailable. Avoid a resolver that
   depends on this integration starting first.
2. Use a read-only API key for initial setup. Save the key in Picket’s secret
   store. In **Networks → Controller settings**, select the designated edge,
   provide the console URL and select the saved key.
3. Verify the console certificate. Use a trust store for a private CA or a
   SHA-256 fingerprint for a specific certificate. Check the fingerprint
   independently. After certificate replacement, verify the new fingerprint
   before updating it. Keep controller writes off during setup.
4. In each participating edge’s settings, enter the stable UniFi site ID.
   A site name, Wi-Fi name or VLAN number cannot identify the site. Confirm
   the reported site, controller status, permissions and last successful read.
   Expect DNS to be refused until a valid assignment grants access. Plan this
   change with local management access available.
5. In **Networks**, select the edge, assign an ordinary DNS profile and
   preview the effect before saving. Add named profiles only where needed.
   Leave networks blocked if only a specific group should use DNS. Review
   **Client Devices** and **UniFi Devices** separately. Infrastructure,
   including the gateway, needs a single distinct mapped tag profile.
6. Compare the offered revision with the revision the edge reports as applied.
   An accepted write still needs a matching controller read and activation on
   the affected edge. Check the applied revision again after a reconnect.

Use the [assignment rules](decisions/0260-network-assignments.md) to interpret
a refusal. A known client is not proof that a current source address belongs
to that client. A later observation cannot establish an earlier location.

## Controller changes

Enable writes only when the API key has the required role on every configured
site. If a read times out or a write is interrupted, inspect the object in
UniFi and check the next complete read before retrying. Membership changes
must preserve unrelated groups, and Picket changes only existing clients and
devices, and only groups and tags bound to a profile. A new object with the
old name needs an explicit binding to its own ID. A group or tag Picket creates
counts as verified only by the ID the controller returned for it.

A write is verified by a complete read that started after the edge made it,
even when that read reaches Core before the edge reports the write. It is
active on an edge only while that edge applies the current, unexpired
assignment from a read that still shows it.

## Replacing the controller

Changing the designated edge, console URL, API key secret, trust store or pin
starts a new controller generation, and so does removing the controller.
Picket discards the old generation's snapshots and reads and refuses any read
or write made under it. Bindings remain but grant nothing until you confirm
each one against the new console's snapshot, even when its site and object
IDs match the old ones. In **Networks**, check the edge, site, object ID and
previous name. Preview the assignment and save it to confirm. For networks,
confirm the ordinary profile before reviewing each additional named profile.
Remove obsolete assignments in **Inactive assignments**. Changing only
writes, the refresh period or the maximum age keeps the generation. See the
[capability checks](benchmarks/unifi-network-api.md) for version and permission
limits.

The normal reconciliation interval is five minutes. The proposed default
maximum age for a complete assignment is 24 hours. A failed read must not
extend that lifetime, and neither does a longer maximum age: it applies from
the next complete read. A read that loses client groups, device tags or
adoption state that the snapshot had leaves that snapshot in force until it
expires. Core refuses a read dated ahead of its clock, and issues nothing from
a snapshot dated ahead of it after its clock is set back. A longer interval delays the response to access changes.
Use a shorter lifetime when prompt revocation is more important than
continuity during an outage. A temporary permission has its own expiry.

## Optional refresh hints

Periodic reconciliation works without a webhook. To request an earlier read,
configure `unifi_webhook` in the designated edge’s `edge.json` with a `listen`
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
