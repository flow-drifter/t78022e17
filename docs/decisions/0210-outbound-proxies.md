# Reusable SOCKS5 routes

Feed providers select an optional proxy ID. Omitting it keeps direct HTTPS and core's configured resolver. The named proxy stores a display name, IP address with a TCP port, and optional authentication. The username can be plain text or a reference to a global secret. A plain-text username is visible in configuration and exports. The password always references a global secret. A numeric address lets core reach the proxy even when its DNS resolver depends on a proxy. SOCKS5 username/password authentication travels in cleartext to the proxy and requires a trusted link. TLS to the destination still verifies the destination identity.

Core selects the provider's route for a download check and for each SQS receive and delete. SOCKS5 CONNECT sends the HTTP destination name to the proxy, including on redirects. Proxy credentials are independent of destination credentials and signed AWS headers. A failed route follows the provider's existing failure policy. The explicit route takes precedence over environment proxy variables.

Core keeps proxied HTTP pools per provider. It resolves the referenced credentials before reusing a pool. A changed address or credential replaces it on the next operation. Editing a route address or its credential references invalidates feed source and listing generations, so results from checks already in progress cannot overwrite newer state. Rotating the value of a credential refreshes authentication on the next operation. A check already in flight can finish through its existing connection. A local credential revision or route edit also interrupts the affected SQS long poll or backoff. The same poller keeps pending receipt handles and retries them through the new route. An externally supplied credential is re-read at the next network operation. The scheduling model epoch continues to describe the same feed source. Origin rate limits keep the module’s existing quota scope across a proxy change, including a rate-limit response from an earlier in-flight request.

HTTP uses the SOCKS implementation in reqwest. Its 262-byte handshake buffer limits the combined credential and destination length. The client checks each request and redirect against that limit before connecting. The stream connector writes separate frames and accepts up to 255 bytes each for the username and password.

Exports containing a proxy use portable format 2 so an older core refuses the document. A configuration without proxies still exports in format 1.

## Shared configuration integration

This first delivery covers proxy management, the reusable stream transport, feed downloads and SQS on core. The following requirements belong to the remaining lookup and upstream integration in issue #14.

- Lookup providers need their own HTTP route picker on core and edges. Add-by-URL GitHub discovery follows the matching provider’s route and requires a provider choice when routes differ.
- A DNS upstream group selects its route. Preserve the group when choosing a member on core and on an edge. Pool and health identities must distinguish the same endpoint reached via different routes. Each retry and failover must use the route of its selected group.
- Use SOCKS5 CONNECT for TCP DNS, DoT and DoH. Dial the configured upstream IP through the tunnel and verify the original TLS name and trust store. Reject a UDP member in a proxied group at save and import.
- Keep the provider's HTTP proxy independent of its DNS group's proxy. Direct provider HTTP can resolve through a proxied group. With a provider HTTP proxy, the destination name goes to the proxy without a local lookup. A DNS verdict provider's query must reach its selected DNS group.
- Deliver only the routes of groups and providers actually run on each edge. Persist references in its configuration and credentials in the edge's sealed envelope. Test offline restart and credential rotation through the manifest activation path.
- Test both a download provider and a lookup provider resolving on core through a selected group over DoT and DoH. Reuse one endpoint in two groups with different proxies. Disable one proxy with a reachable direct destination and verify failure, route isolation and the absence of any direct query.
- The live-defaults work must preserve explicit route selections and intentional direct overrides. A proxy edit is a live change to a shared object. It must reach existing consumers without copying settings or combining provider-owned verdicts, quotas or breakers.
