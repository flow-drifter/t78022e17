# Reusable outbound proxies

A feed provider selects a named proxy or connects directly using core’s configured resolver. A proxy stores its protocol, a numeric IP address and TCP port, and optional credentials. Existing proxy definitions default to SOCKS5. The username may be plain text or a global secret reference. Plain text is visible in configuration and exports. The password always references a global secret.

| Proxy protocol | Connection to proxy | Destination |
| --- | --- | --- |
| SOCKS5 | SOCKS5 with optional username/password authentication | SOCKS5 CONNECT sends the destination name for remote resolution. |
| HTTP | HTTP/1.1 CONNECT with optional Basic authentication | The proxy resolves the destination name and opens the tunnel. |
| HTTPS | TLS to the proxy, then HTTP/1.1 CONNECT with optional Basic authentication | The proxy resolves the destination name and opens the tunnel. |

Core dials the configured IP directly. For HTTPS proxies, the optional TLS server name sets the certificate identity and SNI without a DNS lookup. When omitted, the certificate must cover the configured IP. The proxy certificate chain is verified against the built-in Mozilla roots. Destination HTTPS performs its own certificate and hostname checks inside the tunnel. The named trust-store work in #11 will supply separate CA selection for the proxy. SOCKS5 and HTTP send proxy credentials over an unencrypted link and require a trusted network. Credential fields accept 1–255 UTF-8 bytes. Basic authentication rejects colons in usernames and control characters in either field.

Core applies the provider’s route to downloads and signed SQS receives and deletes. Redirects retain the route. Proxy authentication stays separate from destination credentials and AWS signatures. An explicit route failure follows the provider’s normal failure policy. Environment variables do not select a route.

When adding a GitHub file by URL, core discovers the default branch through the matching repository provider’s route. When a new branch needs a provider, it inherits the repository providers’ shared route. A new repository starts on the direct route. If choosing a route is ambiguous, add the file from the intended provider. If the providers or their routes change during discovery, core returns HTTP 409 and the caller can retry with the current configuration.

Core keeps HTTP pools per provider. It resolves the referenced credentials before reusing a pool. A changed address or credential replaces it on the next operation. Editing the proxy protocol, address, TLS identity or credential references invalidates feed source and listing generations, so results from checks already in progress cannot overwrite newer state. Rotating the value of a credential refreshes authentication on the next operation. A response already streaming can finish. Before each new request, redirect hop, or connection attempt, the transport checks the stored provider incarnation and route revision. Local credential rotation advances that revision. A direct check also verifies its selected resolver before its next request or connection. A prepared check whose route has changed fails before it sends the next request. A local credential revision or route edit also interrupts the affected SQS long poll or backoff. The same poller keeps pending receipt handles and retries them through the new route. Each signed operation, fresh SQS connection and result checks the stored provider incarnation and trigger revision. Replacing the trigger or toggling the provider’s enabled state advances that revision even if the next edit restores the original settings. A new provider incarnation or trigger revision retires the old poller’s receipts. If an authenticated route changes during a secret read, core discards the credentials before connecting. An externally supplied credential is read once per download check or signed queue operation. The scheduling model epoch continues to describe the same feed source. Origin rate limits keep the module’s existing quota scope across a proxy change, including a rate-limit response from an earlier in-flight request.

SOCKS5 provider traffic uses the SOCKS implementation in reqwest. Its 262-byte handshake buffer limits the combined credential and destination length. The client checks each request and redirect against that limit before connecting. The stream connector writes separate frames and accepts up to 255 bytes each for the username and password.

Exports containing a proxy use portable format 2 so an older core refuses the document. A configuration without proxies still exports in format 1.

## Upgrading a test installation

Core requires database schema 23 even when every provider connects directly.

1. Pause configuration edits on the old core from export through cutover. The export captures a snapshot. Later provider edits stay in the old core’s data directory. Export with the schema-21 or schema-22 binary and retain both the original export and the directory for rollback. If an edit is necessary during staging, take a fresh export and repeat the preparation and restore steps before switching traffic.
2. Prepare a copy of the export for the new core. In `configuration.feed_providers`, record the IDs of enabled providers whose `trigger.kind` is `sqs`, then set `enabled` to `false` for each of them in the copy. Restore starts pollers for enabled SQS providers as soon as it reloads the configuration. Disabling them in the copy keeps the old core as the only queue consumer during staging.
3. Initialize a fresh directory with the new binary and the same LAN CA zones, then restore the prepared copy. The new installation keeps the core identity and LAN CA generated during initialization. Verify that the edges accept its fingerprint and that clients using LAN certificates trust its CA. Supply the required values listed in `missing_secrets` and verify credentials for the enabled providers. Keep the staged SQS providers disabled through these checks.
4. At cutover, stop the old core and wait for it to exit. Switch traffic to the new core, enable only the SQS providers recorded in step 2, and verify that their queue receives succeed. Use **Check now** on those providers to pick up feed changes whose queue notifications the old core already acknowledged after export.

To roll back, stop the new core and wait for it to exit before restarting the old binary with its retained directory. Restore the previous trust settings wherever they changed. Use **Check now** on the old core for providers whose queue notifications the new core may have acknowledged. Configuration changes and history recorded after cutover remain in the new directory.

## Shared configuration integration

This first delivery covers proxy management, the reusable stream transport, feed downloads and SQS on core. The following requirements belong to the remaining lookup and upstream integration in issue #14.

- Lookup providers need their own HTTP route picker on core and edges.
- A DNS upstream group selects its route. Preserve the group when choosing a member on core and on an edge. Pool and health identities must distinguish the same endpoint reached via different routes. Each retry and failover must use the route of its selected group.
- Use SOCKS5 CONNECT for TCP DNS, DoT and DoH. Dial the configured upstream IP through the tunnel and verify the original TLS name and trust store. Reject a UDP member in a proxied group at save and import. Until an HTTP(S) CONNECT stream connector is implemented for DNS, reject HTTP and HTTPS proxy references on upstream groups as well.
- Keep the provider's HTTP proxy independent of its DNS group's proxy. Direct provider HTTP can resolve through a proxied group. With a provider HTTP proxy, the destination name goes to the proxy without a local lookup. A DNS verdict provider's query must reach its selected DNS group.
- Deliver only the routes of groups and providers actually run on each edge. Persist references in its configuration and credentials in the edge's sealed envelope. Test offline restart and credential rotation through the manifest activation path.
- Test both a download provider and a lookup provider resolving on core through a selected group over DoT and DoH. Reuse one endpoint in two groups with different proxies. Disable one proxy with a reachable direct destination and verify failure, route isolation and the absence of any direct query.
- The live-defaults work must preserve explicit route selections and intentional direct overrides. A proxy edit is a live change to a shared object. It must reach existing consumers without copying settings or combining provider-owned verdicts, quotas or breakers.
