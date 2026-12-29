# 0080. Use the AWS SDK for SQS feed triggers

Issue: #146.

## Dependency assessment

On Linux x86-64 at `21cd13a`, `cargo tree -e normal -p picket-core` grows from 297 to
306 distinct package versions. Enable only `rt-tokio` on `aws-sdk-sqs` 1.123.0 with default
features disabled. The new runtime packages are `aws-sdk-sqs`, `aws-runtime`, `aws-types`,
`aws-smithy-runtime`, `aws-smithy-schema`, `aws-smithy-json`, `aws-smithy-observability`,
`regex-lite` and `fastrand`. Smithy runtime-api and types move one patch version each.
The SDK depends on the signer already in core. Picket uses the SDK credentials type and
keeps a direct dependency on `aws-credential-types` for its async provider adapter. The fake
queue (`picket_download::testkit`) uses `aws-sigv4` to verify the signatures on received HTTP requests.

The custom HTTP connector uses the configured feed client's connection pool, resolver, roots
and timeouts. The Linux graph retains one rustls (0.23.46) with AWS-LC and adds no OpenSSL,
ring or SDK HTTPS backend. The existing openssl-probe locates certificate files. The workspace's
`cargo deny --all-features --locked check` passed advisories, bans, licenses and sources.

Before migration, a throwaway build linked both SDK operations into the existing core binary.
The baseline stripped to **45,394,488 bytes**, the probe to **47,916,856 bytes** (+2,522,368 bytes,
5.6%). Both targets started empty, with the same Rust 1.100.0 release profile, cached
crates and the built-in placeholder UI. The baseline took 487 s, the probe 518 s.
They shared a four-CPU Linux host during part of compilation, so these wall times describe
this run. The dependency and size cost fits the migration.

The integrated implementation measured as follows with `cargo build --release --locked
-p picket-core --bin picket-core`. The integrated build shared the host with verification,
so the wall-time difference includes CPU contention.

| Linux x86-64 release | Baseline | SDK-backed | Change |
| --- | ---: | ---: | ---: |
| Stripped deployment binary (bytes) | 45,394,488 | 48,282,296 | +2,887,808 (6.4%) |
| Binary with line tables (bytes) | 240,696,880 | 253,675,176 | +12,978,296 |
| Clean release build (seconds) | 487 | 675 | +188 |

Both builds use the same UI placeholder. The integrated binary dynamically needs libc, libm
and libgcc_s. The SDK adds no runtime shared library to the deployment.

## Request ownership and redelivery

One SDK client lives for the lifetime of a poller. For each operation the credentials provider
reads Picket's secrets and the connector obtains the feed HTTP client for the current resolver.
The SDK signs and decodes the operation. Only its regional SQS endpoint may receive the signed
request. A redirect ends the operation. SDK protocol traces can include receipt handles and
message bodies, so these calls run without a tracing subscriber. This also suppresses Picket's
connector spans for the call. The poller records the HTTP status and a bounded error code
outside that scope. The service's free-text error message stays out of status.

A successful receive can return ten 1 MiB message bodies. JSON escaping can expand each
input byte to six bytes on the wire. The connector accepts up to 61 MiB for that response,
including 1 MiB for the envelope and message metadata. It buffers the response as it arrives.
Each poller (one per SQS queue with an enabled subscriber, #322) has at most one receive in
flight. With `P` active SQS pollers, the connector
can therefore admit up to `P × 61 MiB` of encoded receive data at once. This is the accepted
aggregate bound. Allocator overhead and decoded SDK objects consume additional memory.
Delete responses and HTTP error responses retain the 1 MiB limit.

Configure the SDK for one attempt. Picket owns the receive backoff and the independent delete
backoff, including credentials, transport, service errors and failed entries in a successful
batch. This keeps the first failure visible to alerts and lets cancellation, new credentials
and a new receipt take effect between attempts. The transport's deadlines cover each exchange.
The shared queues of #322 (one poller per queue, whatever its subscribers) reuse these schedules.

Keep the bounded in-memory pending deletes. Relying entirely on redelivery would delay recovery
until the visibility timeout, obscure the end of a delete-failure alert, and risk hot polling a
queue that redelivers immediately. Expired handles wait for redelivery, and a restart recovers
through the durable nudge and recent IDs. A successful batch entry leaves the retry set even
when another entry fails. If several delete chunks fail in one round, each failed entry keeps
its own retry or redelivery outcome. The status field `last_error` reports the latest failure
from the round and bounds the diagnostic retained per poller.

A signed request stops at the first redirect, including same-origin redirects. A deletion absent from both result lists remains pending
until SQS confirms it or the usual bounds expire. Disabling a poller also cancels an in-flight
delete immediately. An ambiguous deletion is safe to redeliver because its nudge is durable.
A receive response with more than the ten requested messages, or any missing, empty or oversized
message ID or receipt handle, fails the whole batch before Picket records a nudge or deletes a message.
Valid siblings must then wait for redelivery after the visibility timeout. A provider that
repeatedly returns malformed batches can delay valid work indefinitely. Rejecting the batch
keeps the durable nudge and acknowledgements tied to a fully validated receive.
