# 0110: Query previews evaluate policy on core without contacting an edge

Issue: #183.

## Decision

`POST /api/ui/v1/preview` takes an edge, device key or address, name, query type,
optional source address and named listener profile, and a policy. `before` and
`after` compare policies for the same inputs. A proposed policy takes the same
`ImpactBody` as `POST /config/impact`. The device and profile pages open a small
preview sheet; pending bundle, client and profile changes can also open it from
their impact summary, comparing the draft with serving policy.

The normal UI session, authorization, same-origin and `X-Picket-UI: 1` checks
apply. This is a POST because its bounded request contains a sample answer and
possibly a proposed configuration write, not because it stores a result.

## Policy identity

* Serving uses the publisher's **existing** immutable config snapshot, including
  per-edge held/budgeted bundle heads. It never calls `current_or_render`, renders
  a new serving config, publishes, or pins anything. A not-yet-published edge gets
  `409 policy_not_ready`.
* Every result names the serving configuration and bundle heads, the last
  reported applied configuration and structured bundle versions, and the heads
  actually evaluated. Online state and applied versions are sampled inside the
  evaluation reader, after any database queue wait. Confirmation requires an
  online connected edge, the same
  configuration and all plain heads. A disconnected edge, differing head or
  partially activated bundle is unconfirmed.
* Proposed changes reuse `ConfigStore::preview` and impact's write decoding.
  The transaction always rolls back, without publishing a configuration
  generation. The proposed model is rendered purely in memory with the same
  core-address admission inputs as serving publication; its evaluated heads
  include only the rendered edge configuration. Serving and proposed inputs are
  captured separately; the result notes that other saves or builds can contribute
  to their difference. Unchanged bundle
  definitions use retained serving inputs; newly referenced bundles may use
  current compiled heads. Changed bundle definitions use current pinned feed
  snapshots and the shared matcher. That result explicitly warns that future
  compilation and pattern admission can change it. Proposed rendering also uses
  lookup-module capabilities from the edge's hello only when its key matches the
  proposed edge definition, as normal publication does. No build is scheduled.
* `{ "head": "…" }` selects one retained **bundle** version in the serving
  configuration. Other bundles, profiles and device assignments stay those of
  the serving configuration. The label is `historical_bundle`, not a claim to
  reconstruct an entire historical edge. This follows the issue's bundle-version
  input while avoiding an invented historical configuration. Gone versions or
  feed runs answer `410 version_not_retained`, like bundle explain.

## Evaluation

The preview uses the device-protection selector against the captured config's
clients and profiles, not today's assignments. A named profile models a listener
endpoint and still checks source admission. A device key can use its retained
last address on the requested edge; an explicit source address overrides even an
IP-address device key. Device identity is resolved against the serving snapshot
once and held fixed across both policies, including proposed client membership
changes. The result identifies the address and MAC, how each was chosen, and the
query timestamp when a log supplied the address. An unknown address is disclosed rather than invented;
admission that needs this address is unknown, rather than a claimed refusal. Likewise, when a
reached stage has a candidate rule whose `$client` address range, plain or negated (`~`), could
decide it, the result is unknown and names that rule, since the edge decides it by the address;
the sample's fate is then unknown too. A known address keeps the result definite.

Retained bundle evaluation uses core's existing replay candidate reader and
`picket_rules::BundleMatcher`: version-specific definitions, pinned feed runs,
public-suffix semantics and the compiler's pattern-admission cutoff. This avoids
loading a whole bundle for each UI request and shares the existing replay and
compiled-bundle parity contract. The response includes matcher roles for
exceptions, modifiers and `$badfilter`, not just a boolean membership answer.
Allow bundles precede block bundles, exceptions continue through the remaining
bundles, and host mappings use `host_mapping_rewrites`.

Meta query types (OPT and 128–254) are rejected before policy evaluation because
the edge answers NOTIMP for them. Forward zones and managed listeners use the
edge's first 256 attachments and 64 listeners, respectively, in configuration
order. Client selection and admission use the edge's first 4,096 clients and
source entries. Canonical duplicate source prefixes keep their first owner,
including when that owner's profile does not admit the source; distinct more-specific
prefixes still participate. Matcher context uses the first 64 client tags, and managed answers
use the first 32 advertised listener addresses before filtering by query type.
Managed listener names and their direct children, local/private reverse names,
forward zones and minimal ANY answers precede or bypass the same stages as at the
edge. Managed answers include only the requested address family and report
NOERROR/NODATA for other types or an absent family. Sync providers are
listed with their scope and query-type eligibility, never called. Async providers
do not decide a DNS response and are not evaluated.

A sample is an answer section at age zero. It supports A, AAAA and CNAME records;
other types are rejected explicitly, so unsupported HTTPS/SVCB hints cannot be
silently ignored. It is encoded in memory and passed to the edge's own
`picket_wire::answer::check_answer` scrub/facts path. Unrelated owners are removed;
invalid or cyclic chains and RRsets exceeding the selected edge's configured
limit yield SERVFAIL. CNAME names are checked before addresses,
with the same query types and skip-after-allow behavior as the edge. Host mapping
rewrites and ordinary rewrite addresses get the same clamped answer TTL. HTTPS/SVCB
rewrite hints use the shared wire encoder and validated RDATA facts, including
its AliasMode behavior; records the edge cannot encode create no grants. Conditional
firewall requests use the scrubbed answer facts and the shared served-TTL rule,
so duplicates removed by the scrub contribute no TTL. They report each address,
the longest TTL among its retained records, and
`TTL + grace + confirm-before-answer slack`, clamped to the helper's timeout bound.

## Unknown edge state and read-only boundary

The evaluator receives only snapshots, a database reader and entry-store readers.
It has no resolver, provider client, grant writer, query-log writer, metrics writer
or edge request handle. Both sides share one request-local replay cache. The proposed-write
transaction is the only write-capable operation and always rolls back. A blocking
evaluation retains its database reader slot through cancellation, returning the
connection to the pool when that work finishes. The optional log-based address
lookup shares this slot and starts only after the edge is validated.
Preview entry readers report damaged segments without marking live feeds for
rebuild; normal serving and build readers retain their repair reporting.

Temporary allows, provider cache/verdict state, resolver cache freshness, cold-part
availability, in-progress activation, runtime firewall interfaces/exemptions and
existing grants are unknown. An eligible provider can block or fail closed; a
missing CNAME target can change an answer; an upstream failure or helper refusal
can produce SERVFAIL. The result states these limits. Grant requests are conditional
policy calculations, not promises of installed entries or successful acknowledgement.

Bounds: the UI JSON body cap, DNS name/type validation, 64 sample records / 16 KiB,
and 4,096 live candidate entries loaded per policy evaluation across all changed
bundles. The budget counts the live entries a read delivers; records the reader
skips first, such as closed ones, are bounded by the feed store's size instead. Each changed bundle loads its pattern rows once, its
IP rows once if needed, and its matching key rows for each stage. Its matcher is
built once per distinct loaded row set and reused by every stage that loads the
same rows, so stages without key rows share one matcher for names and one for
addresses; at most four are kept per bundle. Each bundle's decision for a value and
query type is computed once per evaluation, so provider scope checks reuse the
ladder's work. The display holds the first 256 matcher stages
and 128 matches per stage, plus the deciding stage even when it falls later. Entry reads stop before unbounded
accumulation or sorting; segment key reads stream records instead of buffering
the entire key. Exhausting the entry budget produces an explicit
incomplete/unknown result. Truncating the displayed trace adds a note while
preserving the decision computed from all candidates. A sample
without a terminal CNAME answer is disclosed as incomplete evidence.

## Verification

Integration tests compare the preview with the compiled bundle reader for exact
and subdomain rules, exceptions, `$badfilter`, typed modifiers, mappings and allow
bundles. They cover CNAME response checks, scrubbed unrelated records, profile
bypass, proposed rollback, serving/historical differences and missing versions,
source selection, applied-state confirmation, auth/CSRF and input bounds.
Counting provider and upstream mocks plus stored grant/log/config counts and
metrics snapshots prove that completing a preview creates no side effects. Tests
wait on response completion and core's completion signals, without sleeps.
