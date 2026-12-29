# 0131: Separate delivery channels, and secrets as sealed per-edge envelopes

> Written before the first release. Where this says that there are no installs, that nothing is migrated or
> that an upgrade starts with a fresh data directory, that no longer holds: see [0250](0250-production-upgrades.md).

Issues: #154 (decouple policy, artifacts, requests and secrets), #122 (secrets first-class),
#169 (a rotation shows as applied only once the edge uses it).

## Upgrading

`core.db` goes from schema 16 to 17 (`edge_manifests`, `edge_envelopes` and `edge_keys`; requests
can be retired). The core-to-edge wire changes too: the config object is split (see below), and
`have` reports `secrets` and `secrets_key`. Edge and core must run this release together. There
are no installs yet (README, Existing installs), so nothing is migrated. Start from a fresh data
directory and restore a configuration export. Edges make their secrets key on first start.

## The manifest and its channels

Before, an edge fetched one object that held its policy, bundle and verdict-set heads, release
offer, requests and (planned) secrets. A change to any one of these replaced the whole object. A
config that failed to parse or activate also held back a flush, a revoked allow or a new token.
#154's acceptance test showed the result: a flush accepted for any lookup provider stayed pending
for ever.

The edge now fetches `configs/<fp>.json`, a **manifest**. Its ETag is its own id, and it names
the following:

| Field | What it is | Fetched from |
| --- | --- | --- |
| `config` | the id of the policy (`EdgeConfig`), the BLAKE3 of its bytes | `configs/<fp>/<id>.json` |
| `secrets` | `{id, key}`: the sealed envelope, and which edge key it is for | `secrets/<fp>/<id>.json` |
| `bundles`, `verdict_sets` | target heads | as before |
| `release` | the release offer, never with `install_now` | as before |
| `requests` | `flush_dns`, `flush_lookups`, `install_now`, `revoked_allows`, `granted_allows` | inline |

The rules for these objects:

- Each object is immutable, and only the edge whose fingerprint is in the path can fetch it:
  another edge gets 403, and an id it doesn't hold gets 404.
- A manifest pins what it names, by kind: `config`, `bundle`, `verdict_set` and `secrets`.
- `versions.config`, `have.config`, activation events and the config pins carry the **config's**
  id. The config's id changes only when the policy does, so the Rollout page shows the policy
  version and not the manifest version. `have.fetched` carries the manifest id.

Each round on the edge runs in this order:

1. Apply requests.
2. Take secrets (fetch, verify and open the envelope, then hand its values to the running lookup
   clients).
3. Fetch the config (from disk first, otherwise by id).
4. Converge on the targets.

Each step works on its own. Requests are applied, and their acknowledgements sent, even while the
config can't be fetched, parsed or activated. A new envelope reaches the lookup clients without a
config activation, and a config change doesn't wait on secrets.

## Requests that can't apply

A request is refused when it can't be delivered, and retired when it stops applying. It is never
left pending.

- A lookup flush for a provider that the edge doesn't run `before_answer` gets 409 `not_on_edge`. Async
  providers run on core, so the edge has no cache of them to flush.
- Core renders `flush_lookups` only for providers the config runs. A flush whose provider was
  detached or deleted is **retired** (`provider_not_on_edge`).
- Core retires an `install_now` (`release_not_offered`) when registration settles without
  a release for this edge or offers a different one. The request stays pending while core
  retries a storage failure or waits for the edge to report its architecture.
- Retirement is matched by request id. A request made after the render read its state stays as
  it is.
- `RequestView.state` is `pending`, `applied` or `retired`, and `retired_reason` says why. A new
  request for the same thing starts pending again.

## Holds

An edge over its memory budget keeps its published policy and its bundle and verdict-set
targets. Core can still publish rotations, flushes, releases and install requests alongside
that policy.

A missing lookup module, an oversized object or a sealing failure can block a new policy.
If the edge supports the previous policy's modules and the manifest still fits, core pairs
that policy and its sealed envelope with the current release, install request, cache flushes
and pending temporary allow revocations. A lookup flush goes out only for a provider the
previous policy runs. Clearing a provider's whole cache moves its `cache_generation`: the held policy
takes the new one and drops the provider's verdict set, or takes a generation of its own if the
provider was edited too. A new flush or a change to the revoke list alone changes the ETag. Core
keeps only grants that are still pending and defers new grants until the hold clears.
An edge that lost its local copy can fetch the policy again by id.

While core serves the held policy, its networks' destination access only gets stricter. A tightening
applies at once: entries from DNS answers switched off, requesting-device scope, SERVFAIL when the
firewall set is full, waiting for the firewall before answering. A relaxation of these waits until
the new policy can run, and so does a new network. A network whose destination access changed, that
was removed, or whose controller was replaced opens no destination until then.

A network's redirect goes with its DNS profile, also during a hold. Taken off and set again, it comes
back once the edge is sent the current assignment and the held policy has the network's profile and
every one that a client's group or a device's tag gives. Otherwise it waits for the new policy, as
redirecting clients whose profile the edge lacks would stop their DNS.

The LAN CA's root and core's addresses, with the link to its console, follow during a hold too, each only
while the names in the held policy are the present ones. Core signs an edge's certificate for the present
name, which listeners with another one couldn't use. After a change of name both wait for the new policy.

When the previous policy cannot be served, or a first policy is held back, core can send
a release-only response at the same authenticated URL. It contains
`config: null`, `release` (null withdraws an offer), `requests.install_now` and any pending
`requests.revoked_allows`. It has its own content ETag and uses the same change notifications.
Core rebuilds it at startup from the registered release, edge report and persisted requests.

The edge handles the offer before policy activation. Automatic updates, explicit requests
and the local CLI use that same offer. A release-only response leaves DNS and secrets alone.
The edge still retries saving its running policy and undoing any partial activation.
An edge awaiting its first policy stays unconfigured. The next full manifest resumes normal
convergence, even if its policy was published before the hold.

Core keeps one pin per edge and offered release version, independent of the 64-serve
policy window. Reissuing an install request only refreshes that version's pin.
Each manifest response, including a 304, carries a `Picket-Release-Receipt` header.
After verifying the response, the edge echoes the receipt in `have.release_receipt`.
Core uses the receipt to retire earlier release pins for that edge. A withdrawal has
its own receipt. Identical bytes offered again after a different response have the
same ETag but a new receipt, so a delayed acknowledgement cannot retire the intervening
version. A release-only fetch leaves policy pins intact. The 72-hour retention period
begins once neither registration nor any edge pin keeps the version.

## With decision record 0130

Decision record 0130 bounds the one object core serves, and shows that object. After the split
its rules apply as follows:

- **Bounds.** `render` checks the config bytes and the manifest bytes, each against
  `picket_api::edge_limits` (`check_object`). Either one past them is `RenderError::TooLarge`.
  The manifest is where requests such as a long `revoked_allows` list now live. Once the
  publisher has sealed the envelope, it checks the envelope against what an edge accepts
  (`picket_api::envelope::MAX_ENVELOPE`, 1 MiB) and checks the manifest again, now that it names
  the envelope. Large secret values were 0130's other example of what validation can't see.
  Each value is at most 16 KiB, but 256 of them would not fit. Either check failing holds the
  edge as `too_large`, on its previous policy.
- **Validation's room.** Full validation renders each edge from the model alone. A change
  checks only the new model's affected edges first; valid saves never render the old model.
  If an object fails its bounds check, only that object's old counterpart is checked: a save
  is refused only for errors it introduces. Model-only changes such as feed settings and
  warning collection render none. The room it leaves (256 KiB and 2,048 values) is now for
  core's addresses only, because requests, the release offer and secrets are no longer in the
  config. The amounts are unchanged.
- **The configuration view.** `GET /api/ui/v1/edges/{id}/config` returns the config core serves
  the edge, as the edge gets it and as `edge_configs` stores it, with its id and when it was
  first published. It holds no secret value to blank, because the config carries only
  `${secret:name}` references. The view also returns the manifest that names it (`manifest_id`
  and `manifest`), because the bundle heads, the release offer and the requests are there. The
  manifest names the envelope by id and key id only. `held` and `kept_bundles` are unchanged.
  The decision is still swapped in with the served manifest under one lock (`Publisher::served`).
- **Stored body.** 0130's blanking of secret values before storing (`stored_body`) is gone,
  because the config bytes never hold a value.

## Revoke-list capacity

An edge has at most 1,024 outstanding `revoked_allows` entries. A new revoke beyond that cap
returns 409 `revoke_list_full`; retrying an entry already listed remains allowed. Unknown ids
are accepted because an offline edge may not have logged an allow yet, and use the same cap.
The list takes at most 1,027 JSON values and under 400 KiB even if every 64-byte id needs JSON
escaping, leaving the rest of the manifest for targets, envelopes, release offers and requests.
It cannot fill the manifest and prevent the edge receiving the list needed to clear it.

Acknowledgement and logged ends remove entries. Expiry never prunes a revoke, including one
for a core-issued grant: the edge allows repeated extensions while disconnected from core.
The original grant's `expires_at` plus `edge_limits::BYPASS_MAX_DURATION_S` is therefore not an
absolute lifetime bound. Removing that revoke could leave an extended allow live on the edge.
The capacity limit bounds the manifest without changing existing extension behavior or
prematurely deleting temporary-allow audit history; unknown ids use the same capacity.

The served-config GET asks the background publisher to run soon when nothing is served yet
and no hold is recorded,
and immediately returns its existing null-config view. Publication failures leave that view
available; reads do not render or publish synchronously. A failure in one edge's inputs or
render leaves the other edges publishable, including their first configurations. The pass
still reports the failure so the background loop retries; shared-input and publication-commit
failures still fail the whole pass.

## Secrets

**Sources.** `config::sources::SecretSource` is one interface for every store: `list`, `read` and
`writable`.

- Core's own store (`local`, `core.db` `secrets`, encrypted at rest under core's `secrets.key`) is
  writable through the UI API. Other sources are added after it and may be read-only.
- A name resolves to the first source that has it.
- Core refuses to store a value under a name that another source provides (409
  `read_only_source`), so a reference never means two things.
- A read gives one of three answers per name: `Value {value, revision}`, `Absent`, or
  `Unavailable(why)`. A source that can't answer is not treated as one that has no value.

**Which edge gets what.** An edge's envelope holds only the values that its own config
references: the `${secret:name}` references in the settings of the lookup providers its profiles
attach `before_answer`. A secret that only core uses (feed providers, async lookups) never leaves core. The
config itself carries references, never values.

**The envelope** (`picket-api::envelope`):

- Hybrid X25519 + ML-KEM-768 (format v2, `x25519-mlkem768-hkdf-sha256`): an ephemeral X25519
  agreement and an ML-KEM-768 encapsulation produce two 32-byte shared secrets combined in
  HKDF-SHA256 (binding both ciphertexts and both recipient public keys in the KDF info), then
  ChaCha20-Poly1305. The envelope remains confidential if either primitive holds.
- The plaintext is canonical `{name: value}`. The associated data is every other field: version,
  algorithms, edge id, key id, ephemeral X25519 public key, ML-KEM-768 ciphertext, nonce and
  per-name revisions. The id is the BLAKE3 of the document.
- The header is readable without the key, so core and the UI can show revisions without values.

**Sealing.** For each render, core does one of the following:

- It **seals** a new envelope when the names, revisions or edge key change.
- It **keeps** the current envelope when nothing changed, or when a source can't answer for a
  value the envelope holds. The edge keeps a credential that still works instead of losing it.
  This holds even when the edge's key changed since: core has only the sealed copy of a value it
  can't read, so it keeps the envelope, and the edge opens it with `secrets.key.previous` until
  the source answers.
- The values come from the model's references and from those of each edge's served config. A
  held config (see Holds) may name a secret the model no longer references, for example after a
  provider moves to another secret. Its edge keeps getting that value until the hold ends. A
  secret that is deleted is gone, also for a held edge.
- A value goes by its name to whatever address the edge runs with, and the address and the value are
  two saves. Under one name, the old service can receive the new key, or the new service the old one;
  under a new name, the old address keeps the old value until the new config runs. The administrator
  decides which secret goes where, so Core refuses nothing. It warns (`secret_moved_along`) when a save
  moves a lookup provider (its module or its URL's origin) or a proxy (its protocol, address or TLS
  server name) and keeps a secret's name. The Secrets page says the same while a new value is typed.
- A seal that fails is that edge's alone. More than 256 secrets, or an envelope over 1 MiB,
  holds it as `too_large`. A key that core can't encrypt to holds it as `cannot_seal`. Either
  way the edge keeps its policy and envelope, and every other edge is rendered as usual. Validation
  refuses a configuration whose providers make an edge reference more than 256 secrets
  (`too_many_secrets`).
- It seals **nothing** while the edge hasn't reported a key (`waiting_for_key`). It never falls
  back to plaintext.

**The edge's key.** On first start the edge makes a hybrid X25519 + ML-KEM-768 key pair in
`identity/secrets.key` (0600, storing both private halves and the ML-KEM-768 encapsulation key)
and reports both public keys (`x25519` and `mlkem768`) with their combined BLAKE3 `id` as
`have.secrets_key` over its mutually authenticated session. Core takes it as the approved edge's
own key and stores both public keys in `edge_keys`. Deleting the edge deletes that row, with the
envelopes sealed to it and the edge's manifests. The rest of the key's life is handled like this:

- **Rotation:** `picket-edge secrets-key rotate`, also the admin command `secrets-key.rotate`.
  The old key becomes `secrets.key.previous`, so the envelope core sealed before it heard of the
  new key still opens. Core seals to the new key as soon as the edge reports it. The edge keeps
  one previous key only. Two rotations before core seals again (core offline, or a source that
  can't answer keeping the envelope) leave the stored envelope sealed to a key the edge no longer
  has. A restart then opens nothing, and the edge holds `secrets_unavailable` until core seals to
  the current key.
- **Lost key:** if `secrets.key` is missing while an envelope is stored, the edge makes a new key
  and reports it. It holds the `secrets_unavailable` condition (`key_lost`) until core seals to
  the new key. This raises the `edge_secrets_unavailable` alert.
- **Unreadable key:** the edge never replaces it on its own. It reports no key and holds
  `key_unreadable` until someone fixes the file or rotates the key.
- **Envelope problems:** an envelope that doesn't verify or open is reported as `unopened`, and
  one that can't be fetched as `fetch`. In both cases the values in use stay in use.
- **A config that waits on the edge:** the envelope holds what the newest config names, and that one
  may not go live for long (a bundle still downloads, or doesn't fit). The new envelope is used at
  once all the same. A value that it lacks and the running config names stays in use, with the
  envelope it came from, until that config is replaced. Under a manifest that names the running
  config itself, the envelope alone counts, so a value core withdraws there goes at once.
- **Offline restart:** each envelope with values in use is stored on the edge as it came (sealed,
  0600), and `state.json` `secrets` names them, newest first. A start without core opens them with the
  key and runs.

**Delivery state (#169).** `have.secrets` names the envelope whose values the lookup clients use
now. It is sent only after they took it. Core reads that envelope's revisions from
`edge_envelopes`. On the Secrets page, each secret shows one state per edge:

- `applied`: core serves, and the edge reports, an envelope with the revision the secret's
  source holds now (its listing, not the revision the last render read).
- `pending`: the edge doesn't use the revision the source holds now. Core sends it, will soon,
  or holds it back while the edge keeps its envelope (`missing_module`, `too_large`,
  `cannot_seal`). This is the state whatever core has already sent. An operator revokes the old credential only once every
  edge shows `applied`.
- `waiting_for_key`, `source_unavailable` or `no_value`.

The rollout block lists the envelope as a `secrets` item that is applied on the same rule.

**No plaintext.**

- Configs, manifests, exports, change history, impact previews and query previews carry
  references only.
- Core's at-rest store is encrypted. The envelope is sealed, both in transit and on the edge's
  disk.
- `Debug` for `Read` and the edge's held values omits values.
- Parse errors quote no values, and the lookup modules already redact resolved values from their
  errors.
- Tests check every file in core's data directory and in the edge's data directory for a value.

## What this does not protect against

The envelopes protect values in copies: a stored or exported configuration, a support bundle, a
backup of the edge's data directory without its `identity/` keys, and core's database without
core's `secrets.key`. They do not protect against the following:

- A compromised **running edge**, or anyone who can read its memory. It holds the values to use
  them.
- Anyone who has an edge's `identity/secrets.key`, or `secrets.key.previous` while an envelope
  sealed to it is still stored.
- A compromised **core**, or anyone who has core's database and `secrets.key`. Core holds every
  value, so it can seal any value to any key it accepts.
- An attacker who can impersonate an approved edge's mutual-TLS identity. They can report their
  own key and get that edge's secrets. Enrolment by fingerprint (README, Enrolling an edge) is
  what prevents this.
- A core data directory initialised without `secrets.key` (`init` always creates one). Its values
  are stored unencrypted.
- The values themselves once they reach the provider's service, or what the service does with
  them.

## Judgement calls

- `have.secrets` reports only the envelope in use. It is a list so that a later release can add
  the stored ones after it.
- The config's id, not the manifest's, is the version everywhere an operator sees one.
- A budget hold keeps the policy and the bundle targets but not the release offer (see Holds).
  This replaces the old rule that a held config also held its release.
- The configuration view shows the manifest beside the config, and its `id` stays the config's
  id (see With decision record 0130). An operator compares that id with `versions.config`.
- A name that an edge needs and no source lists (its source is down, or nothing provides it) is
  still shown on the Secrets page, with an empty source and its state on each edge.
- A read-only source's change reaches the edges at the next periodic render, because core has no
  notification from external stores.
- The UI's secret picker appears on fields whose schema description says that they take
  `${secret:name}`, and on each value of a map whose description says so. It does not guess from
  field names.
