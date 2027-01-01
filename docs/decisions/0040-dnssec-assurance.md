# 0040: What DNSSEC assures before and after an answer is served

Issue: #180 (and its comment on retrospective evidence). Related: #173's stale answers
(decision record 0006 §3).

## Context

Picket has three things that sound alike and assure different things: encrypted upstream
connections (DoT, DoH), the upstream's DNSSEC validation, and core's audit of logged answers
(`apps/picket-core/src/dnssec`). Encryption protects the path to the upstream; it says nothing
about whether that upstream validates. Core's audit runs after the client has the answer. What
protects an answer before it is served, which paths sit outside that, and what the audit can and
can't conclude, was written nowhere as one contract.

## Options

(a) Validate on the edge before answering (a validating resolver in the serving path).
(b) Rely on the upstreams to validate, make the edge preserve their verdict on every path it
controls (CD, DO, cache, stale serving, retries, hedging), name the paths outside the guarantee,
and state what the audit's evidence supports.

## Decision

(b). The edge doesn't validate, and claims nothing: AD is clear in every reply (hard rule 6).
Validation before delivery is the upstream's, and the operator chooses upstreams that validate.
Picket doesn't check that an upstream validates (there is no setting for it and no probe).

**Before the answer (the edge).** For a query answered from an upstream group:

- **The guarantee is the group's weakest upstream's.** Failover moves a query to the next
  upstream on a timeout, a transport error or an invalid answer, and a hedge sends it to a second
  upstream when the first is slow; the first valid answer wins. An answer from an upstream that
  doesn't validate is as good as any other to the edge, so every upstream of a group must
  validate for the group to.
- **A validating upstream's refusal isn't routed around.** Its SERVFAIL for a bogus name is a
  well-formed answer: the client gets it, and the query doesn't move to another upstream
  (test `a_validating_upstreams_servfail_is_not_routed_around`).
- **SERVFAIL and REFUSED are answers** (#2531). A group, `fastest` or `failover`, asks no other
  member after either, and neither counts against the upstream's health: a group normally holds one
  operator's addresses, and another of them would give the same answer. A group of several operators
  therefore doesn't fall over to the next when the first refuses everything; that is accepted.
  - REFUSED is often about the name. Cloudflare documents it for a domain whose own nameservers
    refuse, and its filtering resolvers give it for blocked names of other types than A and AAAA.
    Counted as a failure, a few broken domains could take every upstream out (as in #2501).
  - SERVFAIL may be a failed DNSSEC check, and its extended error code doesn't reliably tell a broken
    name from a broken resolver.
- **CD is the client's.** A client that sets CD validates for itself (RFC 6840 §5.9): its CD goes
  upstream with the query, and the upstream returns data it may judge bogus. That answer is
  cached and coalesced apart (the cache and coalescing keys carry CD and the upstream DO), so it
  never reaches a client that left checking on, fresh or stale (test
  `answers_got_with_cd_never_reach_clients_that_left_checking_on`; coalescing:
  `coalescing_keys_on_cd_and_upstream_do`).
- **DO.** Queries to an encrypted group always carry DO=1, so the upstream returns the
  signatures core's audit checks; a client without DO gets a copy with the DNSSEC records
  stripped (decision record 0006 §1). A plain (UDP or TCP) group and a forward zone get the
  client's DO.
- **Stale answers** (served past their TTL when the group is optimistic or every upstream
  fails, and an upstream's own EDE 3 or 19 answer) never reach a client that set DO; a client
  without DO gets them with EDE 3 or 19 (decision record 0006 §3). A stale answer is one the
  upstream gave earlier for the same CD, so it carries that upstream's verdict, but it may be past
  its signatures' validity.

**Outside the guarantee** (no upstream validation applies, and core's audit doesn't count them as
checked): the edge's own answers (local and managed names, private reverse lookups, its own
SERVFAIL), blocks and rewrites (Picket's answers, unsigned by nature), forward zones (the
operator's local resolvers, coverage class `forward_zone`), and plain groups (coverage class
`plain_upstream`: DO follows the client, so there may be nothing to audit). A legitimately
unsigned answer from a validating upstream is Insecure, never a failure; the cross-check
(`crosscheck`, off by default) is the only check of unsigned answers.

**After the answer (core's audit).** It detects, it doesn't prevent: a Bogus outcome raises
`dnssec_bogus` about an answer the client already has. Its conclusions depend on its evidence:

- **Captured answer** (the logged wire is held; counted in `dnssec_coverage` under its
  outcome). The answer's own
  records are what the client received; their signatures are checked as of the record's
  `received_at`. The chain (DNSKEY and DS) is fetched at audit time and checked as of then. So
  the audit is not a replay of the original chain: a zone that re-signed since still validates,
  but a key retired since the answer was received leaves a signature no current key covers, and
  the outcome is Bogus or Indeterminate though the answer validated when received; the alert
  carries the validator's proof error and the chain answers it used, so an operator can tell.
  Historical chain data is not kept anywhere.
  An alert keeps up to 32 of the validator's chain answers, the first ones, as far as the shared evidence budget has
  room. So later ones may be missing though its latest proof error is about them, also when it is raised again after
  a long time. It names a zone only when that zone holds the
  failing record. What an unverified signature names is not enough for another zone, and mostly not for a public
  suffix (com, github.io): the alert is then about the name.
  Records that came without their signature (#2632: upstreams sometimes leave one out) are asked for up to
  three times more, if nothing else is wrong with the answer. A signature that comes then has to fit the logged records and hold at that time; without
  one the answer is Bogus. That goes for a record at the name or at the end of a CNAME chain, not for a
  denial or a DNAME. A reply that Core fetches itself, for the chain or for the name, is asked for again when
  it is NOERROR without any record, and, except to an NS query, when keys, DS records or proofs in it lack their
  signature: up to four times for keys and DS records, but less for servers that answer other queries with nothing
  too, at most twice for the name itself, and once for an NS query. One that still lacks a signature is kept for
  the next check only when this one ends Insecure without a failed
  request.
  A reply that Core fetches itself counts like one without its signature, and is asked for again as often, when every
  signature of its DS records, or of a proof or the SOA in it, ended within the last day: a resolver may hand
  out an old copy beside the new one. It is never kept for the next check. An answer that is Bogus for such a
  signature in all those replies is checked once more too, as in the next paragraph. Whoever replays an old
  record, or forges one with such a date, gains that half minute, since the same replies then raise the alert. A signature that ended earlier,
  or in the logged answer itself before that was received, raises it at once.
  A Bogus answer that rests on DNSKEY or DS replies which all came with nothing in them is checked once more,
  about 30 seconds later, before it raises an alert, unless it was already tried again: some resolvers answer
  so now and then for keys that are there. Whoever can suppress the keys gains that half minute, since the same
  replies then raise the alert. If Core's requests fail then, the check is tried again and may end without a
  verdict, as when they fail from the start. What breaks where the keys did come raises the alert at once,
  except that the first broken part of an alias chain decides.
  When the answer as a whole gets no verdict (a request failed, or a limit was reached), Core judges the
  records that answer the question by themselves: each alias in turn, then the data or the denial at the end.
  The first that is Bogus without a failed request makes the answer Bogus; one without a verdict ends this. A
  check takes at most twice its requests and time for it, waits for the request rate aside.
- **Core's clock.** Signatures are checked against it. After it stepped by more than a minute the checks wait
  until it has gone an hour without a step, for a day at the most (`docs/clocks-and-lan-ca.md`), and one during
  which it stepped is made again. Whoever can move core's clock gains such a pause; the answers that came in
  meanwhile are checked afterwards.
- **Fallback** (class `fallback`: the answer is over 4 KiB or missing). Core asks again and validates
  the fresh answer as of now: it says what the name resolves to now, not what the client got.
- **An upstream's SERVFAIL isn't checked** (#2826; until then core asked about the name itself, #2588, and
  raised `dnssec_bogus`). The client got no answer, so nothing unsafe reached it, and mostly only the domain's
  owner can mend it. While the audit is on, one from an encrypted
  upstream group counts in `dnssec_coverage` as `upstream_servfail`. Its details show the reason
  the upstream gave (Extended DNS Errors, RFC 8914) as the upstream's statement, since such a code doesn't
  reliably tell a broken domain from a broken resolver. Somebody on the way to a plain upstream can forge a
  SERVFAIL, but not over DoT or DoH; it takes the answer away and never gives a false one.
  The edge logs it as it does any answer: decision `allow`, `rcode` SERVFAIL. The decision `servfail`
  is the edge's own SERVFAIL, also when no upstream answered; it isn't checked either.
- **An upstream's block isn't checked** (#3050). A filtering upstream's answer for a name it blocks has no
  signature, so in a signed zone it would count as Bogus. While the audit is on, one from an encrypted
  upstream group counts in `dnssec_coverage` as `upstream_blocked`. An answer is such a block when it carries
  Extended DNS Error 15, 16 or 17, or when its addresses are only `0.0.0.0`, `::` or an address that an
  upstream's configuration gives for its block page (`block_page_ips`), unsigned. An unsigned NXDOMAIN or an empty answer without a code is checked, since it can be a forged
  denial. The code is taken as the upstream's word, as all else it answers over DoT or DoH. Where the
  cross-check is on, it still asks another resolver about such an NXDOMAIN or empty A answer.
- **An upstream's REFUSED isn't checked** (#3054): it gives the client no answer, as a SERVFAIL. It counts as
  `upstream_refused`.
- **RSA keys below 1024 bits** (#2633): the crypto library doesn't check them, so a zone that relies on such
  keys raises `dnssec_bogus`, often with EDE 9 (DNSKEY Missing), though its keys are there. Its owner should
  replace them, as keys that short protect hardly anything.
- **NSEC3 opt-out** (#2590): in a zone that uses it, a forged denial of a name that only a signed wildcard
  answers ends as Insecure, without an alert. The zone's own signed records allow it, since opt-out leaves
  open whether an unsigned delegation is at that name; it never ends as Secure.
- **Vantage point** (#72). Chain and fallback queries go from core to the members of
  `dnssec.group`, a shared upstream group whose members are all DoT or DoH (by default the system
  `cloudflare` group), with DO=1 and CD=1 (the upstream returns data it judges bogus, for core to
  judge). No edge, listener or LAN CA is involved: core and edge are separate devices, so core's
  queries pass the gateway's forward path like any other host's, and only ever to the group's
  members (by IP, with each member's TLS name and trust). They see what that group returns, not
  what the group that answered the record returned: the data's source can't change a verdict,
  since core validates against the root trust anchor, so there is no independence rule and the
  audit's group may be the cross-check's. Members are asked in the group's order, through the
  client the cross-check shares (`dnssec::group`); one that failed is passed over for 30 s. With no
  member reachable the item waits without using an attempt; a request that fails after connecting
  is retried with backoff; nothing ever connects directly or through another path. The group
  sees every audited name unfiltered, so a resolver the operator runs keeps those queries on the
  operator's own infrastructure. Audit answers produce verdicts only: they never enter a cache
  core's resolver uses, and nothing connects because of them. The alert names the path:
  `details.validator_group`, and the members that answered the chain and fallback queries the
  verdict used, each with its route (`details.validator_answered_by`; `direct` until #66 gives
  groups a route, which the audit then follows; a proxied group's proxy must be reachable from
  core).

## Consequences

- Operators read "encrypted" as a property of the path only; a group's DNSSEC protection is a
  property of its upstreams, which Picket doesn't verify. Coverage per class is visible in
  `dnssec_coverage{edge, class, outcome}`.
- Honouring CD is not a defect and stays; what the edge guarantees is that a CD answer stays with
  CD clients.
- Not built (follow-ups for the owner): an upstream self-test that asks a known-bogus name to show
  whether an upstream validates; keeping historical chain data for captured audits.
