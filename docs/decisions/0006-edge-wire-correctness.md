# 0006: Edge wire correctness: DNAME, freshness, stale NXDOMAIN, flushes, UDP sources

Issues: #192, #173, #174, #193; later #141.

These four fixes each had a choice of where the rule lives and how far it reaches. This record
documents what was built.

## 1. DNAME substitutions (#192)

**Context.** The DO=0 strip predicate (`picket_wire::dnssec::strip_for_do0`), shared by the edge's
DO=0 cache copy and core's rebuild, listed DNAME with RRSIG, NSEC, NSEC3, DNSKEY and DS. A DO=0
client got the synthesised CNAME but not the DNAME that explains it. RFC 6672 §3.1 requires the
DNAME in a substitution response whatever the client's DO; it isn't a DNSSEC record.

**Options.** (a) Drop DNAME from the predicate and synthesise a missing CNAME only in the DO=0
copy. (b) Drop DNAME from the predicate and add a missing synthesised CNAME, right after its
DNAME, in every copy.

**Decision.** (b). RFC 6672 §3.1 asks the server for both records, and the edge is the server its
clients talk to; a DO=1 stub without DNAME support is as possible as a DO=0 one. The synthesised
CNAME has the DNAME's TTL and class and ages with the entry. The scrub stays idempotent: a copy
re-checked later (core's rebuild from the logged wire, a served hit) finds the CNAME and adds
nothing, so the logged `answer` wire, the cache and core's rebuild agree byte for byte.

The answer facts treat a CNAME that will be synthesised as present, so they don't depend on
whether the upstream sent it: a question for CNAME under a DNAME is answered, not NODATA, either
way, and core's re-check of the logged wire (which carries the CNAME) finds the same facts. A
question for ANY is judged at the terminal name, where a synthesised CNAME never is, so it was
already the same either way.

**Consequences.** A DO=0 copy is now encoded only when there are DNSSEC records to strip. The
logged `answer` wire carries the synthesised CNAME when the upstream left it out. The recorded
`dname` answer's allocation budget rose by 2 (the DNAME is now cloned into the DO=0 copy).

**Records from older edges.** Core rebuilds the reply a client got by applying today's rules to
the logged answer. For a record an older edge logged, that can differ from what the client got:
a DO=0 client got CNAME and A where core now shows DNAME, CNAME and A; a CNAME the upstream
left out is now added; a stale NXDOMAIN now shows EDE 19 where EDE 3 was sent. Core can't run
the old rules, so the log detail says when it can't vouch for the bytes. An `answer` rebuild
has `approximate: true` unless the record's boot (`edge_boots.edge_version`) ran core's own
release; a boot whose release core never heard counts as another release.

## 2. Freshness of DoH replies and of negative answers (#173)

**Context.** `Cache-Control: max-age` came from `min_ttl` values each pipeline path reported,
and the answer facts' `min_ttl` counted the negative-caching SOA at its header TTL (300) though
the copies serve it at min(TTL, MINIMUM) (60). A CNAME rewrite to a negative target used the same
value.

**Options.** (a) Fix the facts' `min_ttl` and keep every path reporting its TTL. (b) Read the
freshness from the reply DoH sends.

**Decision.** Both, with (b) authoritative for HTTP. `picket_wire::reply::freshness` walks the
reply's answer and authority records: the smallest TTL as served, each authority SOA counting at
most its MINIMUM (RFC 8484 §5.1, RFC 2308 §5). It gives `None` (so `max-age=0`) for a reply
without records, and for a negative reply (NXDOMAIN, or NOERROR with no record of the asked type)
without an authority SOA, which RFC 2308 §5 says not to cache.
The DoH listener uses it; the pipeline no longer carries TTLs for HTTP (`Outbound::min_ttl` and
`finish_reply`'s TTL argument are gone), so no future path can report a wrong one. The facts'
`min_ttl` now counts the negative SOA at its negative TTL, matching the copies, for the
firewall's fallback and any later reader.

**Later (#2038).** Nothing read the facts' `min_ttl` any more, so it is gone. The facts'
`negative_ttl` still says what the copies hold for the negative SOA.

**Later (#141).** `freshness` now judges a reply as the answer scrub judges an upstream answer,
so the HTTP lifetime and the response cache's agree. It gives `None` for a reply with TC set and
for a full response code (the header's bits and the OPT's upper bits) other than NOERROR or
NXDOMAIN, so an upstream error served with the records the scrub kept, or a BADVERS whose header
bits read NOERROR, is never fresh. A reply is negative when an ANY question has no record at the
terminal name of the answer's CNAME chain (an alias-only answer), or another question has no
record of its type. A negative reply is fresh only with an authority SOA at or above that
terminal name. Ineligible replies keep `max-age=0`, the explicit zero lifetime RFC 8484 §5.1
asks for. The scrub also refuses an answer whose encoded answer section, synthesised CNAMEs
included, would pass 1,024 records (`too_many_records`), so the logged wire and restored copies
always pass the structure check of a re-check.

**Consequences.** A CNAME rewrite onto a negative target served the target's SOA at the TTL in
the copy's bytes (the upstream's, 300), where a hit on the target serves it at its negative TTL
(60). `write_cname_rewrite` now ages each record from its TTL slot, as `serve_hit` does, so both
replies carry the same SOA TTL and the same `max-age`.

## 3. Stale NXDOMAIN answers (#173)

**Decision.** `picket_wire::types::ede_code::is_stale` is true for EDE 3 and EDE 19 (RFC 8914
§4.20), and the answer pipeline's `stale` fact uses it, so an EDE 19 answer is never cached,
never given to a DO client and fails an upstream for a caller that wants fresh data, exactly
like EDE 3. When the edge serves any stale answer (its own, or an upstream's to a DO=0 client),
the EDE it adds is chosen by the served rcode: EDE 19 for an NXDOMAIN, EDE 3 otherwise
(`EdeOption::stale_for`). Core's rebuild serves through the same function, so it agrees.
Core's DNSSEC fallback check (`apps/picket-core/src/dnssec/validator.rs`) uses
`ede_code::is_stale` too: a fallback answer with EDE 19 gives no verdict and is retried, like
one with EDE 3.

**Expired negative entries.** An expired NXDOMAIN or NODATA entry is served stale when every
upstream fails, to clients without DO, with EDE 19 for an NXDOMAIN and EDE 3 for a NODATA.
RFC 8767 serve-stale covers negative answers, and RFC 8914 defines EDE 19 for exactly this
case. A negative entry is still never served optimistically: while an upstream answers, it is
asked first. A DO client never gets a stale negative answer. The old doc on `is_negative`
("never served stale") contradicted this; it now describes this behaviour.

## 4. Cache flushes and work in flight (#174)

**Options.** (a) An epoch in the cache key (like the group generation), which every caller must
supply. (b) An epoch inside the cache and resolver: entries carry the epoch their upstream work
started in; work in flight is keyed by (cache key, epoch).

**Decision.** (b), the scheme picket-lookup's RAM tier already uses for `flush.lookups`. `flush`
advances the epoch, then clears. An entry from an older epoch isn't inserted, and one that raced
in during the flush is a miss. A query after the flush never joins work started before it. The
query that started before the flush still gets its answer. A lookup that finds an entry from
an older epoch also removes it (unless a current entry replaced it meanwhile), so the entry
stops counting toward the cache's size. The cache key and its callers are unchanged;
`Entry::new` takes the epoch.

## 5. UDP source endpoints (#193)

**Decision.** `picket_edge::dns::listeners::source` drops, before parsing, a datagram from:
port 0; `0.0.0.0/8` or `::`; multicast (`224.0.0.0/4`, `ff00::/8`); `255.255.255.255`; or the
directed broadcast address of any IPv4 subnet configured on this host, whatever interface the
datagram arrived on. The kernel's own source validation does the same, because a broadcast
route isn't tied to an interface. Judging only the arrival interface's subnets would let
through a LAN broadcast arriving on a tunnel, on a VRF or macvlan master, or with no reported
interface. IPv4-mapped sources are judged as IPv4. /31 and /32 networks have no broadcast
address (RFC 3021). Loopback, link-local, private and global unicast pass, so LAN clients and
the watchdog's loopback query are unaffected. Stream listeners need no check: a TCP handshake
needs a reachable unicast peer.

The broadcast addresses are a set built when the interface table is stored, so each datagram
costs one lookup, not a scan of up to 4096 networks. The table is read every 30 s. This lookup
never asks for an early refresh, since a miss is its usual answer. So a subnet added since the
last read is judged within 30 s (sooner if a name or address lookup misses and asks for a
refresh). Before the first read, only the fixed rules apply.

Drops count in `rejected`, like datagrams from interfaces a listener doesn't list. A per-reason
breakdown would need a new heartbeat series on both sides (picket-api, core's metrics catalogue);
no other listener drop has one, so `rejected` stays the one counter for traffic the edge refuses
to process.

**Tests.** The policy's unit tests cover every class, including IPv4-mapped forms and `0.0.0.0`
itself. The edge test forges sources with a raw socket on loopback (port 0, `0.1.2.3`,
multicast, the limited broadcast, loopback's directed broadcast) and is skipped without
CAP_NET_RAW. The kernel fills in a zero source address, so `0.0.0.0` can't be forged there.
CI runs the edge tests on GitHub-hosted runners as an unprivileged user, so CI skips that test.
For CI coverage, the receive loop's decision is a function (`udp::admit`) with unit tests: the
source policy, then the listener's `interfaces`, then the watchdog's lane.
