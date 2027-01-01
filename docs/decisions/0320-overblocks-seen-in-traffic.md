# 0320: Overblocks seen in logged traffic

## Context

A block bundle keeps each feed's exceptions within the feed
([0310](0310-feed-local-exceptions.md)). Two things can then block a name its own list meant to let
through:

- an exception no compiled block can carry is left out, and the block stays whole;
- an exception no longer ends the checks of the answer, so the feed that exempts a query name can
  still block one of the answer's names or addresses.

A build reports the first by feed, rule and cause (`GET bundles/{id}/cancellations`, the
`unsupported_exception` warning). It can't say whether any of it matters: that depends on what is
asked and what the answers hold. The logged queries can.

## Decision

Core compares each logged block with what one change to the deciding feed alone would have done.
It runs in the log analysis, on the values attribution has already replayed
(`apps/picket-core/src/logs/overblock.rs`). The edge does nothing for it: no feed scan, no query
and no extra logging.

A block is compared when replay finds it decided by the rules of one feed of a block bundle.

| Cause | When | The change |
| --- | --- | --- |
| `unsupported_exception` | The feed's rules for the value, read as one list, let it through | That feed's rules act as one list, so its exceptions apply as written, with their conditions |
| `answer_policy` | A block of the answer, and the feed's rules exempt the query name with no block of the feed standing there | That feed's rules are left out of the answer's checks |

One cause is compared at a time. Every other feed, every other bundle and the allow bundles stay as
the record's versions had them.

The comparison then walks the whole recorded sequence in an edge's order: the query name, then each
alias, address, hint and service target, each with the record type of its stage, those after the
value the edge stopped at included. For each value the block bundles are asked in order, up to the
first that decides. A bundle that rewrites a value of the answer ends that value's check, as on an
edge: the rewrite is passed over, and no later bundle is asked about the value.

The walk reads the versions as they were published. Where an edge ran without a bundle's cold part,
the blocks in that part still count: the record's versions block the name, whatever that edge could
read at the time. Whether the feed exempted the query name is read the same way.

| Result | Meaning | Alert |
| --- | --- | --- |
| `pass` | Nothing else blocks the recorded answer | Yes |
| `candidate` | The query was blocked before it was resolved, and nothing else blocks its name. The block reply says nothing of the answer | Yes, informational |
| `blocked` | Another block remains; the first one is kept with the result | No |
| `inconclusive` | It can't be told | No |

`inconclusive` covers:

- a decision replay didn't reproduce: the self-check isn't `ok`, which includes a replay cut by a
  cap, or the logged block isn't the first decision the sequence meets;
- an answer that is missing or not held whole as wire data;
- a temporary allow of one of the answer's values, since the record doesn't say which;
- a record made between two versions of one of its bundles, allow bundles included. Replay reads the
  feeds' rules and not the keys the edge held. It can then name a rule that a parent made redundant
  in one version while the edge had that parent at the other: a block the edge didn't hold, or an
  allow that would hide one;
- more than 64 matchers built for one record.

A record whose versions are gone has no comparison: its attribution is `unavailable`, and today's
rules are never used instead.

The result is stored with the record's attribution (`comparisons`) and shown with the record
(`GET logs/{id}`), so the explanation is kept where no alert is raised.

### Alerts

One `possible_overblock` alert per cause, profile, bundle, feed and exception. A repeat adds to its
count. Its details hold the exception and the block, the deciding hop, how many hits had a whole
answer and how many were blocked at the query, the time and the record of the last hit and the first five
records. The block and the hop are the last hit's, so its record is the one that shows the rule that decided.

- An unsupported exception with a whole answer that would pass is a warning.
- One seen only at the query, and every difference of answer policy, is informational. The second
  is expected: it is what checking the answer after an exception means.

The exception's id is the one the build's report gives it.

## Alternatives

- **Restore one exception at a time.** The feed's other left-out exceptions would then block later
  values that the list as written lets through, and the result would depend on which exception is
  tried first.
- **Re-resolve the name.** Core would send DNS queries of its own, and the answer could differ from
  the one the client got.
- **Count hits in a table of their own.** An alert already has a key, a count and a last time.
