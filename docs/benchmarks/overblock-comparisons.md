# Comparing logged blocks with a feed's own exceptions

What the comparison of [decision 0320](../decisions/0320-overblocks-seen-in-traffic.md) adds to the
log analysis, for #1711.

## Setup

- Three downloaded lists of a few rules each in two block bundles, one edge, 2,000 records per
  class posted through `POST /v1/logs`, each response block with its answer as wire data (an alias
  chain of two names and one address). The analysis ran one class at a time.
- Core's integration test binary built with the release profile without LTO, on a shared 16-thread
  x86-64 machine with other builds going on. One run, so read the figures as magnitudes.
- Timers around `attribute`, the comparison and the alert's raise, added for the run and not
  committed. The candidates of every class but the first were already cached, which is the worst
  case for the comparison's share: the matchers it builds are not cached.

## Results

Per record, in microseconds.

| Class | Attribution, comparison included | Comparison | Alert raise | Whole analysis | Stored attribution |
| --- | ---: | ---: | ---: | ---: | ---: |
| Block, no exception among the deciding feed's rules | 16.6 | 0.07 | none | 480 | 224 B |
| Unsupported exception, another feed blocks a later alias | 31.6 | 12.2 | none | 530 | 1,043 B |
| Unsupported exception, the whole answer passes | 34.8 | 12.8 | 171 | 769 | 749 B |
| Policy difference, the whole answer passes | 30.2 | 10.2 | 188 | 842 | 871 B |
| Unsupported exception, blocked at the query | 17.6 | 8.6 | 199 | 505 | 743 B |

- **Historical evaluation.** The comparison reads no feed: it uses the candidates attribution
  gathered. A block whose deciding feed has no exception for the value costs a scan of those rows.
  One that is compared builds one matcher over the feed's own rows to find the exception, and one
  or two more for each value the feed has an exception or a rule for: three here. A record builds
  at most 64 before it is inconclusive.
- **Database.** Two or three point reads of a rule's text per comparison, in the analysis's read
  pass. A hit that raises does one more read of the alert's details and then the alert's own
  writes: its row and one history row. That is the largest cost here, and the same as any alert
  raised from a record.
- **Memory.** No cache was added. The matchers are dropped with the record. The process's peak
  rose by 1–8 MiB per class of 2,000 records and their answers, the comparison's part of which
  can't be told from the rest. A grouped alert's details were at most 1.3 kB.
- **Delivery.** Nothing is sent to or read from an edge. A raise is one changed alert for the
  console.

## Conclusions

- For blocks no exception concerns, which is nearly all of them, the comparison costs under 0.1 µs.
- A compared block costs about as much again as its attribution, and a few percent of its whole
  analysis. A cache of the rebuilt matchers isn't worth adding.
- A hit that raises costs 0.2 ms of alert bookkeeping. Counting a batch's hits of one alert in one
  raise would cut that, at the price of sharing one savepoint among records that are isolated from
  each other today. It can wait for a list that produces such hits at a rate that matters.
