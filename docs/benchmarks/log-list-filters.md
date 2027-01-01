# Several profiles, devices or lookup providers in the query log (#2853)

`GET logs` and `GET logs/totals` take several values of a filter. Measured with a made-up log of 72 hours
with 50,000 records each (60 devices, 8 profiles, 1.4 GB) on GitHub's runners, two x86-64 and two
arm64, before and after in turns.

- **One value is as fast as before**, for the first page, page 20 and the totals.
- **Several values cost what their records cost.** No list took over 25 ms.
- **One device's blocked queries with the top lists are three times as fast** (592 → 195 ms): the
  blocked names were read by decision, not by device.

Median ms on one of the x86-64 runners:

| filter | records | first page | page 20 | totals |
|---|---:|---:|---:|---:|
| one profile | 509,610 | 1.8 | 5.6 | 1,011 |
| two profiles | 967,107 | 1.7 | 3.9 | 1,317 |
| two profiles, blocked or refused | 193,329 | 11.8 | 8.5 | 625 |
| all profiles (32 values) | 3,600,000 | 1.6 | 2.3 | 3,060 |
| no filter | 3,600,000 | 1.5 | 2.1 | 2,703 |
| one device | 30,792 | 5.0 | 2.3 | 111 |
| two devices | 63,721 | 3.1 | 3.2 | 173 |
| two devices, blocked | 11,426 | 6.6 | 4.8 | 141 |
| two devices, blocked or refused | 12,713 | 7.9 | 5.0 | 143 |
| 32 devices | 1,161,419 | 1.7 | 3.8 | 1,842 |
| one lookup provider | 71,870 | 4.6 | 17.9 | 1,895 |
| two lookup providers | 143,286 | 3.3 | 17.2 | 2,008 |

**The device index needs help.** Without statistics, SQLite takes `decision = ?`, `bundle = ?` or
`edge_id = ?` for narrower than `device IN (?, ?)`, and reads most of an hour. In a trial with 100,000
records in the hour, two devices with `decision=allow` took 20 ms that way and 2 ms by the device index.
So these three conditions don't offer their index (`+e.decision`) in an hour that has the device index.
The current hour doesn't have it yet, and keeps the others.

## Networks (#2864)

The same log with a UniFi network on each record, and an edge trace on every fourth (2 GB). `network` has
no index, and doesn't need one: it costs what a filter by profile does.

Median ms on one of the x86-64 runners:

| filter | records | first page | page 20 | totals |
|---|---:|---:|---:|---:|
| one profile | 509,983 | 1.7 | 6.1 | 1,074 |
| one network | 509,684 | 1.7 | 6.2 | 1,078 |
| two networks | 967,634 | 1.6 | 4.0 | 1,347 |
| 32 networks | 3,598,217 | 1.5 | 2.3 | 2,816 |
| a quiet network (one query in 2,000) | 1,783 | 71 | 66 | 789 |
| a network no record names | 0 | 1,166 | 1,171 | 789 |
| one network, one device | 30,573 | 5.2 | 2.1 | 102 |

- **A network without records is the slowest list**, as the whole log is read to find none: 1.2 to 1.5 s
  for 72 hours, on all runners.
- **The totals without a filter take 27 to 31 % less** since they don't count the traced records.

## Each device's queries over time (#3114)

`GET devices?activity=true` also gives each device's queries in at most about 24 steps, for the small charts in Client
Devices. Measured in SQLite alone, on a made-up log of 24 hours with 125,000 records each (1,000 devices, 2 GB), as
CPU time of the reads on a shared x86-64 machine:

| range | steps | without | with | rows read from SQLite |
|---|---|---:|---:|---:|
| 24 hours (the same from 6 hours on) | whole hours | 4,795 ms | 4,795 ms | 94,103 |
| 6 hours | 15 minutes | 1,180 ms | 1,385 ms | 23,558 → 75,201 |
| 1 hour | 5 minutes | 193 ms | 262 ms | 3,926 → 25,865 |

**Steps of whole hours cost nothing.** The list reads and groups each hour's file by itself anyway, so the same
query answers both. Only a range of up to 6 hours groups finer. So the list's default range, 24 hours, is as fast as before.
