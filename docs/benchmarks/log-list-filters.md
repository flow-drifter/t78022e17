# Several profiles, devices or lookup providers in the query log (#2853)

`GET logs` and `GET logs/totals` take several values of a filter. Measured with a made-up log of 72 hours
with 50,000 records each (60 devices, 8 profiles, 1.4 GB) on GitHub's runners, two x86-64 and two
arm64, before and after in turns.

- **One value is as fast as before**, for the first page, page 20 and the totals. The first version
  took 3 to 7 % longer for the totals of one lookup provider; one provider now has its old
  condition back, word for word, and wasn't measured again.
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
