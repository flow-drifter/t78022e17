# Export of all queries

Made-up query records in a local Core, 4,300 an hour. A record is about 1.5 KB in the file. The machine was busy with other
work, so the times are upper bounds. Memory is the peak of all processes of the browser. Before, they take 0.2 GB (Chromium)
and 0.5 GB (Firefox).

**Gathered in the browser:** the console reads `GET logs` page by page (500 records) from a packaged Core and makes each page
a `Blob` part.

| Queries | File | Chromium | Firefox |
|---|---|---|---|
| 50,000 | 78 MB | 3 s, 0.5 GB | 2 s |
| 500,000 | 0.8 GB | 40 s, 1.3 GB | 39 s, 1.8 GB |
| 1,000,000 | 1.6 GB | 134 s, 1.9 GB | 142 s, 4.0 GB |
| 3,000,000 | 4.7 GB | 256 s, 2.6 GB | 527 s, 8.4 GB |

**Streamed by Core:** the browser downloads `GET logs/export`, from a debug build of Core.

| Queries | File | Chromium | Firefox | Core |
|---|---|---|---|---|
| 50,000 | 78 MB | 6 s, 0.1 GB | 7 s, 0.5 GB | 0.2 GB |
| 1,000,000 | 1.6 GB | 48 s, 0.2 GB | 257 s | 0.2 GB |

Playwright keeps the bodies of responses in Firefox's memory. A Firefox without it stayed at 0.2 GB in its main process while
it wrote 0.8 GB.

So Core streams the file, which every browser writes to disk as it arrives.
