# Lookup modules as processes

Issue #2993, decision [0420](../decisions/0420-lookup-modules-as-processes.md). What a lookup costs when its module is a program of
its own, compared with the same module linked into Core.

Release build, the built-in module `http_json` both ways in turns, three rounds, on a shared x86-64 machine. A client in memory
answered its requests, at once or after 20 ms, so the numbers are the module and the way to it, without a network. Each verdict and the number of
requests were checked.

| | Linked | Plugin |
|---|---|---|
| One lookup after the other, service answers at once: median | 0.001 ms | 0.03 ms |
| The same, 99 of 100 are faster than | 0.001 ms | 0.04–0.05 ms |
| 64 at once, service answers at once | about 4,000,000/s | 130,000–140,000/s |
| 64 at once, service answers after 20 ms | 3,030/s | 2,980/s |
| First lookup, with the start of the process | | 0.9 ms |
| Memory of the plugin's own after 270,000 lookups | | 1 MB |

A plugin adds about 0.03 ms to a lookup: two messages each way. Beside a service that takes 20 ms that is 1–2 % fewer lookups per second with 64
under way all the time. A single process is enough, as it passes on far more lookups than a service answers.

While it waits for work, a debug build of the plugin held 1.0 MB of its own, and 9 MB with its mapped program file. It ends after 10
minutes without a lookup.
