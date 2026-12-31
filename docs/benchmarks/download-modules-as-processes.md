# Download modules as processes

Issue #2990, decision [0400](../decisions/0400-download-modules-as-processes.md). What a module costs as a
program of its own, compared with the same module linked into Core, and what happens when plugins use up the memory.

## Time and memory of a check

Release build, a local HTTPS server in another process, linked and plugin in turns, on a shared x86-64
machine, so differences under a third mean nothing.

| | Linked | Plugin |
|---|---|---|
| A whole check of a small list, median of 200 | 57 ms | 57 ms |
| Start, description of the module, end, median of 200 | | 0.6 ms |
| A list of 200 MiB | 0.4–0.5 s | 0.4–1.0 s |
| A source file of 1 GiB, of which a small list is made | 0.8–2.3 s | 0.7–1.9 s |
| Peak memory of the host in that check | 15–16 MiB | 17–20 MiB |
| Peak memory of the plugin | | 7 MiB |

A plugin asks for each piece of a body (up to 256 KiB). When it did so only once the module had read the last one, the
1 GiB took 1.6–1.7 s where the linked module took 1.0–1.1 s, because the two processes took turns. Now it asks one piece
ahead, and there is no difference left.

## Out of memory

The real `picket-core.service` on GitHub's `ubuntu-24.04` runners (x86-64 and arm64), and Core in a container
with the options of `packaging/docker/Dockerfile`, both without swap. Four checks of four providers ran at once,
each in a plugin that filled 500 MiB and held it. Core's `/healthz` was asked five times a second meanwhile.

| | Memory limit | Plugins ended by the kernel | Core | Slowest answer |
|---|---|---|---|---|
| Unit, x86-64 | 2 GiB | 0 (peak 1.97 GiB) | went on | 12 ms |
| Unit, x86-64 | 1 GiB | 2 | went on, `NRestarts=0` | 14 ms |
| Unit, arm64 | 1 GiB | 2 | went on, `NRestarts=0` | 9 ms |
| Container | 1 GiB | 2 | went on, no restart | 9 ms |

The feed of an ended plugin shows "the system ran out of memory and ended the plugin". Docker sets `OOMKilled` for
the container although Core goes on.

In both the plugins had `RLIMIT_DATA` 512 MiB, a dump limit of 1 and no capability, so the unit's
`SystemCallFilter`, `ProtectKernelTunables`, `RestrictNamespaces` and `NoNewPrivileges` don't get in the way.
`oom_score_adj` was 500 in these runs; the unit on x86-64 ran again with 1000, with the same result.

When Core was stopped, or killed with `SIGKILL`, while three plugins ran, none was left a second later. After the kill
systemd started Core again.

### Beside a large Core

Core was small in those runs. A program that imitates both was run 25 times per line in a unit with `MemoryMax=2G` and
`OOMPolicy=continue` (kernel 7.0). "Core" holds its memory and keeps taking and returning 1 MiB, and each "plugin" fills
500 MiB.

| Core | Plugins | `oom_score_adj` | Core went on | Core was ended too |
|---|---|---|---|---|
| 300 MiB | 4 | 1000 | 25 | 0 |
| 1,000 MiB | 4 | 1000 | 25 | 0 |
| 1,600 MiB | 4 | 1000 | 7 | 18 |
| 1,600 MiB | 1 | 1000 | 6 | 19 |
| 1,000 MiB | 4 | 500 | 25 | 0 |
| 1,600 MiB | 1 | 500 | 0 | 25 |

With 500 the kernel chooses a large Core before a plugin. With 1000 it ends the plugin first, but it can end Core less than a
millisecond later, before the plugin's memory is back. The same happens when Core itself grows into the limit beside
an idle plugin of 100 or 400 MiB: Core was ended in 78 of 100 runs with 1000, and in all 100 with 500.

## Where it runs

- The tests of `picket-plugin-tests` pass on x86-64 and arm64, and on Debian 12 (glibc 2.36).
- The example, built on Debian 12 as the SDK's README says, needs glibc 2.34, and so does the one
  built across for arm64 on Ubuntu 24.04. It has 2.2 MB without its symbols.
- Core's own feed tests ran once with all five built-in modules as plugins: 440 of 441 passed. The other one uses a
  module of the test's own.
