# Large source files and lists

How much memory and time does Core need for a source file of 1 GB, for a list of 1 GB, and to unpack the largest
archive it accepts? Measured once for #2987 with generated names.

**Conclusion.** Core stays within the 2 GB of its service. A large source file costs it hardly any memory, because
it is written to disk as it arrives. The longest time that a provider can allow for unpacking (`seconds`, 300) is
enough for the largest archive, and the default of 60 was too on this machine.

| Case | Time | Core's own memory | With the page cache |
|---|---:|---:|---:|
| Archive of 1 GB with a list of 1,000 names in it | 3.5 s | 13 MiB | 999 MiB |
| List of 1 GB, 35.75 million names, with `feeds.max_download_mib` at 1,024 | 2.6 s to download, 375 s in all | 62 MiB | 1,538 MiB |
| Archive of 0.98 GB, 4 GiB unpacked: four lists of 1,023 MiB, download included | 14 s, 17 s | not measured | not measured |

- **Every change of a 1 GB list takes these six minutes.** So a module that can make a small list from a large
  source should.
- **Disk:** `staging/` held 954 MiB of the source, and at most 1,589 MiB while the large list was read. After the
  download comes a compressed copy, and the sorted files of the ingest.
- **An archive over `compressed_bytes`** (1.46 GB, at most 1 GiB allowed) was refused at once, from its
  `Content-Length`.

## Method

- **Core:** a release build with an empty data directory, in a systemd scope with `MemoryMax` 2 GB and no swap. An HTTPS
  server on the same machine sent the files, so the download times say nothing about a real source. Other builds
  ran at the same time.
- **Memory** is the anonymous memory of the process, sampled every 50 ms, and the peak of the scope. The kernel
  took back no memory at the limit and killed nothing.
- **The largest archive** was read by `picket-provider-run`, which uses the same code as Core. All four lists were
  selected. Half of each was random names and half repeated ones, compressed with `gzip -1`.
