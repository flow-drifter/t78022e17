# 0013 — A versioned AdGuard parity baseline and reproducible top-list runs

Status: decided by the stream lead; built (#151). The snapshot contract was simplified to immutable
directories (#433).

## Context

Picket's `dns` and `ip` rules must decide as AdGuard Home decides (PARITY.md). Three things made a
parity result hard to pin down (#151):

- **The top lists.** `fetch-top-lists.sh` wrote five upstream feeds straight into a cache. A failed
  refresh could leave files from different runs side by side. Nothing recorded which bytes a
  reported result was measured on.
- **Silent skips.** Without the oracle, every oracle test passed: it either checked its recorded
  table or skipped. A list missing from the cache was skipped too. A green run couldn't be told
  apart from a completed live comparison.
- **Versions.** The oracle names AdGuard Home v0.107.80 in prose only. Dependabot moves the oracle's
  Go modules. AdGuard Home can release new filtering glue without a urlfilter update (v1.0.0 still
  uses urlfilter v0.23.4), and nothing would notice.

A comment on the issue asked whether `https://example.org^$dnsrewrite=NOERROR;A;192.0.2.1` was a
deliberate difference. It was not: the oracle shows that AdGuard Home answers nothing for it. Picket
rewrote every protocol of the host. That fix is in `classify.rs` (the protocol/port extension now
covers only plain block rules, `$important` included; exceptions in that form were already browser
rules). A corpus group checks it against the oracle.

## Options

- **Replay against real AdGuard Home binaries.** The issue suggested this as an option: run two
  pinned AdGuard Home releases with local DNS responses and compare their verdicts on fixed inputs.
  Not built:
  - The differential corpus has ~100,000 decisions over thousands of rule lists. One AdGuard Home
    process per configuration, plus a DNS stub upstream, turns a test of a few seconds into
    hours, with a new harness to maintain.
  - The oracle already calls the same urlfilter release through a port of the three functions
    that decide (matchHost, processDNSRewrites, filterDNSResponse). What a binary replay would add
    is coverage of drift in that glue. A source diff of those functions per release covers the
    same risk at a fraction of the cost.
  - Revisit if a release changes the glue in a way that's hard to port, or if parity is ever
    claimed for code paths the oracle doesn't port (safe search, blocked services, the legacy
    rewrites table).
- **Commit the top lists.** Rejected: about 30 MB, licensed upstream content, and they'd still go
  stale.
- **Run the live comparison in ordinary CI.** Rejected: it needs network access to five upstreams
  and a Go toolchain. A green PR would then depend on upstream feeds. The recorded tables and the
  corpus stay the CI gate. `.github/workflows/live-parity.yml` runs the live comparison daily
  instead, on a fresh snapshot (added by #442; PARITY.md §8).
- **Prune, repair and lock a shared snapshot cache.** Built first (#174), then removed (#433). A
  script that deletes or repairs snapshots needs locks against its readers and recovery from its own
  interruptions. That took over 3,000 lines of shell and 12,000 of tests for a test input.
  Directories that never change need none of it.
- **A baseline file, snapshot manifests and an explicit live mode** (chosen).

## Decision

- **Baseline.** `fixtures/rules/parity-baseline.txt` records what the recorded tables stand for:
  - the AdGuard Home release, also the oracle's `adGuardHome` constant;
  - the Go release that built the oracle;
  - every module of the oracle's build;
  - each table's SHA-256.

  The oracle prints the same version lines with `-version`. `tests/parity_baseline.rs` runs on
  every `cargo test` without Go, checking the baseline against `go.mod`, `main.go` and the table
  digests. A module update or a regenerated table can't land without a new baseline, and a new
  baseline comes only after its differences have been reviewed (PARITY.md §8).
- **Snapshots.** `fetch-top-lists.sh` builds each snapshot in a work directory of its own. Only when
  every list arrived and the result verifies does it move the directory to `snapshots/<id>` and point
  the `current` link at it. A snapshot directory is immutable: the script never changes, repairs or
  deletes one, so readers need no lock. Fetching the same bytes again keeps the directory that is
  there; if that one is damaged, the fetch fails and asks for it to be deleted. Each snapshot has a
  `MANIFEST.tsv` with, per file:
  - its size and SHA-256;
  - its source URL;
  - its upstream revision: a pinned commit for the lists on GitHub and GitLab, the list's own version or
    last-modified header for the others.

  The snapshot id is derived from the file digests, so it names the bytes. `verify` checks a
  snapshot against its manifest. `reproduce` fetches a manifest's sources again and fails if any
  bytes differ. The top-list test resolves `current` once, checks the manifest, checks every list's
  digest on the bytes it compares, and reports the snapshot id.
- **Live mode.** `PICKET_PARITY_LIVE=1`, set by `tools/urlfilter-oracle/live-parity.sh`, turns
  every fallback into a failure:
  - no oracle;
  - an oracle whose `-version` isn't the baseline;
  - no top-list snapshot.

  Without live mode, the tests still fall back as before, but print "NO LIVE COMPARISON" in place of
  a quiet skip. A snapshot that is there but has a bad manifest, a missing list or an altered file
  fails the test in either mode.
- **AdGuard Home releases.** Each release is reviewed by diffing the three ported files against the
  baseline's release (PARITY.md §8). v1.0.0 was reviewed on 2026-11-29: those three files are
  unchanged apart from one comment, so the baseline moved from v0.107.80 to v1.0.0 with no code
  change (the owner's decision), and the live run was repeated against the rebuilt oracle.

## Consequences

- Every parity claim in PARITY.md names a baseline and a snapshot id. Anyone can verify it:
  `reproduce` re-fetches the snapshot (exactly for the pinned lists, while their hosts keep the
  commits), then `live-parity.sh` runs the comparison.
- Bumping the oracle's modules is a reviewed baseline change, never a lockfile-only merge
  (PARITY.md already asked for this; the test now enforces it).
- Two lists, the AdGuard DNS filter and EasyList, come from hosts with no commit to pin. A
  manifest records their bytes and header revision, but `reproduce` can only report when they
  have moved on.
- Old snapshots (about 30 MB each) stay in the cache until someone deletes them.
- picket-rules gains a `sha2` dev-dependency (already a workspace dependency).
