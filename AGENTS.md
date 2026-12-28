# Working on Picket

Rules for anyone (human or AI agent) changing this repository. They exist because several
pull requests grew from a few small fixes into 10–28k-line rewrites that introduced new bugs.

## Picket is pre-release

There are no users and no deployed databases.

- Do not write upgrade, migration-repair, legacy-row or "older edge/helper/server"
  compatibility code. Change the schema, bump its version, and expect a fresh database.
- Do not keep fallbacks for old API shapes or old test mocks. Core, edge, helper and UI ship
  together; change both sides in the same pull request.

## Sources of truth

- What Picket must do is set by the implementation and its tests, the OpenAPI schema
  (`ui/src/api/openapi.json`, generated from core) and the documents tracked here, above all
  `docs/decisions/`. A decision's number is not its date: where two decisions, or a decision and
  the code, disagree, see in `git log` which changed last and why.
- About 5,000 comments cite sections of a specification that is not in this repository:
  `core.md §9`, `edge.md §5`, `README §2` and the like. These citations are historical. Don't look
  for the files, and don't take a citation alone as proof that something is required. The reason
  a comment gives still counts, and so do the tests. `docs/clocks-and-lan-ca.md` replaces
  "README §2 Clocks" and `core.md §11` on the LAN CA.
- Don't add such citations to comments, test names, messages or documents. Cite a document
  tracked here by its path (`crates/picket-rules/PARITY.md` §8), or state the reason itself.
- When you edit a comment or message that has one, drop the citation and keep the reason, or
  write it out. Leave the others alone: a sweep belongs in its own comment-only pull request.

## Keep a pull request to its issue

- Fix what the issue asks for, with the smallest correct change. Check each item against
  `main` first; an item already fixed there is reported, not reworked.
- A bug you find along the way that the issue does not cover goes into a new issue, not into
  the pull request.
- If the smallest correct fix still needs more than a few hundred production lines, say why in
  the pull request description: which smaller designs you considered and why they fail.

## Design

- Put state in real columns or typed fields. Do not hide ownership, versions or tokens inside
  JSON blobs (`*_json`, `detail_json`, `state_json`) to avoid a schema change.
- Treat database ids such as `bundles.incarnation` (`DEFAULT (random())`) as opaque: compare
  them for equality only.
- Do not add test-only hooks, counters or pause points to production code. If a race cannot be
  tested without them, test what you can through public behaviour (a manual clock, the API),
  and describe the untested race in the pull request.
- Prefer one source of truth. Do not reimplement core or edge logic in the UI (or vice versa);
  have the API return what the UI needs.
- Do not add new mechanisms to guard against races that your own change introduced. Simplify
  the change instead.
- A failed read isn't a missing file or row. Use `missing_as_none()` (`picket_api::files`) and
  rusqlite's `.optional()`, not `.ok()`.
- `scripts/check-semgrep.py` fails CI on a database error read as "no row" and on blocking file calls
  in async code. Only where one is right, give the reason: `// semgrep-ok: <reason>`. When a kind of
  mistake comes back and a rule can find it without noise, add one in `scripts/semgrep/`.
- Record benchmark and measurement conclusions as concise Markdown under `docs/benchmarks/`. Do not
  commit raw `.json` or `.txt` benchmark runs or profiler dumps; attach them to the issue or CI run
  instead.

## Review findings

Bot reviewers (CodeRabbit, SonarCloud) keep finding something on every round. Decide each
finding yourself; don't wait for a human. Verify it against the code first, then:

- **Fix it** when it is a real bug in what the issue asks for and the fix is small.
- **Simplify instead** when it is in code the pull request added: first ask whether that code is
  needed. Remove it or pick a simpler design rather than adding a guard. A guard against a race
  your own change created is a sign to simplify.
- **Decline it** with a one-line reply on the thread, then resolve it, when it is:
  - outside the issue's scope, or already present on `main`: file a new issue if it is a real
    bug, and link it in the reply;
  - theoretical, with no concrete way to reach it;
  - about upgrades, legacy data or older versions (see "Picket is pre-release");
  - style or wording only, or a complexity warning in tests.
- **Converge.** From the third review round on, fix only findings that would make the change
  wrong: incorrect results, data loss, or a security hole in the code being changed. Decline
  the rest as above, collecting real but minor ones in one follow-up issue.
- **Stay in budget.** If review fixes have grown the production diff by more than about half
  of its size before review, the design is wrong: go back to the smallest fix for the issue
  rather than patching further.
- Record what you declined and why in the pull request description, so a reviewer can
  check the calls later.

## Flaky tests

- Write tests that can't be flaky in the usual ways:
  - Wait for the state the next step needs, with a deadline: a completion signal, the element, the
    request in the manifest. A reply to one request doesn't mean that background work is done.
  - Don't write to a file or table that a running core or edge also writes.
  - Let the server under test bind port 0, or hold the port until it is needed.
  - Use a fixed or manual time, not the real clock.
- `scripts/check-flaky-patterns.py` fails CI on a new sleep, real-clock read, released port or
  blocking `TestServer` handler in a test. Fix the test. Only where the use is right, give the
  reason: `// flaky-ok: <reason>`.
- When a test fails now and then, find the cause before changing it. It may be a race in the
  product: fix that there. Don't add retries or a longer timeout to hide it.
- Name the cause in the pull request, search the other tests for the same pattern and fix those too,
  in a shared helper where there is one.
- On `main`, CI opens an issue for each failing test, or comments on the open one. Close it with the
  pull request that fixes the cause.

## Before a pull request leaves draft

- Run the checks for every area you touched:
  - Rust: `cargo fmt --all --check`,
    `cargo clippy --workspace --all-targets --locked -- -D warnings`, and
    `cargo nextest run --locked -p <package>` for each affected package. CI runs the whole
    workspace (`scripts/ci-rust-tests.sh`); you don't need to locally.
  - New Rust integration tests: run each one 30 times under CPU load, to catch flaky tests before
    they reach `main`; an idle machine hides timing problems. `taskset` keeps the load to four
    CPUs, about a CI runner's worth. Skip tests that take over 10 s.

    ```sh
    taskset -c 0-3 scripts/with-cpu-load.sh \
      cargo nextest run --locked -p <package> <test name> --stress-count 30
    ```
  - Fuzz workspaces (`fuzz/<ws>`) are separate cargo workspaces: after changing a public
    struct, function signature or return value, list the changed paths in a file and pass that
    file to `scripts/fuzz.sh affected` (a missing file selects every workspace):

    ```sh
    git diff --name-only origin/main... > "$TMPDIR/changed.txt"
    scripts/fuzz.sh affected "$TMPDIR/changed.txt"
    ```

    Then run `cargo check --manifest-path fuzz/<ws>/Cargo.toml --bins` for each workspace it lists.
  - UI (in `ui/`): `npm run build`, `npm run lint`, `npm run unused`, `npm test`.
  - API changes: run `ui/scripts/update-openapi.sh` and commit `openapi.json` and `schema.d.ts`.
- Marking the pull request ready runs the full checks for its changes. Don't also start `ci` by hand for the
  same commit; for a check while in draft, pick one group (`gh workflow run ci.yml --ref <branch> -f jobs=rust`).
- State in the pull request which commit the checks ran on. Do not mark a pull request ready
  when its head has not been built and tested.

## Builds on a shared machine

Several agents often work at once on one machine, each in its own worktree, sharing CPU,
memory and disk. Leave room for the others.

- **Limit parallelism.** Set `CARGO_BUILD_JOBS=8`, run `cargo nextest run --test-threads 8`, and
  run Vitest with `--maxWorkers=8`.
- **Build only what you need.** While iterating, use `cargo check` or `clippy` and run tests for
  one package with a filter (`-p <package> <test name>`). Save the full affected-package runs
  for before leaving draft. Don't build release profiles, packages or the arm64 cross-build
  (`scripts/check-edge-aarch64.sh`), and don't run the fuzzers
  (`scripts/fuzz.sh build`/`check`), unless the change needs it.
- **One target directory per worktree.** Use the worktree's own `target/`. Don't point several
  worktrees at one `CARGO_TARGET_DIR`: cargo's lock makes them wait on each other, and
  branches evict each other's build output.
- **Keep temporary files in the worktree.** Set `TMPDIR` to `<worktree>/target/tmp`, so builds
  and test temp dirs don't fill a shared `/tmp`, and cleaning `target/` removes them too.
- **Check disk space first.** A workspace build uses about 10 GB or more. Run `df -h .` before a
  full build. If space is short, stop and say so. Never delete another worktree, its
  `target/` or another session's temporary files.
- **Clean up.**
  - Delete any extra target directory you made for a fuzz check (`CARGO_TARGET_DIR=…`) as soon
    as the check passes.
  - When you hand the work back or stop for a review, run `cargo clean` in the worktree. Also
    delete `ui/node_modules` and `ui/dist` if you created them.
  - Once the pull request merges or closes, remove the worktree (`git worktree remove`) and
    delete its local branch.
