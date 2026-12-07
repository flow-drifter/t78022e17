# Working on Picket

Rules for anyone (human or AI agent) changing this repository. They exist because several
pull requests grew from a few small fixes into 10–28k-line rewrites that introduced new bugs.

## Picket is pre-release

There are no users and no deployed databases.

- Do not write upgrade, migration-repair, legacy-row or "older edge/helper/server"
  compatibility code. Change the schema, bump its version, and expect a fresh database.
- Do not keep fallbacks for old API shapes or old test mocks. Core, edge, helper and UI ship
  together; change both sides in the same pull request.

## Keep a pull request to its issue

- Fix what the issue asks for, with the smallest correct change. Check each item against
  `main` first; an item already fixed there is reported, not reworked.
- A bug you find along the way that the issue does not cover goes into a new issue, not into
  the pull request.
- If a fix needs more than a few hundred production lines, stop and say why in the issue
  before writing it. Large changes need agreement on the design first.

## Design

- Put state in real columns or typed fields. Do not hide ownership, versions or tokens inside
  JSON blobs (`*_json`, `detail_json`, `state_json`) to avoid a schema change.
- Treat database ids such as `bundles.incarnation` (`DEFAULT (random())`) as opaque: compare
  them for equality only.
- Do not add test-only hooks, counters or pause points to production code. If a race cannot be
  tested without them, describe it in the issue and agree on an approach first.
- Prefer one source of truth. Do not reimplement core or edge logic in the UI (or vice versa);
  have the API return what the UI needs.
- Do not add new mechanisms to guard against races that your own change introduced. Simplify
  the change instead.

## Review findings

- Verify each bot finding (CodeRabbit, SonarCloud) against the code before acting on it.
- When findings keep coming in code the pull request itself added, the design is too complex:
  simplify or remove that code rather than adding more guards.
- After three review rounds with new findings, stop and summarise the open findings in the
  pull request for a human to decide.

## Before a pull request leaves draft

- Run the checks for every area you touched:
  - Rust: `cargo fmt --all --check`,
    `cargo clippy --workspace --all-targets --locked -- -D warnings`, and
    `cargo nextest run --locked` for the affected packages (CI runs `scripts/ci-rust-tests.sh`).
  - Fuzz workspaces (`fuzz/<ws>`) are separate cargo workspaces: after changing a public
    struct, function signature or return value, run `scripts/fuzz.sh affected <changed-files>` and
    `cargo check --manifest-path fuzz/<ws>/Cargo.toml --bins` for each one it lists.
  - UI (in `ui/`): `npm run build`, `npm run lint`, `npm test`.
  - API changes: run `ui/scripts/update-openapi.sh` and commit `openapi.json` and `schema.d.ts`.
- State in the pull request which commit the checks ran on. Do not mark a pull request ready
  when its head has not been built and tested.
- Builds and tests write large temporary files: point `TMPDIR` at a directory on disk when
  `/tmp` is small.
