# Release build box

Measures how long a complete release build with all its tests takes on one machine, x86-64 or arm64, and records
what it uses. For a measurement only: this branch isn't merged, and the packages trust a throwaway key.

    curl -fsSL https://raw.githubusercontent.com/flow-drifter/t78022e17/bench/release-build-box/tools/release-build-box/run.sh | sudo bash

Only the bench (3 minutes): `… | sudo bash -s -- --bench-only`. All options: `run.sh --help`.

- `run.sh` checks the machine and installs the few packages it needs.
- `box.py` prepares a container, runs the bench, then runs the steps side by side as CPU and RAM allow.
- `steps.py` is what it builds and tests, and what it leaves out.
- `bench.sh` is the bench, with the tools and settings of sparecores.com, whose published scores cover most cloud types.
- `sampler.py` and `summary.py` record the machine once a second, and write `results.json` and `summary.md`.
