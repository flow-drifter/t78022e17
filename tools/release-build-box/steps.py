# ruff: noqa: ISC004
"""What the box builds and tests, and in which order.

Two groups: `ci`, the checks of .github/workflows/ci.yml as they run on main, and `packages`, the release
packages of .github/workflows/packages.yml with their tests, as its manual runs make them (profile-guided,
real time limits). Shards and matrices are joined into one step each. Left out: the stress runs, Schemathesis,
and what only a machine of the other architecture can do (LEFT_OUT).

Differences from the workflows, all because it is one machine:
- One throwaway signing key for both edges, made at the start, so that the four profile-guided builds (edge and
  Core for both architectures) can run side by side. They are trained beside one plain Core and one test edge.
- The UI's checks have a checkout of their own (/work/ui, and /work/ext for the extension), as Core's tests are built without the UI.
- The other architecture is cross-compiled with gcc, and its programs run under QEMU's user mode for the training,
  which asks the console's pages 10 times instead of 40.
- Every test that changes a system has a container of its own. So have the browser tests: Chromium stops loading when
  another step starts a Docker container in the same network.
"""
from __future__ import annotations

from dataclasses import dataclass, field

# The commit of the sources, the same for every machine. It is on this branch: main plus the cross-build.
SOURCE = "a8da2e1dd7f69b8dc4ab84258f0d5b39672b0065"


@dataclass
class Step:
    id: str
    group: str
    what: str
    run: str
    deps: list[str] = field(default_factory=list)
    beside: list[str] = field(default_factory=list)  # these need only have started: the step waits for them itself
    mem: float = 1.0  # GB at its highest, to decide what fits side by side
    est: int = 30  # seconds on 16 CPUs, roughly: only for the order of starting
    kind: str = "compile"  # compile, test (gets the CPU first) or light (hardly uses the CPU)
    machine: str = "main"
    clean: list[str] = field(default_factory=list)  # deleted once every step that needs it has ended
    timeout: int = 7200


# What is done otherwise than in packages.yml, for the results.
DIFFERENT = [
    "The cross-built Core's training asks the console's pages 10 times, not 40: through QEMU a round takes long, on the longest chain.",
    "Core is trained beside a plain test edge; production uses the profile-guided one, which it builds before. The same work, but side by side.",
    "One plain Core serves the training of both edges. Production builds one on each of its two machines.",
    "The UI and the browser extension are built once for both packages. Production builds them for each.",
    "One throwaway key signs both edges. Production's test builds have one for each.",
    "The arm64 packages (x86-64 ones on an arm64 machine) are cross-compiled. Production builds each on its own CPU type.",
]
ALWAYS_LEFT_OUT = ["the stress runs and Schemathesis (weekly only)", "the nightly fuzz runs' inputs, which are only in GitHub's cache: "
                   "the short fuzz runs use the committed ones"]
LEFT_OUT = {
    "x86_64": [
        "installing, updating and uninstalling the arm64 edge, and the lifecycle and reboot of the arm64 Core: they need an "
        "arm64 kernel (iptables and ipset don't work through QEMU's user mode)",
        "the edge's tests on arm64: on this machine they run on x86-64",
    ],
    "aarch64": [
        "installing, updating and uninstalling the x86-64 edge, the lifecycle and reboot of the x86-64 Core, and Core's "
        "update with an enrolled edge (E2) on x86-64: they need an x86-64 kernel",
        "Core's, the UI's, the fuzz and the lint checks on x86-64: on this machine they run on arm64, which ci.yml never does",
    ],
}


def steps(host: str, cpus: int) -> list[Step]:
    other = "aarch64" if host == "x86_64" else "x86_64"
    s: list[Step] = []

    def ci(id, what, run, deps=(), **k):
        s.append(Step(id, "ci", what, "cd /work/ci\n" + run, list(deps), **k))

    def ui(id, what, run, deps=(), **k):
        s.append(Step(id, "ci", what, "cd /work/ui\n" + run, list(deps), **k))

    def pk(id, what, run, deps=(), **k):
        s.append(Step(id, "packages", what, "cd /work/pkg\n" + run, list(deps), **k))

    # --- ci.yml ---
    ci("lint", "Lint scripts, workflows, Dockerfiles, Python", r"""
status=0
t() { "$@" || { echo "FAILED: $*"; status=1; }; }
t typos
t env GITHUB_ACTIONS= python3 -B -m unittest scripts/test_check_core_test_sleeps.py scripts/test_check_flaky_patterns.py \
  scripts/test_check_python_deps.py scripts/test_ci_test_report.py scripts/test_ci_downloads.py scripts/test_ci_rust_tests.py \
  scripts/test_ci_changed_jobs.py scripts/test_ci_rust_scope.py
t python3 -B scripts/check-core-test-sleeps.py
t python3 -B scripts/check-flaky-patterns.py
t python3 -B scripts/check-python-deps.py
t zizmor --offline --format=plain .github
git ls-files -z '*.sh' 'packaging/**/debian/preinst' 'packaging/**/debian/postinst' 'packaging/**/debian/prerm' 'packaging/**/debian/postrm' \
  packaging/docker/picket-core-container | xargs -0 -r shellcheck || t false
t actionlint
git ls-files -z '*Dockerfile*' | xargs -0 -r hadolint || t false
t ruff check
exit $status""", est=25)
    ci("semgrep", "Our Semgrep rules", "python3 -B -m unittest scripts/test_check_semgrep.py\npython3 -B scripts/check-semgrep.py", mem=1, est=60, kind="test")
    ci("deny", "cargo deny and the updater's dependencies",
       "scripts/check-deny.sh\npython3 -B -m unittest scripts/test_check_updater_deps.py\nscripts/check-updater-deps.sh", est=15)
    ci("rustfmt", "rustfmt", "cargo fmt --all --check\nfind fuzz -name '*.rs' -exec rustfmt --edition 2024 --check {} +\n"
       "cd tools/workload && cargo fmt --check", est=5)
    lint = "export CARGO_TARGET_DIR=/work/t/lint\n"
    ci("clippy", "clippy, whole workspace", lint + "cargo clippy --profile ci --workspace --all-targets --locked -- -D warnings", mem=7, est=90)
    ci("clippy-package-ci", "clippy, package-ci features", lint +
       "cargo clippy --profile ci -p picket-helper-api -p picket-api -p picket-edge-helper -p picket-edge-update -p picket-unifi-guard "
       "--all-targets --locked --features picket-helper-api/package-ci,picket-api/package-ci,picket-edge-update/package-ci,"
       "picket-unifi-guard/package-ci -- -D warnings", ["clippy"], mem=1.5, est=25)
    ci("doc", "cargo doc", lint + "RUSTDOCFLAGS='-D warnings -A rustdoc::private_intra_doc_links' cargo doc --profile ci --workspace --no-deps --locked",
       ["clippy-package-ci"], mem=3, est=30, clean=["t/lint"])

    core = "export CARGO_TARGET_DIR=/work/t/core\n"
    ci("core-tests-build", "Rust tests, core side: build", core + "scripts/ci-rust-tests.sh --no-run", mem=9.6, est=160)
    ci("core-tests", "Rust tests, core side", core + "scripts/ci-rust-tests.sh --no-fail-fast", ["core-tests-build"],
       mem=1 + 0.15 * cpus, est=400, kind="test")
    ci("doctests", "Rust doctests", core + "cargo test --profile ci --workspace --doc --locked", ["core-tests"], mem=5.5, est=60)
    edge = "export CARGO_TARGET_DIR=/work/t/edge\n"
    ci("edge-tests-build", "Rust tests, edge side: build", edge + r"""scripts/ci-rust-tests.sh edge --no-run
sed 's/nextest "$command"/nextest list --list-type binaries-only --message-format json/' scripts/ci-rust-tests.sh > /tmp/edge-list.sh
sh /tmp/edge-list.sh edge > /work/t/edge/binaries.json""", mem=5, est=120)
    ci("edge-tests", "Rust tests, edge side", edge + "scripts/ci-rust-tests.sh edge --no-fail-fast", ["edge-tests-build"],
       mem=1 + 0.1 * cpus, est=140, kind="test")
    ci("edge-allocations", "Edge allocations", edge + "scripts/ci-rust-tests.sh edge --run-ignored only --no-tests fail --no-capture "
       "-E 'binary_id(=picket-edge::alloc) & test(=waterfall_capture_cost)'", ["edge-tests"], est=5, kind="test")
    ci("helper-kernel", "Edge helper on the real kernel, both iptables", r"""
bin=$(jq -er '.["rust-binaries"]["picket-edge-helper::kernel"]["binary-path"]' /work/t/edge/binaries.json)
HELPER_KERNEL_EVIDENCE_DIR=/tmp/helper-kernel HELPER_KERNEL_TEST_BIN=$bin scripts/helper-kernel-tests.sh legacy nft""",
       ["edge-tests-build"], est=15, kind="light", machine="kernel")
    ci("provider-workspace", "Downstream provider workspace", "CARGO_TARGET_DIR=/work/t/provider scripts/check-provider-workspace.sh",
       mem=3, est=90, clean=["t/provider"])

    node = 'export PATH="$PWD/node_modules/.bin:$PATH"\n'
    ui("ui-build", "UI: install and build", "cd ui\n../scripts/npm-ci.sh\nnpm run build", mem=1, est=25)
    ui("ui-lint", "UI: schema, lint, unused", "cd ui\nnpm run gen:api\ngit diff --exit-code -- src/api/schema.d.ts\n"
       "node --test scripts/build-guards.test.mjs\nnpm run lint\nnpm run unused", ["ui-build"], mem=3.5, est=240)
    ui("ui-unit", "UI: unit tests", "cd ui\n" + node + "../scripts/ci-repeat.sh unit npm test -- --reporter=default --reporter=junit "
       "'--outputFile.junit={junit}'", ["ui-build"], mem=0.5 + 0.3 * cpus, est=70, kind="test")
    junit = "junit=(--test-reporter=spec --test-reporter-destination=stdout --test-reporter=junit '--test-reporter-destination={junit}')\n"
    ui("ui-layout", "UI: layout and console tests", "cd ui\n" + junit +
       "status=0\n../scripts/ci-repeat.sh layout node --test \"${junit[@]}\" scripts/layout.test.mjs || status=1\nnpm run build:console\n"
       "for check in console/verify*.mjs; do ../scripts/ci-repeat.sh \"console-$(basename \"$check\" .mjs)\" node --test \"${junit[@]}\" \"$check\" || status=1; done\n"
       "exit $status", ["ui-build"], mem=1, est=500, kind="test", machine="browser")
    ui("ui-core-build", "Core with the UI embedded", "CARGO_TARGET_DIR=/work/t/ui cargo build --profile ci --locked -p picket-core --bin picket-core",
       ["ui-build"], mem=5.5, est=110)
    ui("ui-live-core", "UI against a live Core", "cd ui\n" + junit + "PICKET_CORE_BIN=/work/t/ui/ci/picket-core ../scripts/ci-repeat.sh live-core "
       "node --test --test-timeout=180000 \"${junit[@]}\" scripts/live-core.test.mjs", ["ui-core-build"], mem=1, est=100, kind="test", machine="browser")
    ci("workload", "Workload harness: clippy, tests, release build", "cd tools/workload\nexport CARGO_TARGET_DIR=/work/t/workload\n"
       "cargo clippy --all-targets --locked -- -D warnings\ncargo test --profile ci --locked\ncargo build --release --locked", mem=1.2, est=80)
    ci("workload-smoke", "Workload harness against Core", "CARGO_TARGET_DIR=/work/t/workload PICKET_CORE_BIN=/work/t/ui/ci/picket-core "
       "scripts/check-workload-smoke.sh", ["workload", "ui-core-build"], est=10, kind="test", clean=["t/workload"])
    ui("browser-extension", "Browser extension: build, tests in Chromium and Firefox", r"""cd /work/ext
. scripts/ci-versions.env
docker run --rm --ipc=host -v "$PWD:/w" -v /work/node:/node:ro -v /work/npm-root:/root/.npm -w /w/browser-extension -e CI=true -e CI_REPEATS=1 \
  -e HOME=/root -e PATH=/node/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin "$PLAYWRIGHT_IMAGE" bash -euc '
  git config --global --add safe.directory "*"
  ../scripts/npm-ci.sh
  npm run build
  npm run lint
  npm run unused
  ../scripts/ci-repeat.sh ext-unit npm test
  npm run package
  first=$(mktemp -d); cp dist/*.sha256 "$first/"; rm -rf dist; npm run package
  for f in "$first"/*.sha256; do cmp "$f" "dist/$(basename "$f")"; done
  command -v openssl >/dev/null || ../scripts/apt-install.sh openssl
  npm run test:browser -- --project=chromium --project=firefox --reporter=list'""", mem=1.5, est=90, kind="test")
    ci("container", "Core's container image: smoke test", "scripts/check-container.sh", mem=1, est=20, kind="light")
    ci("edge-zig", "Edge for the gateways' glibc (release, zig)", "CARGO_TARGET_DIR=/work/t/zig scripts/check-edge-aarch64.sh", mem=5, est=230,
       clean=["t/zig"])
    fuzz = {"core": ["core"], "edge": ["edge"], "other": ["bundle", "download", "helper", "lookup", "rules", "update", "wire"]}
    for name, spaces in fuzz.items():
        # Cargo links as many targets at once as there are CPUs, up to 1.4 GB for each of Core's.
        env = (f"export CARGO_TARGET_DIR=/work/t/fuzz-{name} FUZZ_OUT=/work/t/fuzz-{name}/out FUZZ_SINGLE_WORKSPACE={name}\n")
        ci(f"fuzz-{name}-build", f"Fuzz targets, {name}: build", env + "scripts/fuzz.sh canary\nscripts/fuzz.sh build " + " ".join(spaces),
           mem={"core": max(7, 2 + 0.7 * min(cpus, 19)), "edge": max(4.5, 0.45 * min(cpus, 15)), "other": 2}[name],
           est={"core": 420, "edge": 200, "other": 200}[name])
        ci(f"fuzz-{name}", f"Fuzz targets, {name}: a short run of each", env + "scripts/fuzz.sh check " + " ".join(spaces) +
           ("\nscripts/fuzz.sh lockcheck" if name == "other" else ""), [f"fuzz-{name}-build"], mem=2, est=130, kind="test", clean=[f"t/fuzz-{name}"])

    # --- packages.yml ---
    pgo = "export PICKET_PACKAGES_PGO=1 PICKET_PACKAGES_PARTNERS=/work/t/partners/release PICKET_PACKAGES_KEYS=/work/keys\n"
    check = "scripts/check-packages.sh "
    pk("package-scripts", "Tests of the package scripts", "python3 -B -m unittest scripts/test_package_transitions.py scripts/test_check_packages.py "
       "scripts/test_download_packages.py scripts/test_apt_install.py", est=10)
    pk("package-ui", "UI and browser extension for the packages", "mkdir -p /work/keys\nminisign -G -W -p /work/keys/release.pub -s /work/keys/release.key >/dev/null\n"
       "v=$(sed -n '/^\\[workspace.package\\]/,/^\\[/s/^version = \"\\(.*\\)\"/\\1/p' Cargo.toml)\n"
       "(cd ui && ../scripts/npm-ci.sh && npm run build)\n(cd browser-extension && ../scripts/npm-ci.sh && PICKET_VERSION=$v npm run package)", mem=1, est=30)
    # A Core and a test edge to train the four profile-guided programs beside.
    pk("partners", "Plain Core and test edge, to train beside", "cd /work/ci\nexport CARGO_TARGET_DIR=/work/t/partners\ntrap 'touch /work/t/partners/release.failed' ERR\n"
       "cargo auditable build --release --locked -p picket-core\ncargo build --release --locked -p picket-edge --features testkit --bin picket-test-edge\n"
       "touch /work/t/partners/release.ready",
       mem=9.5, est=260)
    for a in (host, other):
        cross = "" if a == host else f"export PICKET_PACKAGES_CROSS=1 PICKET_PACKAGES_ARCH={a}\n"
        slower = 1 if a == host else 1.5
        pk(f"suricata-{a}", f"Suricata for {a}", f"SURICATA_CACHE=/work/suricata SURICATA_JOBS={cpus} flock /work/t/suricata-{a}.lock scripts/build-suricata.sh {a} /work/t/edge-{a}/suricata/out/{a}",
           mem=2, est=170)
        pk(f"edge-{a}", f"Edge for {a}, with a profile, signed" + (", and the guard" if a == "aarch64" else ""), pgo + cross +
           f"export CARGO_TARGET_DIR=/work/t/edge-{a} PICKET_PACKAGES_OUT=/work/edges/{a} SURICATA_CACHE=/work/suricata PICKET_PACKAGES_SURICATA_LOCK=/work/t/suricata-{a}.lock\n" +
           check + "assemble-edge", ["package-ui"], beside=["partners", f"suricata-{a}"], mem=7 if a == host else 10.5, est=int(420 * slower), clean=[f"t/edge-{a}"])
        pk(f"core-{a}", f"Core for {a}, with a profile", pgo + cross + f"export CARGO_TARGET_DIR=/work/t/core-{a}\n" + check + "build-core",
           ["package-ui"], beside=["partners"], mem=10 if a == host else 11.8, est=int(560 * slower))
        out = f"export PICKET_PACKAGES_OUT=/work/out/{a} CARGO_TARGET_DIR=/work/t/core-{a}\n"
        pk(f"assemble-{a}", f"Core's packages for {a}, with both edges", pgo + cross + out + "export PICKET_PACKAGES_BUILT=1 PICKET_PACKAGES_EDGES=/work/edges\n" +
           check + "assemble", [f"core-{a}", f"edge-{host}", f"edge-{other}"], mem=2, est=70)
        pk(f"contents-{a}", f"Contents of the {a} packages, and the UI they serve", cross + out + check + "contents", [f"assemble-{a}"], est=20,
           kind="test", clean=[f"t/core-{a}"])
        # The image of the other architecture runs under QEMU.
        pk(f"image-{a}", f"Core's Docker image for {a}", cross + out + (f"export DOCKER_DEFAULT_PLATFORM=linux/{'arm64' if a == 'aarch64' else 'amd64'}\n" if cross else "") +
           check + "core-container", [f"assemble-{a}"], est=30 if a == host else 60, kind="light")
    pk("suricata-source", "Suricata's source", "SURICATA_CACHE=/work/suricata scripts/build-suricata.sh source /work/out/suricata-source", est=3, kind="light")
    pk("provider-sdk", "Provider SDK as a crate", "CARGO_TARGET_DIR=/work/t/sdk cargo package -p picket-provider-sdk --locked", mem=1, est=20, clean=["t/sdk"])
    pk("provider-image", "Provider runner's image: build", "cd /work/ci\ndocker build -q -f packaging/docker/provider-run/Dockerfile -t picket-provider-run:ci .", mem=9.3, est=260)
    pk("provider-image-test", "Provider runner's image: tests, saved", "packaging/docker/provider-run/proxy-test.sh picket-provider-run:ci\n"
       "scripts/check-image.sh picket-provider-run:ci\ndocker save picket-provider-run:ci | gzip > /work/out/picket-provider-run.tar.gz",
       ["provider-image"], est=35, kind="light")
    root = "export PICKET_PACKAGES_DISPOSABLE=1 "
    native = root + f"PICKET_PACKAGES_OUT=/work/out/{host}\n"
    pk("core-lifecycle", "Core: install, restart, reinstall, remove, purge", native + check + "core-lifecycle", [f"assemble-{host}"], est=45, kind="light", machine="lifecycle")
    pk("core-reboot", "Core and edge: a real reboot in Debian 13", native + check + "core-reboot", [f"assemble-{host}"], est=70, kind="light", machine="reboot")
    # As in packages.yml: on arm64 the installed edge also filters DNS for a Core, whose package it needs for that.
    dns, needs = (" PICKET_PACKAGES_EDGE_DNS=1", "assemble") if host == "aarch64" else ("", "edge")
    first = root + f"PICKET_PACKAGES_OUT=/work/{'out' if dns else 'edges'}/{host} PICKET_PACKAGES_REQUIRE_SIGNATURE=1{dns}\n"
    pk("edge-install", "Edge: install", first + check + "edge-install", [f"{needs}-{host}"], est=65, kind="light", machine="edge")
    pk("edge-update", "Edge: updates, refusals, rollback, interruption", first + "export PICKET_PACKAGES_FAST_E1=0\n" + check + "edge-update", ["edge-install"],
       est=420, kind="light", machine="edge")
    pk("edge-uninstall", "Edge: uninstall", first + check + "edge-uninstall", ["edge-update"], est=10, kind="light", machine="edge")
    pk("core-offline", "Core updated while an enrolled edge is offline", native + check + "core-offline", [f"assemble-{host}"], est=120, kind="light", machine="transitions")
    pk("core-rollback", "Core rolled back", native + check + "core-rollback", ["core-offline"], est=45, kind="light", machine="transitions")
    assert len({x.id for x in s}) == len(s), "two steps have the same name"
    return s
