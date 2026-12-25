"""Read-only dependency inventory and checks. Run from the repository root."""

import json
import os
import re
import subprocess
import tomllib
from collections import Counter
from pathlib import Path

TOOLS = Path(__file__).resolve().parent
APPS = ("ui", "browser-extension")
NODE_ROOTS = (*APPS, "tools/dependency-health")
CARGO_LOCK = "Cargo.lock"
NPM_LOCK = "package-lock.json"
GO = Path("tools/urlfilter-oracle/go.mod")


def public_env():
    # Analysis tools need neither credentials nor the runner's command files.
    return {k: v for k, v in os.environ.items() if k != "GH_TOKEN" and not k.startswith("GITHUB_")}


def read_json(path):
    return json.loads(Path(path).read_text())


def toml(path):
    return tomllib.loads(Path(path).read_text())


def ci_versions():
    return dict(re.findall(r"^(\w+)=(\S+)$", Path("scripts/ci-versions.env").read_text(), re.MULTILINE))


def pins():
    ci = ci_versions()
    versions = {
        "Node": Path(".node-version").read_text().strip(),
        "Rust": toml("rust-toolchain.toml")["toolchain"]["channel"],
        "Go": re.search(r"^go (\S+)", GO.read_text(), re.MULTILINE)[1],
        "Zig": ci["ZIG_VERSION"],
        "cargo-deb": ci["CARGO_DEB_VERSION"],
    }
    pins_file = Path("scripts/install-ci-tool.sh").read_text()
    sources = Path("packaging/suricata/sources.txt").read_text()
    versions.update(re.findall(r"/([a-z_]+\d?)-(\d[\d.]*)\.tar", sources))
    versions.update(re.findall(r"^ {4}([\w-]+):Linux-x86_64\)\s+tag=[a-z-]*(\S+)", pins_file, re.MULTILINE))
    return versions


def workflow_pins(versions):
    for path in Path(".github/workflows").glob("*.yml"):
        workflow = path.read_text()
        for setup in workflow.split("uses: actions/setup-node@")[1:]:
            step = setup.split("\n      - ", 1)[0]
            if not re.search(r"node-version-file: (?:head/)?\.node-version\s*$", step, re.MULTILINE):
                yield f"{path} should use .node-version"
        for tool, value in re.findall(r"^ +([A-Z_]+)_VERSION: (\S+)", workflow, re.MULTILINE):
            name = tool.lower().replace("_", "-")
            if name in versions and value != versions[name]:
                yield f"{path} and installer disagree on {name}"


DIGEST_RE = re.compile(r"@sha256:[0-9a-f]{64}$")
FROM_RE = re.compile(r"^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+[Aa][Ss]\s+(\S+))?")
COMPOSE_IMAGE_RE = re.compile(r"^\s*image:\s*(\S+)", re.MULTILINE)


def _dockerfile_digests(path):
    stages = set()
    for line in path.read_text().splitlines():
        m = FROM_RE.match(line)
        if not m:
            continue
        image, alias = m.group(1), m.group(2)
        if image != "scratch" and image not in stages and not DIGEST_RE.search(image):
            yield f"{path} base image should pin an @sha256 digest: {image}"
        if alias:
            stages.add(alias)


def _compose_digests(path):
    for m in COMPOSE_IMAGE_RE.finditer(path.read_text()):
        image = m.group(1).strip("\"'")
        if not image.startswith("${") and not DIGEST_RE.search(image):
            yield f"{path} image should pin an @sha256 digest: {image}"


def docker_digests():
    for path in sorted(Path("packaging/docker").rglob("*")):
        if not path.is_file():
            continue
        if "Dockerfile" in path.name:
            yield from _dockerfile_digests(path)
        elif path.name.startswith("compose") and path.suffix in (".yml", ".yaml"):
            yield from _compose_digests(path)


def cargo_lock_sync():
    locks = sorted(f for f in files() if Path(f).name == CARGO_LOCK)
    if CARGO_LOCK not in locks:
        return

    def versions_by_name(path):
        by_name = {}
        for name, ver in inventory(path, Path(path).read_text()):
            by_name.setdefault(name, set()).add(ver)
        return by_name

    root = versions_by_name(CARGO_LOCK)
    for lock in locks:
        if lock == CARGO_LOCK:
            continue
        other = versions_by_name(lock)
        for name in sorted(root.keys() & other.keys()):
            if root[name].isdisjoint(other[name]):
                yield f"{lock} and {CARGO_LOCK} disagree on {name}"


def inconsistent(versions):
    yield from workflow_pins(versions)
    pinned = tuple(map(int, versions["Node"].split(".")))
    for directory in APPS:
        manifest = read_json(f"{directory}/package.json")
        root = read_json(Path(directory) / NPM_LOCK)["packages"][""]
        # The supported minimum may trail the CI pin: a patch update of the pin need not raise it.
        supported = manifest.get("engines", {}).get("node", "")
        minimum = re.fullmatch(r">=(\d+)\.(\d+)\.(\d+)", str(supported))
        if not minimum or tuple(map(int, minimum.groups())) > pinned:
            yield f"{directory}/package.json should require Node >= a version no newer than {versions['Node']}"
        if root.get("engines", {}).get("node", "") != supported:
            yield f"{directory}/package.json and {NPM_LOCK} disagree on the Node minimum"
    docker = Path("packaging/docker/provider-run/Dockerfile").read_text()
    images = re.findall(r"^FROM (?:\S+/)?rust:([^\s-]+)", docker, re.MULTILINE)
    if images != [versions["Rust"]]:
        yield "Provider image and rust-toolchain.toml disagree"
    pw_image = ci_versions()["PLAYWRIGHT_IMAGE"]
    playwright = read_json("browser-extension/package.json")["devDependencies"]["@playwright/test"]
    if f"mcr.microsoft.com/playwright:v{playwright}-" not in pw_image:
        yield "Playwright test and browser image versions disagree"
    ui_pw = read_json("ui/package.json")["devDependencies"].get("playwright-core")
    if ui_pw and f"mcr.microsoft.com/playwright:v{ui_pw}-" not in pw_image:
        yield "UI playwright-core and browser image versions disagree"
    yield from docker_digests()
    yield from cargo_lock_sync()


def npm_roots(packages):
    root = packages[""]
    return root.get("dependencies", {}) | root.get("devDependencies", {}) | root.get("optionalDependencies", {})


def npm_children(packages, path):
    fields = ("dependencies", "optionalDependencies", "peerDependencies")
    names = {name for field in fields for name in packages[path].get(field, {})}
    for name in names:
        parent = path
        while True:
            target = f"{parent}/node_modules/{name}" if parent else f"node_modules/{name}"
            if target in packages:
                yield target
                break
            if not parent:
                break  # Missing optional peer.
            parent = parent.rpartition("/node_modules/")[0]


def npm_exclusive(packages):
    """Count entries reachable from exactly one direct dependency, including peers."""
    edges = {path: set(npm_children(packages, path)) for path in packages}
    owners = {}
    for name in npm_roots(packages):
        pending = [f"node_modules/{name}"]
        while pending:
            path = pending.pop()
            roots = owners.setdefault(path, set())
            if name not in roots:
                roots.add(name)
                pending.extend(edges[path])
    return Counter(next(iter(roots)) for roots in owners.values() if len(roots) == 1)


def go_requirements(data, *, direct_only=False):
    """Read single and grouped requirements, ignoring replace and exclude blocks."""
    grouped = False
    for line in data.splitlines():
        text, _, comment = line.partition("//")
        fields = text.split()
        if not fields:
            continue
        if direct_only and comment.strip().startswith("indirect"):
            continue
        if fields == ["require", "("]:
            grouped = True
        elif fields == [")"]:
            grouped = False
        elif fields[0] == "require" or grouped:
            name, version = fields if grouped else fields[1:]
            yield name.strip('"'), version


def inventory(file, data):
    if file.endswith(CARGO_LOCK):
        return {(p["name"], p["version"]): "" for p in tomllib.loads(data)["package"] if "source" in p}
    if file.endswith("go.mod"):
        return dict.fromkeys(go_requirements(data), "")
    return {(p.get("name", k.split("node_modules/")[-1]), p["version"]): p.get("license", "unknown")
            for k, p in json.loads(data)["packages"].items() if k}


def files(ref=None):
    args = ["git", "ls-tree", "-r", "--name-only", ref] if ref else ["git", "ls-files"]
    return {f for f in subprocess.check_output(args, text=True, env=public_env()).splitlines()
            if Path(f).name in {CARGO_LOCK, NPM_LOCK, "go.mod"}}


def npm_footprint(file, licences):
    packages = read_json(file)["packages"]
    dev = sum(bool(p.get("dev")) for p in packages.values())
    print(f"      Entries: {len(packages)-1-dev} production, {dev} development")
    if licences:
        print("      Licences to review: " + ", ".join(sorted(licences)))
    top = npm_exclusive(packages).most_common(5)
    print("      Exclusive entries: " + ", ".join(f"{n} {v}" for n, v in top))


def report_inventory(file, new, old, compare):
    changes = f" ({len(new) - len(old):+d})" if compare else ""
    counts = Counter(n for n, _ in new)
    duplicates = sorted(n for n, count in counts.items() if count > 1)
    print(f"    {file}   {len(new)} versions{changes}, {len(duplicates)} multi-version names")
    if duplicates:
        print("      " + ", ".join(duplicates))
    if compare:
        for name, version in sorted(new.keys() - old.keys()):
            print(f"      + {name} {version} {new[name, version]}")
        for key in sorted(new.keys() & old.keys()):
            if new[key] != old[key]:
                print(f"      Licence change: {key[0]} {key[1]} {old[key]} -> {new[key]}")
    if file.endswith(NPM_LOCK) and new:
        npm_footprint(file, set(new.values()) - set(old.values()))


def footprint():
    for file in sorted(files()):
        report_inventory(file, inventory(file, Path(file).read_text()), {}, False)


def unused_rust():
    result = subprocess.run(["cargo-machete", "--with-metadata", "--json"], check=False, capture_output=True, text=True,
                            env=public_env())
    # A skipped manifest is reported only on stderr, even when the exit code is zero.
    if "error when handling" in result.stderr:
        raise RuntimeError(result.stderr.strip())
    if result.returncode not in (0, 1):
        result.check_returncode()
    data = json.loads(result.stdout)
    if result.returncode == 0 and data == {}:
        return
    for crate in data["crates"]:
        for name in crate["unused"]:
            yield f'{crate["package_name"]} may not use {name}'


def unused_js(directory):
    cmd = [TOOLS / "node_modules/.bin/knip", "--include", "dependencies,devDependencies",
           "--no-exit-code", "--reporter", "json"]
    findings = json.loads(subprocess.check_output(cmd, cwd=directory, env=public_env()))
    for item in findings["issues"]:
        for dep in item["dependencies"] + item["devDependencies"]:
            yield f'{directory} may not use {dep["name"]}'


def inactive_plugins(directory):
    plugins = subprocess.check_output(["node", TOOLS / "unused.mjs"], cwd=directory, env=public_env())
    for plugin in json.loads(plugins):
        yield f"{directory} enables no rules for ESLint plugin {plugin}"


def unused():
    yield from unused_rust()
    for directory in APPS:
        yield from unused_js(directory)
        yield from inactive_plugins(directory)
