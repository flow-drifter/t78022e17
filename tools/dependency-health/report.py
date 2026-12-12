"""Read-only dependency inventory and checks. Run from the repository root."""

import json
import os
from pathlib import Path
import re
import subprocess
import tomllib
from collections import Counter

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


def pins():
    ci = Path(".github/workflows/ci.yml").read_text()
    versions = {
        "Node": Path(".node-version").read_text().strip(),
        "Rust": toml("rust-toolchain.toml")["toolchain"]["channel"],
        "Go": re.search(r"^go (\S+)", GO.read_text(), re.M)[1],
        "Zig": re.search(r"ZIG_VERSION: (\S+)", ci)[1],
        "cargo-deb": re.search(r"CARGO_DEB_VERSION: (\S+)", Path(".github/workflows/packages.yml").read_text())[1],
    }
    pins_file = Path("scripts/install-ci-tool.sh").read_text()
    versions.update(re.findall(r"^ {4}([\w-]+):Linux-x86_64\)\s+version=(\S+)", pins_file, re.M))
    return versions


def workflow_pins(versions):
    for path in Path(".github/workflows").glob("*.yml"):
        workflow = path.read_text()
        for setup in workflow.split("uses: actions/setup-node@")[1:]:
            step = setup.split("\n      - ", 1)[0]
            if not re.search(r"node-version-file: (?:head/)?\.node-version\s*$", step, re.M):
                yield f"{path} should use .node-version"
        for tool, value in re.findall(r"^ +([A-Z_]+)_VERSION: (\S+)", workflow, re.M):
            name = tool.lower().replace("_", "-")
            if name in versions and value != versions[name]:
                yield f"{path} and installer disagree on {name}"


def inconsistent(versions):
    yield from workflow_pins(versions)
    for directory in APPS:
        expected = ">=" + versions["Node"]
        manifest = read_json(f"{directory}/package.json")
        root = read_json(Path(directory) / NPM_LOCK)["packages"][""]
        for file, data in [("package.json", manifest), (NPM_LOCK, root)]:
            if data.get("engines", {}).get("node") != expected:
                yield f"{directory}/{file} should require Node {expected}"
    docker = Path("packaging/docker/provider-run/Dockerfile").read_text()
    images = re.findall(r"^FROM (?:\S+/)?rust:([^\s-]+)", docker, re.M)
    if images != [versions["Rust"]]:
        yield "Provider image and rust-toolchain.toml disagree"
    ci = Path(".github/workflows/ci.yml").read_text()
    playwright = read_json("browser-extension/package.json")["devDependencies"]["@playwright/test"]
    if f"mcr.microsoft.com/playwright:v{playwright}-" not in ci:
        yield "Playwright test and browser image versions disagree"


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
    result = subprocess.run(["cargo-machete", "--json"], capture_output=True, text=True, env=public_env())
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
