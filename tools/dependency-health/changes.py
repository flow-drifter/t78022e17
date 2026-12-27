"""Compare a PR merge or main push with its actual base. A failed probe never clears a finding."""
import json
import os
import re
import subprocess
import sys
import time
import tomllib
import traceback
from collections import Counter
from contextlib import chdir, contextmanager
from functools import cache
from pathlib import Path

import report
import upstream


class Result:
    def __init__(self):
        self.blocks = set()
        self.warnings = set()
        self.notes = set()
        self.errors = set()

    def block(self, finding):
        if not self.blocks:
            output("blocked", "yes")  # Keep a confirmed result if another probe stops the scan.
        self.blocks.add(finding)

    @contextmanager
    def probe(self, label):
        # Each tool and upstream can fail independently. Keep all earlier decisions.
        try:
            yield
        except Exception as exc:  # noqa: BLE001 (recorded below; the other probes still run)
            self.errors.add(f"{label} ({type(exc).__name__})")
            traceback.print_exc()

    def finish(self):
        lines = []
        for prefix, entries in [("Block", self.blocks), ("Incomplete", self.errors),
                                ("Warn", self.warnings), ("Info", self.notes)]:
            lines.extend(f"{prefix}: {' '.join(s.split())}" for s in sorted(entries))
        print("\n### Dependency changes\n")
        for line in lines:
            print("    " + line)
        if not lines:
            print("No new findings.")
        status = "error" if self.errors else "complete"
        if not self.blocks:
            output("blocked", "no")
        output("warning", "yes" if self.warnings else "no")
        output("details", json.dumps([line[:220] for line in lines[:40]], ensure_ascii=True))
        output("status", status)


def output(key, value):
    if os.getenv("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as stream:
            print(f"{key}={value}", file=stream)


def git(*args):
    return subprocess.check_output(["git", *args], text=True, env=report.public_env())


def base_revision():
    if os.getenv("GITHUB_EVENT_NAME") == "push":
        before = os.environ["BEFORE"]
        if not re.fullmatch("[0-9a-f]{40}", before):
            raise ValueError("Invalid push base")
        return before
    return "HEAD^1" if os.getenv("GITHUB_EVENT_NAME") == "pull_request" else "origin/main"


def usage_scope(paths):
    scopes = set()
    for path in paths:
        if path.endswith((".rs", "Cargo.toml", report.CARGO_LOCK)):
            scopes.add("rust")
        for root in report.APPS:
            if path.startswith(root + "/") and path.endswith((".json", ".js", ".mjs", ".ts", ".tsx", ".css")):
                scopes.add(root)
        if path.startswith("tools/dependency-health/"):
            return ["rust", *report.APPS]
    return sorted(scopes)


def direct(file, data):
    """Keep the declaring crate or module so moving an existing transitive is visible."""
    if file.endswith(report.CARGO_LOCK):
        packages = tomllib.loads(data)["package"]
        return dict.fromkeys(upstream.rust_declarations(packages), "")
    if file.endswith("go.mod"):
        return {(file, name, version, ""): "" for name, version in report.go_requirements(data, direct_only=True)}
    packages = json.loads(data)["packages"]
    result = {}
    for alias in report.npm_roots(packages):
        entry = packages["node_modules/" + alias]
        result[file, entry.get("name", alias), entry["version"], ""] = entry.get("license", "unknown")
    return result


def duplicates(packages):
    return {name for name, n in Counter(name for name, _ in packages).items() if n > 1}


def compare_lock(result, file, data, previous):
    new = report.inventory(file, data) if data else {}
    old = report.inventory(file, previous) if previous else {}
    report.report_inventory(file, new, old, True)
    current = direct(file, data) if data else {}
    prior = direct(file, previous) if previous else {}
    prior_names = {(owner, name, source) for owner, name, _, source in prior}
    growth = len(new) - len(old)
    added = new.keys() - old.keys()
    indirect = added - {(name, version) for _, name, version, _ in current}
    result.notes.add(f"{file}: {growth:+d} locked versions, {len(added)} additions ({len(indirect)} transitive)")
    if growth >= 10:
        result.warnings.add(f"{file}: dependency tree grew by {growth} versions")
    for name in duplicates(new) - duplicates(old):
        result.warnings.add(f"{file}: multiple versions of {name}")
    kind = {report.CARGO_LOCK: "Cargo", "go.mod": "Go", report.NPM_LOCK: "npm"}[Path(file).name]
    for key in sorted(current.keys() - prior.keys()):
        owner, name, version, source = key
        if (owner, name, source) in prior_names:
            result.notes.add(f"{owner}: updated {name} to {version}")
            if kind == "Cargo" and source == upstream.CRATES_IO:
                yield kind, name, version, current[key], source, True
        else:
            yield kind, name, version, current[key], source, False


@cache
def cargo_crate(name):
    time.sleep(1)
    return upstream.fetch(f"https://crates.io/api/v1/crates/{name}")


def check_cargo_owners(result, label, name, crate):
    if crate.get("trustpub_only"):
        result.notes.add(f"{label}: crates.io trusted publishing only")
    time.sleep(1)
    owners = upstream.fetch(f"https://crates.io/api/v1/crates/{name}/owners").get("users", [])
    if not owners:
        result.warnings.add(f"{label}: no crates.io owners listed")
        return
    for owner in owners:
        if owner.get("kind") != "user":
            continue
        login = owner.get("login", "")
        if not login:
            continue
        check = subprocess.run(["gh", "api", f"users/{login}"], check=False, capture_output=True, text=True)
        if check.returncode:
            if "HTTP 404" in check.stderr:
                result.warnings.add(f"{label}: crates.io owner '{login}' missing on GitHub")
            else:
                check.check_returncode()


def registry(result, kind, name, version, source):
    label = f"{kind} {name} {version}"
    if kind == "npm":
        _, package = upstream.npm_info((name, version))
        if package.get("deprecated"):
            result.block(f"{label}: deprecated")
        with result.probe(f"{name} latest"):
            latest = upstream.npm_info((name, "latest"))[1]["version"]
            result.notes.add(f"{label}: latest {latest}")
        repo = package.get("repository")
        return repo.get("url") if isinstance(repo, dict) else repo
    if kind == "Cargo":
        if source != upstream.CRATES_IO:
            return upstream.cargo_repository(source)
        data = cargo_crate(name)
        crate = data["crate"]
        with result.probe(f"{label} release"):
            release = next(v for v in data["versions"] if v["num"] == version)
            if release["yanked"]:
                result.warnings.add(f"{label}: yanked")
            result.notes.add(f"{label}: latest {crate['max_stable_version']}, licence {release.get('license') or 'unknown'}")
        with result.probe(f"{label} owners"):
            check_cargo_owners(result, label, name, crate)
        return crate.get("repository")
    with result.probe(f"{label} module"):
        proxy = upstream.go_proxy(name)
        latest = upstream.fetch(proxy + "/@latest")["Version"]
        result.notes.add(f"{label}: latest {latest}, verify licence manually")
        manifest = upstream.download(f"{proxy}/@v/{latest}.mod").decode()
        if re.search(r"^// Deprecated:.*\n(?://.*\n)*module\s", manifest, re.MULTILINE):
            result.block(f"{label}: deprecated")
    return upstream.go_repository(name)


def check_cargo_upgrade(result, name, version):
    label = f"Cargo {name} {version}"
    with result.probe(f"{label} upgrade"):
        data = cargo_crate(name)
        release = next((v for v in data.get("versions", []) if v["num"] == version), None)
        if release is None:
            raise LookupError(f"version {version} not found in crates.io metadata for {name}")
        if release.get("yanked"):
            result.warnings.add(f"{label}: yanked")


@cache
def project(repo):
    return upstream.github("repos/" + repo)


def inspect_dependency(result, kind, name, version, licence, source="", is_upgrade=False):
    if is_upgrade:
        if kind == "Cargo" and source == upstream.CRATES_IO:
            check_cargo_upgrade(result, name, version)
        return
    label = f"{kind} {name} {version}"
    if licence:
        result.notes.add(f"{label}: licence {licence}")
    with result.probe(label):
        url = registry(result, kind, name, version, source)
        repo = upstream.github_repo(url)
        if not repo:
            if not upstream.accepted("unmapped", url):
                result.warnings.add(f"{label}: verify maintenance manually")
            return
        info = project(repo)
        if info["archived"]:
            result.block(f"{label}: archived {repo}")
            return
        stars = info["stargazers_count"]
        result.notes.add(f"{label}: {repo}, {stars} stars, last push {info['pushed_at'][:10]}")
        if stars < 100 and not upstream.accepted("low-stars", repo):
            result.warnings.add(f"{label}: review adoption ({stars} repository stars)")
        status = upstream.project_status(repo, info)
        if status:
            result.warnings.add(f"{label}: {status}")


def metadata(result):
    # Use one immutable baseline for both the lockfile diff and the usage checkout.
    base = git("rev-parse", "--verify", base_revision()).strip()
    output("base", base)
    paths = git("diff", "--name-only", "--no-renames", "-z", base, "HEAD").split("\0")
    output("scope", ",".join(usage_scope(paths)) or "none")
    if any(path.endswith((".yml", ".yaml", ".node-version", "rust-toolchain.toml", "Dockerfile",
                          "package.json", "package-lock.json", "Cargo.lock",
                          "install-ci-tool.sh", "ci-versions.env")) for path in paths):
        with result.probe("tool pins"):
            result.warnings.update(report.inconsistent(report.pins()))
    previous = report.files(base)
    current = report.files()
    additions = set()
    for file in sorted((current | previous).intersection(paths)):
        with result.probe(file):
            old = git("show", f"{base}:{file}") if file in previous else None
            new = Path(file).read_text() if file in current else None
            additions.update(compare_lock(result, file, new, old))
    for dependency in sorted(additions):
        inspect_dependency(result, *dependency)


def run_tool(tool, directory, root):
    with chdir(root):
        return set(tool() if directory == "rust" else tool(directory))


def npm_install(root):
    # Up to four installs of a few seconds share the job's 10 minutes with the other checks.
    subprocess.run(["npm", "ci", "--prefix", root, "--ignore-scripts", "--prefer-offline",
                    "--no-audit", "--no-fund"], check=True, env=report.public_env(), timeout=60)


def compare_usage(result, scope, baseline):
    for directory in scope:
        tools = [report.unused_rust] if directory == "rust" else [report.unused_js, report.inactive_plugins]
        if directory != "rust":
            try:
                npm_install(baseline / directory)
                npm_install(Path(directory))
            except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
                result.errors.add(f"{directory} install")
                continue
        for tool in tools:
            with result.probe(f"{directory} {tool.__name__}"):
                before = run_tool(tool, directory, baseline)
                after = run_tool(tool, directory, Path.cwd())
                classify(result, tool, directory, after - before)


def classify(result, tool, directory, findings):
    for finding in findings:
        if tool is report.inactive_plugins or unreferenced(finding, directory):
            result.block(finding)
        else:
            result.warnings.add(finding)


def unreferenced(finding, directory):
    owner, name = finding.split(" may not use ")
    if directory == "rust":
        root = next(Path(file).parent for file in git("ls-files", "*Cargo.toml").splitlines()
                    if report.toml(file).get("package", {}).get("name") == owner)
        name = name.replace("-", "_")
    else:
        root = Path(directory)
        if name in json.dumps(report.read_json(root / "package.json").get("scripts", {})):
            return False
    # Require both an unused declaration reported by the tool and no tracked reference.
    code = subprocess.run(["git", "grep", "-q", "-F", "-e", name, "--", ".",
                           ":!package.json", ":!package-lock.json", ":!Cargo.toml", ":!Cargo.lock"],
                          cwd=root, check=False, env=report.public_env())
    if code.returncode not in (0, 1):
        code.check_returncode()
    return code.returncode == 1


def main():
    result = Result()
    with result.probe("analysis"):
        if sys.argv[1] == "metadata":
            metadata(result)
        else:
            scope = os.environ["SCOPE"].split(",")
            if any(s not in ("rust", *report.APPS) for s in scope):
                raise ValueError("Unknown inventory scope")
            compare_usage(result, scope, Path("../base").resolve())
    result.finish()


if __name__ == "__main__":
    main()
