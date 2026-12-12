"""Fixed registry endpoints for scheduled checks. Only gh gets GitHub credentials."""

from concurrent.futures import ThreadPoolExecutor
from datetime import date, timedelta
import json
from pathlib import Path
import re
import subprocess
import time
import urllib.parse

from report import CARGO_LOCK, GO, NODE_ROOTS, NPM_LOCK, files, go_requirements, npm_roots, public_env, read_json, toml


def download(url):
    return subprocess.check_output(
        ["curl", "-fsSL", "--compressed", "--retry", "2", "--max-time", "30",
         "-A", "Picket-dependency-health/1.0", url],
        env=public_env(),
    )


def fetch(url):
    return json.loads(download(url))


def github(path):
    return json.loads(subprocess.check_output(["gh", "api", path]))


def version(value):
    return tuple(map(int, value.removeprefix("v").split(".")))


def node_status(pin, releases):
    major = version(pin)[0]
    stable = [r for r in releases if re.fullmatch(rf"v{major}\.\d+\.\d+", r["version"])]
    if not stable:
        raise ValueError(f"No release data for Node {major}")
    updates = [r for r in stable if version(r["version"]) > version(pin)]
    if updates:
        kind = "security release available" if any(r["security"] for r in updates) else "update"
        yield f'Node {kind} on pinned major: {pin} -> {updates[0]["version"]}'


def dependabot(runs, today):
    # A later targeted update for one package does not clear a broken scheduled group.
    latest = {}
    for run in runs:
        name = run["display_title"].split(" - Update #")[0]
        if " for " not in name and run["status"] == "completed":
            latest.setdefault(name.split(" ")[0], run)
    for ecosystem in ("cargo", "npm_and_yarn", "github_actions", "go_modules", "docker"):
        run = latest.get(ecosystem)
        if not run or date.fromisoformat(run["created_at"][:10]) < today - timedelta(days=8):
            yield f"Dependabot {ecosystem} has no recent completed group run"
        elif run["conclusion"] != "success":
            yield f'Dependabot {ecosystem} {run["conclusion"]}: {run["html_url"]}'


def daily(pins):
    yield from node_status(pins["Node"], fetch("https://nodejs.org/dist/index.json"))
    tools = {"Go": fetch("https://go.dev/dl/?mode=json")[0]["version"].removeprefix("go"),
             "Zig": next(k for k in fetch("https://ziglang.org/download/index.json") if k != "master")}
    tools["Rust"] = github("repos/rust-lang/rust/releases/latest")["tag_name"]
    installer = Path("scripts/install-ci-tool.sh").read_text()
    for tool, repo in re.findall(r'^ {4}([\w-]+):Linux-x86_64\).*?url="https://github.com/([^/]+/[^/]+)/',
                                 installer, re.M | re.S):
        tag = github(f"repos/{repo}/releases/latest")["tag_name"]
        tools[tool] = tag.removeprefix(tool + "-").removeprefix("v")
    tools["cargo-deb"] = fetch("https://crates.io/api/v1/crates/cargo-deb")["crate"]["max_stable_version"]
    for tool, latest in tools.items():
        if version(latest) > version(pins[tool]):
            yield f"{tool} update: {pins[tool]} -> {latest}"
    api = "repos/{owner}/{repo}/actions/workflows"
    workflows = github(api + "?per_page=100")["workflows"]
    workflow = next(w for w in workflows if w["path"] == "dynamic/dependabot/dependabot-updates")
    runs = github(f'{api}/{workflow["id"]}/runs?per_page=100')["workflow_runs"]
    yield from dependabot(runs, date.today())


def npm_info(pair):
    name, locked = pair
    url = "https://registry.npmjs.org/" + urllib.parse.quote(name, safe="@")
    return pair, fetch(url + "/" + urllib.parse.quote(locked, safe=""))


def npm_versions():
    direct, all_versions = set(), set()
    for root in NODE_ROOTS:
        packages = read_json(Path(root) / NPM_LOCK)["packages"]
        names = npm_roots(packages)
        for path, p in packages.items():
            if path:
                pair = (p.get("name", path.split("node_modules/")[-1]), p["version"])
                all_versions.add(pair)
                if path.removeprefix("node_modules/") in names:
                    direct.add(pair)
    return direct, all_versions


def npm_packages(repos):
    direct, all_versions = npm_versions()
    with ThreadPoolExecutor(max_workers=5) as pool:
        for (name, locked), pkg in pool.map(npm_info, sorted(all_versions)):
            if pkg.get("deprecated"):
                yield f"npm deprecated: {name} {locked}"
            if (name, locked) in direct:
                repo = pkg.get("repository", {})
                repos[name] = repo.get("url") if isinstance(repo, dict) else repo
        updates = pool.map(npm_info, [(n, "latest") for n in sorted(repos)])
        latest = {n: pkg["version"] for (n, _), pkg in updates}
    for name, locked in sorted(direct):
        if locked != latest[name]:
            yield f"npm {name} {locked}, latest {latest[name]}"


CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index"


def cargo_index(packages):
    # Cargo adds version and then source only when needed to distinguish packages.
    index = {}
    for package in packages:
        name, version = package["name"], package["version"]
        source = package.get("source", "").partition("#")[0]
        for ref in (name, f"{name} {version}", f"{name} {version} ({source})"):
            # A local package never gets a source suffix, even alongside a fork.
            if not source or ref not in index:
                index[ref] = (name, version, source)
    return index


def rust_declarations(packages):
    index = cargo_index(packages)
    for pkg in packages:
        if "source" in pkg:
            continue
        for dep in pkg.get("dependencies", []):
            name, version, source = index[dep]
            if source:
                yield pkg["name"], name, version, source


def cargo_repository(source):
    # A custom registry URL describes the registry, not the package repository.
    return source.removeprefix("git+") if source.startswith("git+") else None


def rust_packages(repos):
    direct = set()
    for path in files():
        if path.endswith(CARGO_LOCK):
            direct.update((name, version, source) for _, name, version, source in rust_declarations(toml(path)["package"]))
    crates = {}
    for name, locked, source in sorted(direct):
        if source != CRATES_IO:
            url = cargo_repository(source)
            repos[f"Cargo {name} {locked} ({github_repo(url) or 'non-default source'})"] = url
            continue
        if name not in crates:
            time.sleep(1)  # crates.io API policy, one request per second
            crates[name] = fetch(f"https://crates.io/api/v1/crates/{name}")["crate"]
        crate = crates[name]
        repos[name] = crate["repository"]
        if locked != crate["max_stable_version"]:
            yield f'Cargo {name} {locked}, latest {crate["max_stable_version"]}'


def go_repository(name):
    if name.startswith("github.com/"):
        return name
    if name.startswith("golang.org/x/"):
        return "github.com/golang/" + name.split("/")[-1]
    return None


def go_proxy(name):
    path = re.sub("[A-Z]", lambda m: "!" + m[0].lower(), name)
    return f"https://proxy.golang.org/{path}"


def go_packages(repos):
    for name, pin in go_requirements(GO.read_text()):
        repos[name] = go_repository(name)
        latest = fetch(f"{go_proxy(name)}/@latest")["Version"]
        if pin != latest:
            yield f"Go {name} {pin}, latest {latest}"


NOTICE = re.compile(r"maintenance[ -]mode|(?:project|repo(?:sitory)?|package|library|crate) "
                    r"(?:is )?no longer (?:actively )?(?:maintained|supported|receiving updates)"
                    r"|will not receive (?:any )?(?:further )?updates|this (?:project|repository) is deprecated", re.I)


def github_repo(url):
    if not url:
        return None
    # Go module names and Git's scp-like syntax have no URL scheme.
    if url.startswith("github.com/"):
        url = "https://" + url
    elif url.startswith("git@github.com:"):
        url = "ssh://git@github.com/" + url.removeprefix("git@github.com:")
    try:
        parsed = urllib.parse.urlsplit(url.removeprefix("git+"))
    except ValueError:
        return None
    if parsed.hostname != "github.com" or parsed.scheme not in {"https", "http", "ssh", "git"}:
        return None
    match = re.match(r"/([\w.-]+/[\w.-]+)(?:/|$)", parsed.path)
    return match[1].removesuffix(".git") if match else None


def project_status(repo, info=None):
    if info is None:
        info = github("repos/" + repo)
    if info["archived"]:
        return f"Archived: {repo}"
    readme = subprocess.run(["gh", "api", f"repos/{repo}/readme", "-H", "Accept: application/vnd.github.raw+json"],
                            capture_output=True, text=True)
    if readme.returncode and "HTTP 404" in readme.stderr:
        return f"No README to check: {repo}"
    readme.check_returncode()
    if NOTICE.search(" ".join(readme.stdout.split())):
        return f"Check maintenance notice: https://github.com/{repo}#readme"
    if date.fromisoformat(info["pushed_at"][:10]) < date.today() - timedelta(days=365):
        return f"No push in a year: {repo}"
    return None


def weekly():
    repos = {}
    yield from npm_packages(repos)
    yield from rust_packages(repos)
    yield from go_packages(repos)
    projects = set()
    for name, url in repos.items():
        repo = github_repo(url)
        if repo:
            projects.add(repo)
        else:
            yield f"Check upstream manually (no GitHub mapping): {name}"
    with ThreadPoolExecutor(max_workers=3) as pool:
        yield from filter(None, pool.map(project_status, sorted(projects)))
    for name in re.findall(r"dependency-name: (\S+)", Path(".github/dependabot.yml").read_text()):
        yield f"Recheck Dependabot hold: {name}"
    for entry in toml("osv-scanner.toml").get("IgnoredVulns", []):
        yield f'Recheck OSV exception: {entry["id"]}'
    deny = toml("deny.toml")
    for entry in deny["advisories"]["ignore"]:
        yield f"Recheck RustSec exception: {entry}"
    for skip in deny["bans"]["skip"]:
        yield f'Recheck duplicate exception: {skip["crate"]}'
