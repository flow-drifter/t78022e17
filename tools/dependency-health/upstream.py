"""Fixed registry endpoints for scheduled checks. Only gh gets GitHub credentials."""

import json
import re
import subprocess
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

from report import (
    CARGO_LOCK,
    GO,
    NODE_ROOTS,
    NPM_LOCK,
    TOOLS,
    files,
    go_requirements,
    npm_roots,
    public_env,
    read_json,
    toml,
)

# Routine releases wait as long as Dependabot's cooldown in .github/dependabot.yml.
MINIMUM_AGE = timedelta(days=3)
# Renovate proposes most tools' releases within 10 days (a 3-day wait and weekly runs). One still
# pending after this was missed or not merged.
RENOVATE_AGE = timedelta(days=14)
# Suricata and those of the libraries built into it that have releases on GitHub
# (packaging/suricata/sources.txt).
SURICATA = {"suricata": "OISF/suricata", "pcre2": "PCRE2Project/pcre2", "jansson": "akheron/jansson",
            "yaml": "yaml/libyaml", "zlib": "madler/zlib"}
ACCEPTED = toml(TOOLS / "accepted.toml")
STABLE = re.compile(r"v?\d+(?:\.\d+)+(?:\+.*)?")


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


def accepted(risk, name):
    return isinstance(name, str) and bool(name.strip()) and name in ACCEPTED[risk]


def version(value):
    # A pre-release sorts before its final release. Pre-releases of the same version compare equal.
    numbers = re.match(r"v?(\d+(?:\.\d+)*)", value)[1].split(".")
    return tuple(map(int, numbers)), "-" not in value.partition("+")[0]


def aged(published, age=MINIMUM_AGE):
    # Some sources give only the day, so count whole days after it.
    return date.fromisoformat(published[:10]) < datetime.now(UTC).date() - age


def newest_aged(pin, versions, published, age=MINIMUM_AGE):
    """The newest stable version above the pin that is old enough. `published` looks up a version's date."""
    updates = [v for v in versions if STABLE.fullmatch(v) and version(v) > version(pin)]
    return next((v for v in sorted(updates, key=version, reverse=True) if aged(published(v), age)), None)


def node_status(pin, releases):
    major = pin.split(".")[0]
    stable = [r for r in releases if re.fullmatch(rf"v{major}\.\d+\.\d+", r["version"])]
    if not stable:
        raise ValueError(f"No release data for Node {major}")
    # Security releases don't wait.
    updates = [r for r in stable if version(r["version"]) > version(pin) and (r["security"] or aged(r["date"]))]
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
    for ecosystem in ("cargo", "npm_and_yarn", "github_actions", "go_modules", "docker", "docker_compose", "uv"):
        run = latest.get(ecosystem)
        if not run or date.fromisoformat(run["created_at"][:10]) < today - timedelta(days=8):
            yield f"Dependabot {ecosystem} has no recent completed group run"
        elif run["conclusion"] != "success":
            yield f'Dependabot {ecosystem} {run["conclusion"]}: {run["html_url"]}'


def github_update(tool, pin, repo, age=MINIMUM_AGE):
    def number(release):
        return release["tag_name"].removeprefix(tool + "-").removeprefix("v")

    latest = number(github(f"repos/{repo}/releases/latest"))
    if not STABLE.fullmatch(latest):
        raise ValueError(f"Unexpected {tool} release: {latest}")
    if version(latest) <= version(pin):
        return None
    published = {number(r): r["published_at"] for r in github(f"repos/{repo}/releases?per_page=100")
                 if not r["draft"] and not r["prerelease"]}
    return newest_aged(pin, published, published.__getitem__, age)


def crate_update(pin, data, age=MINIMUM_AGE):
    published = {v["num"]: v["created_at"] for v in data["versions"] if not v["yanked"]}
    return newest_aged(pin, published, published.__getitem__, age)


def go_toolchain_date(release):
    # The download index has no dates.
    return fetch(f"https://proxy.golang.org/golang.org/toolchain/@v/v0.0.1-go{release}.linux-amd64.info")["Time"]


def daily(pins):
    yield from node_status(pins["Node"], fetch("https://nodejs.org/dist/index.json"))
    go = [r["version"].removeprefix("go") for r in fetch("https://go.dev/dl/?mode=json&include=all") if r["stable"]]
    zig = fetch("https://ziglang.org/download/index.json")
    updates = {"Go": newest_aged(pins["Go"], go, go_toolchain_date),
               "Zig": newest_aged(pins["Zig"], zig, lambda v: zig[v]["date"], RENOVATE_AGE),
               "Rust": github_update("Rust", pins["Rust"], "rust-lang/rust")}
    installer = Path("scripts/install-ci-tool.sh").read_text()
    for tool, repo in re.findall(r'^ {4}([\w-]+):Linux-x86_64\).*?url="https://github.com/([^/]+/[^/]+)/',
                                 installer, re.MULTILINE | re.DOTALL):
        # Renovate leaves cargo-deny out (.github/renovate.json5).
        age = MINIMUM_AGE if tool == "cargo-deny" else RENOVATE_AGE
        updates[tool] = github_update(tool, pins[tool], repo, age)
    for library, repo in SURICATA.items():
        # Suricata's releases mostly fix vulnerabilities, whose details follow two weeks later.
        age = timedelta(0) if library == "suricata" else MINIMUM_AGE
        updates[library] = github_update(library, pins[library], repo, age)
    updates["cargo-deb"] = crate_update(pins["cargo-deb"], fetch("https://crates.io/api/v1/crates/cargo-deb"),
                                        RENOVATE_AGE)
    for tool, update in updates.items():
        if update:
            yield f"{tool} update: {pins[tool]} -> {update}"
    api = "repos/{owner}/{repo}/actions/workflows"
    workflows = github(api + "?per_page=100")["workflows"]
    workflow = next(w for w in workflows if w["path"] == "dynamic/dependabot/dependabot-updates")
    runs = github(f'{api}/{workflow["id"]}/runs?per_page=100')["workflow_runs"]
    yield from dependabot(runs, date.today())


def npm_url(name):
    return "https://registry.npmjs.org/" + urllib.parse.quote(name, safe="@")


def npm_info(pair):
    name, locked = pair
    return pair, fetch(npm_url(name) + "/" + urllib.parse.quote(locked, safe=""))


def npm_update(name, pin, latest):
    if pin == latest:
        return None
    package = fetch(npm_url(name))  # Only the full document, up to 16 MB, has dates.
    # A version above the latest tag belongs to another channel.
    versions = [v for v, info in package["versions"].items()
                if not info.get("deprecated") and version(v) <= version(latest)]
    return newest_aged(pin, versions, package["time"].__getitem__)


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
            if pkg.get("deprecated") and not accepted("deprecated", f"{name} {locked}"):
                yield f"npm deprecated: {name} {locked}"
            if (name, locked) in direct:
                repo = pkg.get("repository", {})
                repos[name] = repo.get("url") if isinstance(repo, dict) else repo
        updates = pool.map(npm_info, [(n, "latest") for n in sorted(repos)])
        latest = {n: pkg["version"] for (n, _), pkg in updates}
    for name, locked in sorted(direct):
        if update := npm_update(name, locked, latest[name]):
            yield f"npm {name} update: {locked} -> {update}"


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


def crate_last_release_date(data):
    dates = [v["created_at"][:10] for v in data.get("versions", []) if not v.get("yanked") and v.get("created_at")]
    return max(dates) if dates else None


def _check_rust_crate(name, locked, data, stale_cutoff):
    if any(v["num"] == locked and v.get("yanked") for v in data.get("versions", [])):
        yield f"Cargo {name} {locked}: yanked"
    last_release = crate_last_release_date(data)
    if last_release and date.fromisoformat(last_release) < stale_cutoff and not accepted("stale-release", name):
        yield f"Cargo {name}: no release in 2 years (last {last_release})"
    if update := crate_update(locked, data):
        yield f"Cargo {name} update: {locked} -> {update}"


def rust_packages(repos, direct_crates=None):
    direct = set()
    for path in files():
        if path.endswith(CARGO_LOCK):
            direct.update((name, version, source) for _, name, version, source in rust_declarations(toml(path)["package"]))
    crates = {}
    stale_cutoff = date.today() - timedelta(days=730)
    for name, locked, source in sorted(direct):
        if source != CRATES_IO:
            url = cargo_repository(source)
            repos[f"Cargo {name} {locked} ({github_repo(url) or 'non-default source'})"] = url
            continue
        if direct_crates is not None:
            direct_crates.add(name)
        if name not in crates:
            time.sleep(1)  # crates.io API policy, one request per second
            crates[name] = fetch(f"https://crates.io/api/v1/crates/{name}")
        data = crates[name]
        repos[name] = data["crate"]["repository"]
        yield from _check_rust_crate(name, locked, data, stale_cutoff)


def go_repository(name):
    if name.startswith("github.com/"):
        return name
    if name.startswith("golang.org/x/"):
        return "github.com/golang/" + name.split("/")[-1]
    return None


def go_proxy(name):
    path = re.sub("[A-Z]", lambda m: "!" + m[0].lower(), name)
    return f"https://proxy.golang.org/{path}"


def go_update(name, pin):
    proxy = go_proxy(name)
    latest = fetch(f"{proxy}/@latest")
    # A pinned commit can be ahead of the latest tag. Commits of an untagged module all compare equal.
    if latest["Version"] == pin or version(latest["Version"]) < version(pin):
        return None
    if aged(latest["Time"]):
        return latest["Version"]
    # A module without tags lists no versions, so its latest commit has to age.
    versions = download(f"{proxy}/@v/list").decode().split()
    return newest_aged(pin, versions, lambda v: fetch(f"{proxy}/@v/{v}.info")["Time"])


def go_packages(repos):
    for name, pin in go_requirements(GO.read_text()):
        repos[name] = go_repository(name)
        if update := go_update(name, pin):
            yield f"Go {name} update: {pin} -> {update}"


NOTICE = re.compile(r"maintenance[ -]mode|(?:project|repo(?:sitory)?|package|library|crate) "
                    r"(?:is )?no longer (?:actively )?(?:maintained|supported|receiving updates)"
                    r"|will not receive (?:any )?(?:further )?updates|this (?:project|repository) is deprecated",
                    re.IGNORECASE)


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
        return None if accepted("archived", repo) else f"Archived: {repo}"
    readme = subprocess.run(["gh", "api", f"repos/{repo}/readme", "-H", "Accept: application/vnd.github.raw+json"],
                            check=False, capture_output=True, text=True)
    if readme.returncode and "HTTP 404" in readme.stderr:
        return f"No README to check: {repo}"
    readme.check_returncode()
    if NOTICE.search(" ".join(readme.stdout.split())) and not accepted("maintenance-notice", repo):
        return f"Check maintenance notice: https://github.com/{repo}#readme"
    quiet = date.fromisoformat(info["pushed_at"][:10]) < date.today() - timedelta(days=365)
    if quiet and not accepted("quiet", repo):
        return f"No push in a year: {repo}"
    return None


def _accepted_risk_used(risk, entry, npm_keys, unmapped_urls, direct_crates, projects):
    if risk == "deprecated":
        return entry in npm_keys
    if risk == "unmapped":
        return entry in unmapped_urls
    if risk == "stale-release":
        return entry in direct_crates
    if risk in {"low-stars", "quiet", "archived", "maintenance-notice"}:
        return entry in projects
    return True


def _recheck_accepted(projects, unmapped_urls, direct_crates):
    _, all_npm = npm_versions()
    npm_keys = {f"{name} {ver}" for name, ver in all_npm}
    for risk, entries in ACCEPTED.items():
        for entry in sorted(entries):
            prefix = "Recheck" if _accepted_risk_used(risk, entry, npm_keys, unmapped_urls, direct_crates, projects) else "Unused"
            yield f"{prefix} accepted risk ({risk}): {entry}"


def weekly():
    repos = {}
    direct_crates = set()
    yield from npm_packages(repos)
    yield from rust_packages(repos, direct_crates)
    yield from go_packages(repos)
    projects = set()
    unmapped_urls = set()
    for name, url in repos.items():
        repo = github_repo(url)
        if repo:
            projects.add(repo)
            continue
        if url:
            unmapped_urls.add(url)
        if not accepted("unmapped", url):
            yield f"Check upstream manually (no GitHub mapping): {name}"
    with ThreadPoolExecutor(max_workers=3) as pool:
        yield from filter(None, pool.map(project_status, sorted(projects)))
    yield from _recheck_accepted(projects, unmapped_urls, direct_crates)
    for name in re.findall(r"dependency-name: (\S+)", Path(".github/dependabot.yml").read_text()):
        yield f"Recheck Dependabot hold: {name}"
    for entry in toml("osv-scanner.toml").get("IgnoredVulns", []):
        yield f'Recheck OSV exception: {entry["id"]}'
    deny = toml("deny.toml")
    for entry in deny["advisories"]["ignore"]:
        yield f"Recheck RustSec exception: {entry}"
    for skip in deny["bans"]["skip"]:
        yield f'Recheck duplicate exception: {skip["crate"]}'
