"""Write a GitHub Actions summary. A failed check must not report zero findings."""
import argparse
import os

from report import footprint, inconsistent, pins, unused
from upstream import daily, weekly


def collect(mode):
    if mode in ("pr", "inventory"):
        print("### Dependency footprint\n")
        # Actions checks out a synthetic merge commit. Local checkouts use the remote base.
        base = "HEAD^1" if os.getenv("GITHUB_EVENT_NAME") == "pull_request" else "origin/main"
        footprint(base if mode == "pr" else None)
        yield from unused()
    if mode == "inventory":
        return  # The weekly upstream job reports pin consistency.
    versions = pins()
    yield from inconsistent(versions)
    if mode == "daily":
        yield from daily(versions)
    elif mode == "weekly":
        yield from weekly()


def summary(findings, complete):
    print("\n### Review candidates\n" if complete else "\n### Incomplete scan — partial findings\n")
    for finding in sorted(findings):
        print("    " + " ".join(finding.split()))
    if complete:
        print(f"\n{len(findings)} candidates. Confirm each before changing dependencies.")
    if os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a") as out:
            if complete:
                print(f"count={len(findings)}", file=out)
            if any(finding.startswith("Node security release available") for finding in findings):
                print("security=true", file=out)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=["pr", "inventory", "daily", "weekly"])
    args = parser.parse_args()
    findings = set()
    complete = False
    try:
        findings.update(collect(args.mode))
        complete = True
    finally:
        # Keep earlier security alerts even when a later lookup fails the job.
        summary(findings, complete)


if __name__ == "__main__":
    main()
