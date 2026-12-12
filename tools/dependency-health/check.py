"""Write a GitHub Actions summary. A failed check must not report zero findings."""
import argparse
import os

from report import footprint, inconsistent, pins, unused
from upstream import daily, weekly


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=["pr", "daily", "weekly"])
    args = parser.parse_args()
    versions = pins()
    findings = list(inconsistent(versions))
    if args.mode != "daily":
        print("### Dependency footprint\n")
        # Actions checks out a synthetic merge commit. Local checkouts use the remote base.
        base = "HEAD^1" if os.getenv("GITHUB_EVENT_NAME") == "pull_request" else "origin/main"
        footprint(base if args.mode == "pr" else None)
        findings.extend(unused())
    if args.mode == "daily":
        findings.extend(daily(versions))
    if args.mode == "weekly":
        findings.extend(weekly())
    print("\n### Review candidates\n")
    for finding in sorted(set(findings)):
        print("    " + " ".join(finding.split()))
    count = len(set(findings))
    print(f"\n{count} candidates. Confirm each before changing dependencies.")
    if os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a") as out:
            print(f"count={count}", file=out)
            if any("security release available" in finding for finding in findings):
                print("security=true", file=out)


if __name__ == "__main__":
    main()
