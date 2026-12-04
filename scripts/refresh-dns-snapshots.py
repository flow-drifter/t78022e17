#!/usr/bin/env python3
"""Refresh the bundled root and public suffix data during release preparation."""

from pathlib import Path
import re
from tempfile import TemporaryDirectory
from urllib.request import urlopen

DATA = Path(__file__).resolve().parents[1] / "apps/picket-core/data"
SOURCES = {
    "tlds-alpha-by-domain.txt": "https://data.iana.org/TLD/tlds-alpha-by-domain.txt",
    "public_suffix_list.dat": "https://publicsuffix.org/list/public_suffix_list.dat",
}


def validate(filename, text):
    lines = text.splitlines()
    if filename == "tlds-alpha-by-domain.txt":
        labels = lines[1:]
        if (not text.endswith("\n")
                or not lines or not re.fullmatch(r"# Version \d{10}, Last Updated .+ UTC", lines[0], re.ASCII)
                or len(labels) < 1000 or labels != sorted(set(labels))
                or not {"COM", "ORG", "ARPA", "ZW"}.issubset(labels)
                or not any(label.startswith("XN--") for label in labels)
                or not all(re.fullmatch(r"[A-Z0-9-]{1,63}", label) for label in labels)):
            raise ValueError("Incomplete IANA root data")
    elif (not lines
          or not any(line.startswith("// VERSION: ") for line in lines)
          or not {"// ===BEGIN ICANN DOMAINS===", "// ===END ICANN DOMAINS===",
                  "// ===BEGIN PRIVATE DOMAINS===", "// ===END PRIVATE DOMAINS===",
                  "com", "co.uk", "github.io"}.issubset(lines)
          or lines[-1] != "// ===END PRIVATE DOMAINS==="):
        raise ValueError("Incomplete public suffix data")


def main():
    with TemporaryDirectory(dir=DATA) as staging:
        for filename, url in SOURCES.items():
            with urlopen(url, timeout=30) as response:
                content_length = response.headers.get("Content-Length")
                payload = response.read(4 * 1024 * 1024 + 1)
            if len(payload) > 4 * 1024 * 1024:
                raise ValueError(f"Oversized snapshot from {url}")
            if content_length is not None and len(payload) != int(content_length):
                raise ValueError(
                    f"Incomplete snapshot from {url}: read {len(payload)} of {content_length} bytes"
                )
            validate(filename, payload.decode("utf-8"))
            (Path(staging) / filename).write_bytes(payload)
        for filename in SOURCES:
            (Path(staging) / filename).replace(DATA / filename)


if __name__ == "__main__":
    main()
