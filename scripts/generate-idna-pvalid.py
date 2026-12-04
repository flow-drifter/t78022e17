#!/usr/bin/env python3
"""Rebuild strict hostname tables from the pinned Unicode Idna2008.txt file."""

import hashlib
from pathlib import Path
import sys

URL = "https://www.unicode.org/Public/17.0.0/idna/Idna2008.txt"
SHA256 = "e4a7526a8a37539c0defa4da25f5dbf77d0212a14d4762d455cadea608a8921c"
OUTPUT = Path(__file__).resolve().parents[1] / "crates/picket-rules/src/hostname/pvalid.rs"


def main():
    if len(sys.argv) != 1 or sys.stdin.isatty():
        sys.exit(f"Usage: {Path(__file__).name} < FILE (download {URL})")
    data = sys.stdin.buffer.read()
    if hashlib.sha256(data).hexdigest() != SHA256:
        sys.exit("Expected the Unicode 17.0.0 Idna2008.txt release")
    ranges = []
    for line in data.decode("utf-8").splitlines():
        record = line.partition("#")[0].strip()
        if record:
            span, category = map(str.strip, record.split(";"))
            if category == "PVALID":
                ends = span.split("..")
                ranges.append(f"(0x{int(ends[0], 16):X}, 0x{int(ends[-1], 16):X}),")
    rows = ["    " + " ".join(ranges[i:i + 4]) for i in range(0, len(ranges), 4)]
    OUTPUT.write_text("\n".join([
        f"// RFC 5892 PVALID ranges from {URL}",
        "// Copyright 2025 Unicode, Inc. Licensed under Unicode-3.0 (see LICENSE-UNICODE).",
        "#[rustfmt::skip]",
        "pub(super) const RANGES: &[(u32, u32)] = &[",
        *rows,
        "];",
        "",
    ]), encoding="utf-8")


if __name__ == "__main__":
    main()
