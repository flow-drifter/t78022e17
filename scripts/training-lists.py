#!/usr/bin/env python3
"""Lists for a profile of picket-core (scripts/check-packages.sh, train_core): one of each format, in the
current directory, named after its format. They are the same every time.
"""

import json
import zlib
from pathlib import Path

WORDS = ("ads", "track", "cdn", "pixel", "metric", "shop", "news", "cloud", "game", "bank", "mail", "stat")
ENDS = ("com", "net", "org", "co.uk")


def names(count):
    for i in range(count):
        mixed = zlib.crc32(b"%d" % i)
        mixed, a = divmod(mixed, len(WORDS))
        mixed, b = divmod(mixed, len(WORDS))
        mixed, end = divmod(mixed, len(ENDS))
        yield f"{WORDS[a]}{i}.{WORDS[b]}-{mixed % 9999}.{ENDS[end]}"


def lists():
    yield "adblock", (f"||{n}^" + ("$important" if i % 9 == 0 else "") for i, n in enumerate(names(200_000)))
    yield "plain", names(200_000)
    yield "hosts", (f"0.0.0.0 {n}" for n in names(200_000))
    warninglist = {"name": "training", "type": "hostname", "version": 1, "list": list(names(150_000))}
    yield "misp-warninglist", [json.dumps(warninglist)]
    yield (
        "suricata",
        (
            f'alert dns $HOME_NET any -> any any (msg:"T{i}"; dns.query; content:"{n}"; nocase; endswith; '
            f"classtype:trojan-activity; sid:{i + 1}; rev:1;)"
            for i, n in enumerate(names(30_000))
        ),
    )


for form, lines in lists():
    Path(form).write_text("\n".join(lines) + "\n", encoding="utf-8")
