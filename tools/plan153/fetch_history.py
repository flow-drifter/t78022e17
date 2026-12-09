"""Fetch and SHA256-verify every revision a pinned feed-history manifest lists.

Usage: fetch_history.py <manifest.json> <out_dir>

Each file lands under its manifest name only once its digest checks out.
"""

import concurrent.futures
import hashlib
import json
import os
import sys
import urllib.request


def main() -> None:
    manifest_path, outdir = sys.argv[1], sys.argv[2]
    with open(manifest_path) as f:
        manifest = json.load(f)
    os.makedirs(outdir, exist_ok=True)

    def get(row):
        name = row["file"]
        # A manifest names plain files in out_dir, nothing else.
        if os.path.basename(name) != name or name.startswith("."):
            raise ValueError(f"bad file name in manifest: {name!r}")
        dst = os.path.join(outdir, name)
        if os.path.exists(dst):
            with open(dst, "rb") as f:
                data = f.read()
        else:
            url = f"https://raw.githubusercontent.com/{manifest['repo']}/{row['sha']}/{manifest['path']}"
            data = urllib.request.urlopen(url, timeout=60).read()
        got = hashlib.sha256(data).hexdigest()
        assert got == row["sha256"], f"{row['file']}: expected {row['sha256']} got {got}"
        if not os.path.exists(dst):
            # Written whole and verified, then renamed into place.
            tmp = dst + ".part"
            try:
                with open(tmp, "wb") as f:
                    f.write(data)
                os.replace(tmp, dst)
            except BaseException:
                if os.path.exists(tmp):
                    os.remove(tmp)
                raise

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        list(ex.map(get, manifest["commits"]))
    print(f"Verified {len(manifest['commits'])} revisions of {manifest['path']} in {outdir}")


if __name__ == "__main__":
    main()
