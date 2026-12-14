#!/usr/bin/env python3
"""Prepare a local UniFi thumbnail catalogue. Requires Pillow. See docs/unifi-controller.md."""

import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import tempfile
import urllib.request

from PIL import Image

LIMIT = 256 * 1024
ORIGIN = "https://static.ui.com/fingerprint/0/"


def publish(path, data):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as draft:
        try:
            draft.write(data)
            draft.flush()
            os.replace(draft.name, path)
        finally:
            Path(draft.name).unlink(missing_ok=True)


def thumbnail(data):
    if len(data) > LIMIT:
        raise ValueError("image larger than 256 KiB")
    with Image.open(io.BytesIO(data), formats=("JPEG", "PNG")) as source:
        if max(source.size) > 1024 or getattr(source, "n_frames", 1) != 1:
            raise ValueError("expected a still image up to 1024 pixels per side")
        source.thumbnail((129, 129))
        clean = source.convert("RGBA")
        clean.info.clear()
        out = io.BytesIO()
        clean.save(out, format="PNG")
        return out.getvalue()


def download(name, limit):
    with urllib.request.urlopen(ORIGIN + name, timeout=10) as response:
        return response.read(limit + 1)


def fetch_fingerprints(store):
    # The request set comes from the public catalogue alone, independent of local inventory.
    raw = download("devicelist.json", 8 << 20)
    if len(raw) > 8 << 20:
        raise ValueError("oversized fingerprint catalogue")
    ids = json.loads(raw)["dev_ids"]
    if not isinstance(ids, dict) or len(ids) > 20000:
        raise ValueError("invalid fingerprint catalogue")
    skipped = 0
    for fid in ids:
        if re.fullmatch("[0-9]{1,10}", fid):
            try:
                store("fingerprint/" + fid, download(fid + "_129x129.png", LIMIT))
            except (ValueError, OSError, Image.DecompressionBombError):
                skipped += 1
    print(f"{skipped} public images unavailable or invalid")


def import_images(directory, store):
    for image in sorted(directory.rglob("*")):
        if image.is_symlink() or not image.is_file():
            continue
        key = image.relative_to(directory).as_posix()
        if re.fullmatch(r"(model/[\w.-]+|fingerprint/[0-9]+)\.(png|jpg|jpeg)", key):
            key = key.rsplit(".", 1)[0]
        elif not re.fullmatch(r"custom/[\w.-]+/[\w.-]+/[\w.-]{1,128}", key):
            continue
        with image.open("rb") as file:
            store(key, file.read(LIMIT + 1))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="Core's unifi-icons directory")
    parser.add_argument("--fingerprints", action="store_true", help="fetch the full public client catalogue")
    parser.add_argument("--import-dir", type=Path, help="local model, fingerprint and custom images")
    args = parser.parse_args()
    if not args.fingerprints and not args.import_dir:
        parser.error("choose --fingerprints or --import-dir")
    if args.import_dir and not args.import_dir.is_dir():
        parser.error("the import source must be a directory")
    args.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    path = args.directory / "index.json"
    index = json.loads(path.read_bytes()) if path.exists() else {}

    def store(key, data):
        png = thumbnail(data)
        digest = hashlib.sha256(png).hexdigest()
        publish(args.directory / (digest + ".png"), png)
        index[key] = digest

    if args.fingerprints:
        fetch_fingerprints(store)
    if args.import_dir:
        import_images(args.import_dir, store)
    data = json.dumps(index, sort_keys=True).encode()
    if len(data) > 4 << 20:
        raise ValueError("icon index exceeds 4 MiB")
    publish(path, data)
    print(f"{len(index)} local icon entries")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, Image.DecompressionBombError) as exc:
        raise SystemExit(f"Import failed. {exc}") from exc
