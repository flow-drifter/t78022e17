#!/usr/bin/env python3
"""Prepare a local UniFi thumbnail catalogue. Requires Pillow. See docs/unifi-controller.md."""

import argparse
import hashlib
import io
import json
import os
import re
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from PIL import Image

LIMIT = 256 * 1024
ORIGIN = "https://static.ui.com/fingerprint/"
# A catalogue key Picket looks up (crates/picket-unifi/src/icons.rs).
KEY = r"(custom|product|model)/[A-Za-z0-9._-]{1,128}|fingerprint/[1-9]\d{0,9}"
MAX_FINGERPRINT = 0xFFFF_FFFF
_INVALID_UPLOADS = "invalid uploads list"


def valid_fingerprint(fid):
    return (
        isinstance(fid, str)
        and re.fullmatch(r"[1-9]\d{0,9}", fid, re.ASCII) is not None
        and int(fid) <= MAX_FINGERPRINT
    )


def valid_key(key):
    if not isinstance(key, str) or re.fullmatch(KEY, key, re.ASCII) is None:
        return False
    if key.startswith("fingerprint/"):
        return int(key.split("/", 1)[1]) <= MAX_FINGERPRINT
    return True


def load_index(path):
    if not path.exists():
        return {}
    index = json.loads(path.read_bytes())
    if not isinstance(index, dict) or not all(
        isinstance(k, str) and isinstance(v, str) for k, v in index.items()
    ):
        raise ValueError("invalid icon index")
    return index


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


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """An address is checked before it is requested, so it may not lead to another."""

    def redirect_request(self, *_):
        return None


OPENER = urllib.request.build_opener(NoRedirect)


def download(url, limit):
    with OPENER.open(url, timeout=10) as response:
        return response.read(limit + 1)


def catalogue(url):
    raw = download(url, 8 << 20)
    if len(raw) > 8 << 20:
        raise ValueError("oversized public catalogue")
    return json.loads(raw)


def fetch_all(images, store):
    """Stores the image at each address under its keys."""
    skipped = 0
    for url, keys in images.items():
        try:
            data = download(url, LIMIT)
            for key in keys:
                store(key, data)
        except (ValueError, OSError, Image.DecompressionBombError):
            skipped += 1
    print(f"{len(images) - skipped} images fetched, {skipped} unavailable or invalid")


# What --fingerprints and --products request comes from the public catalogues alone, independent
# of local inventory.
def fingerprints(listed):
    if not isinstance(listed, dict):
        raise ValueError("invalid fingerprint catalogue")
    ids = listed.get("dev_ids")
    if not isinstance(ids, dict) or len(ids) > 20000:
        raise ValueError("invalid fingerprint catalogue")
    return {
        f"{ORIGIN}0/{fid}_129x129.png": ["fingerprint/" + fid]
        for fid in ids if valid_fingerprint(fid)
    }


def _product_icon_and_model(device):
    if not isinstance(device, dict):
        return None, None
    icon_obj = device.get("icon")
    icon = icon_obj.get("id") if isinstance(icon_obj, dict) else None
    if not isinstance(icon, str) or not re.fullmatch("[0-9a-f-]{1,64}", icon):
        return None, None
    unifi = device.get("unifi")
    network = unifi.get("network") if isinstance(unifi, dict) else None
    model = network.get("model") if isinstance(network, dict) else None
    return icon, model if isinstance(model, str) and valid_key("model/" + model) else None


def products(listed):
    """Each product's icon, under its icon id and the model a controller reports for it."""
    if not isinstance(listed, dict):
        raise ValueError("invalid product catalogue")
    devices = listed.get("devices")
    if not isinstance(devices, list) or len(devices) > 20000:
        raise ValueError("invalid product catalogue")
    images = {}
    for device in devices:
        icon, model = _product_icon_and_model(device)
        if icon is None:
            continue
        keys = images.setdefault(f"{ORIGIN}ui/icons/{icon}_129x129.png", ["product/" + icon])
        if model is not None:
            keys.append("model/" + model)
    return images


def _is_allowed_upload(key, url):
    if not (valid_key(key) and key.startswith("custom/")):
        return False
    parts = urllib.parse.urlsplit(url)
    host = parts.hostname or ""
    return (
        parts.scheme == "https"
        and parts.netloc == host
        and (host == "ui.com" or host.endswith(".ui.com"))
    )


def uploads(listed):
    """The uploaded icons Core listed for each edge: only from ui.com, where the controller keeps them."""
    if not isinstance(listed, dict):
        raise ValueError(_INVALID_UPLOADS)
    images = {}
    for edge in listed.values():
        if not isinstance(edge, dict):
            raise ValueError(_INVALID_UPLOADS)
        for key, url in edge.items():
            if not isinstance(key, str) or not isinstance(url, str):
                raise ValueError(_INVALID_UPLOADS)
            if _is_allowed_upload(key, url):
                images.setdefault(url, []).append(key)
    return images


def import_images(directory, store):
    for image in sorted(directory.rglob("*")):
        if image.is_symlink() or not image.is_file():
            continue
        key, _, kind = image.relative_to(directory).as_posix().rpartition(".")
        if kind not in ("png", "jpg", "jpeg") or not valid_key(key):
            continue
        with image.open("rb") as file:
            store(key, file.read(LIMIT + 1))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="Core's unifi-icons directory")
    parser.add_argument("--products", action="store_true", help="fetch the public icons of UniFi devices")
    parser.add_argument("--fingerprints", action="store_true", help="fetch the public icons of other clients")
    parser.add_argument("--uploads", action="store_true", help="fetch the icons uploaded to the controller")
    parser.add_argument("--import-dir", type=Path, help="local images, named by their keys")
    args = parser.parse_args()
    if not (args.products or args.fingerprints or args.uploads or args.import_dir):
        parser.error("choose --products, --fingerprints, --uploads or --import-dir")
    if args.import_dir and not args.import_dir.is_dir():
        parser.error("the import source must be a directory")
    args.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    path = args.directory / "index.json"
    index = load_index(path)

    def store(key, data):
        png = thumbnail(data)
        digest = hashlib.sha256(png).hexdigest()
        publish(args.directory / (digest + ".png"), png)
        index[key] = digest

    if args.products:
        fetch_all(products(catalogue(ORIGIN + "ui/public.json")), store)
    if args.fingerprints:
        fetch_all(fingerprints(catalogue(ORIGIN + "0/devicelist.json")), store)
    if args.uploads:
        listed = args.directory / "uploads.json"
        if listed.exists():
            fetch_all(uploads(json.loads(listed.read_bytes())), store)
        else:
            print("Core hasn't listed any uploads yet. Run --uploads again after the next complete read.")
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
