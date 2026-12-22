"""Offline checks for the optional local thumbnail importer."""

import io
from pathlib import Path
import runpy
import tempfile
import unittest

from PIL import Image, UnidentifiedImageError


class UnifiIcons(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        importer = runpy.run_path(str(Path(__file__).with_name("unifi-icons.py")))
        cls.importer = importer
        cls.thumbnail = staticmethod(importer["thumbnail"])

    def test_a_product_is_found_by_its_icon_and_by_its_model(self):
        listed = {"devices": [
            {"icon": {"id": "1ec2-aa"}, "unifi": {"network": {"model": "UDMA6A8"}}},
            {"icon": {"id": "1ec2-aa"}, "unifi": {"network": {"model": "../index"}}},
            {"icon": {"id": "77-bb"}},
            {"icon": {"id": "../x"}},
        ]}
        base = "https://static.ui.com/fingerprint/ui/icons/"
        self.assertEqual(self.importer["products"](listed), {
            base + "1ec2-aa_129x129.png": ["product/1ec2-aa", "model/UDMA6A8"],
            base + "77-bb_129x129.png": ["product/77-bb"],
        })

    def test_uploads_come_from_ui_com_only(self):
        good = "https://img.svc.ui.com/a.png"
        bad = ["http://ui.com/a", "https://ui.com.example/a", "https://notui.com/a", "https://u@ui.com/a",
               "https://ui.com:8443/a", "file:///etc/passwd"]
        listed = {f"custom/{i}": url for i, url in enumerate(bad)}
        self.assertEqual(
            self.importer["uploads"]({"e1": {"custom/up-1": good, "model/UX": good, **listed}}), {good: ["custom/up-1"]})

    def test_still_images_become_bounded_pngs_without_metadata(self):
        for kind in ("JPEG", "PNG"):
            with self.subTest(kind=kind):
                data = io.BytesIO()
                Image.new("RGB", (512, 256)).save(data, kind, comment=b"private")
                with Image.open(io.BytesIO(self.thumbnail(data.getvalue()))) as result:
                    self.assertEqual(result.format, "PNG")
                    self.assertEqual(result.size, (129, 65))
                    self.assertFalse(result.info)

    def test_rejects_integer_tiff(self):
        data = io.BytesIO()
        Image.new("I", (1, 1)).save(data, "TIFF")
        payload = data.getvalue()
        with self.assertRaises(UnidentifiedImageError):
            self.thumbnail(payload)

    def test_rejects_animated_and_oversized_images(self):
        data = io.BytesIO()
        Image.new("RGB", (32, 32)).save(
            data, "PNG", save_all=True,
            append_images=[Image.new("RGB", (32, 32), "white")],
        )
        payload = data.getvalue()
        with self.assertRaises(ValueError):
            self.thumbnail(payload)
        data = io.BytesIO()
        Image.new("RGB", (1025, 1)).save(data, "PNG")
        payload = data.getvalue()
        with self.assertRaises(ValueError):
            self.thumbnail(payload)

    def test_rejects_zero_padded_zero_and_out_of_range_fingerprints(self):
        self.assertEqual(
            self.importer["fingerprints"]({"dev_ids": {
                "0": {},
                "007": {},
                "7": {},
                "4294967295": {},
                "4294967296": {},
            }}),
            {
                "https://static.ui.com/fingerprint/0/7_129x129.png": ["fingerprint/7"],
                "https://static.ui.com/fingerprint/0/4294967295_129x129.png": ["fingerprint/4294967295"],
            },
        )
        with tempfile.TemporaryDirectory() as tmp:
            fp_dir = Path(tmp) / "fingerprint"
            fp_dir.mkdir()
            for name in ("0.png", "007.png", "7.png", "4294967295.png", "4294967296.png"):
                (fp_dir / name).write_bytes(b"img")
            stored = []
            self.importer["import_images"](Path(tmp), lambda key, _data: stored.append(key))
            self.assertEqual(stored, ["fingerprint/4294967295", "fingerprint/7"])

    def test_malformed_catalogues_uploads_and_index_raise_value_error(self):
        for bad in ([], None, {}, {"dev_ids": []}, {"dev_ids": "x"}):
            with self.subTest(fingerprints=bad), self.assertRaises(ValueError):
                self.importer["fingerprints"](bad)

        for bad in ([], None, {}, {"devices": {}}, {"devices": "x"}):
            with self.subTest(products=bad), self.assertRaises(ValueError):
                self.importer["products"](bad)

        # Malformed entries inside an otherwise valid product list are skipped safely.
        self.assertEqual(
            self.importer["products"]({"devices": [
                "not-a-dict",
                {"icon": "not-a-dict"},
                {"icon": {"id": "1ec2-aa"}, "unifi": "not-a-dict"},
                {"icon": {"id": "1ec2-bb"}, "unifi": {"network": "not-a-dict"}},
            ]}),
            {
                "https://static.ui.com/fingerprint/ui/icons/1ec2-aa_129x129.png": ["product/1ec2-aa"],
                "https://static.ui.com/fingerprint/ui/icons/1ec2-bb_129x129.png": ["product/1ec2-bb"],
            },
        )

        for bad in ([], None, {"e1": []}, {"e1": {"custom/a": 123}}):
            with self.subTest(uploads=bad), self.assertRaises(ValueError):
                self.importer["uploads"](bad)

        with tempfile.TemporaryDirectory() as tmp:
            for raw in (b"[]", b"null", b'{"custom/a": 123}'):
                path = Path(tmp) / "index.json"
                path.write_bytes(raw)
                with self.subTest(index=raw), self.assertRaises(ValueError):
                    self.importer["load_index"](path)
