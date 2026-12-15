"""Offline checks for the optional local thumbnail importer."""

import io
from pathlib import Path
import runpy
import unittest

try:
    from PIL import Image
except ImportError:
    Image = None


@unittest.skipIf(Image is None, "install Pillow to test the optional icon importer")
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
