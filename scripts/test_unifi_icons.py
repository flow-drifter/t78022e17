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
        cls.thumbnail = staticmethod(importer["thumbnail"])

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
