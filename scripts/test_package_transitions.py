#!/usr/bin/env python3
"""Unit tests for transport hardening in scripts/package-transitions.py."""

from __future__ import annotations

import importlib.util
import io
import pathlib
import ssl
import sys
import unittest
import urllib.error
import urllib.request

SCRIPT_PATH = pathlib.Path(__file__).resolve().parent / "package-transitions.py"
SPEC = importlib.util.spec_from_file_location("package_transitions", SCRIPT_PATH)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError(f"Could not load module spec from {SCRIPT_PATH}")
mod = importlib.util.module_from_spec(SPEC)
sys.modules["package_transitions"] = mod
SPEC.loader.exec_module(mod)


class LoopbackTransportTests(unittest.TestCase):
    def test_accepts_https_loopback_origins(self) -> None:
        self.assertEqual(mod._validate_base_url("https://127.0.0.1:8443/"), "https://127.0.0.1:8443")
        self.assertEqual(mod._validate_base_url("https://[::1]:8443"), "https://[::1]:8443")
        self.assertEqual(mod._validate_base_url("https://localhost:8443"), "https://localhost:8443")

    def test_rejects_non_loopback_or_non_https_origins(self) -> None:
        for bad in (
            "http://127.0.0.1:8443",
            "file:///etc/passwd",
            "https://example.com:8443",
            "https://10.0.0.2:8443",
            "https://user:pass@127.0.0.1:8443",
            "https://127.0.0.1:8443?x=1",
        ):
            with self.assertRaises(SystemExit, msg=bad):
                mod._validate_base_url(bad)

    def test_opener_forbids_file_http_and_redirects(self) -> None:
        ctx = ssl.create_default_context()
        opener = mod._build_loopback_opener(ctx)
        with self.assertRaises(urllib.error.URLError):
            opener.open("file:///etc/passwd", timeout=1)
        with self.assertRaises(urllib.error.URLError):
            opener.open("http://127.0.0.1:8443/api/ui/v1/edges", timeout=1)

        handler = mod._NoRedirectHandler()
        req = urllib.request.Request("https://127.0.0.1:8443/api/ui/v1/edges")
        with self.assertRaises(urllib.error.HTTPError) as ctx_err:
            handler.redirect_request(
                req,
                io.BytesIO(b""),
                302,
                "Found",
                {},
                "https://evil.example/steal",
            )
        self.assertEqual(ctx_err.exception.code, 302)
        self.assertIn("unexpected redirect", str(ctx_err.exception))
        ctx_err.exception.close()


if __name__ == "__main__":
    unittest.main()
