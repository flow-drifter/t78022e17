#!/usr/bin/env python3
"""Unit tests for transport hardening in scripts/package-transitions.py."""
# ruff: noqa: S603, S607 (openssl makes the test certificates)

from __future__ import annotations

import http.server
import importlib.util
import ipaddress
import io
import json
import os
import pathlib
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from unittest import mock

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
        opener = mod._build_loopback_opener(mod.CoreTLS(ctx, "10.0.0.2", "/nonexistent/web.crt"))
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


def _openssl(*args: str) -> None:
    subprocess.run(["openssl", *args], check=True, capture_output=True)


def _leaf_ext(sans: str) -> str:
    return (
        f"subjectAltName=critical,{sans}\nbasicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n"
        "authorityKeyIdentifier=keyid\nsubjectKeyIdentifier=hash\n"
    )


CORE_CURL = pathlib.Path(__file__).resolve().parent / "core-curl.sh"


@unittest.skipUnless(shutil.which("openssl"), "needs the openssl command")
class CoreCertificateTests(unittest.TestCase):
    """A server on loopback with a certificate for a LAN address only, as core's (#55)."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.tmp = tempfile.TemporaryDirectory()
        d = pathlib.Path(cls.tmp.name)
        cls.dir = d
        for name in ("ca", "other-ca"):
            _openssl(
                "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                "-keyout", str(d / f"{name}.key"), "-out", str(d / f"{name}.crt"), "-days", "2",
                "-subj", f"/CN={name}", "-addext", "basicConstraints=critical,CA:TRUE",
                "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-addext", "subjectKeyIdentifier=hash",
            )
        (d / "ext").write_text(_leaf_ext("IP:10.123.0.1,IP:fd00::5"))
        # web: the certificate the server presents; other-web: another leaf from the same root
        # for the same address, as an edge's listener certificate for core.<zone> could be.
        for name in ("web", "other-web"):
            _openssl(
                "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                "-keyout", str(d / f"{name}.key"), "-out", str(d / f"{name}.csr"), "-subj", "/",
            )
            _openssl(
                "x509", "-req", "-in", str(d / f"{name}.csr"), "-CA", str(d / "ca.crt"),
                "-CAkey", str(d / "ca.key"), "-days", "1", "-extfile", str(d / "ext"),
                "-out", str(d / f"{name}.leaf"),
            )
            # As core writes lanca/web.crt: the leaf, then the root.
            (d / f"{name}.crt").write_text((d / f"{name}.leaf").read_text() + (d / "ca.crt").read_text())
        # core-curl.sh reads a directory laid out as core's lanca/: ca.crt and web.crt.
        for tls_dir, leaf in (("tls", "web.crt"), ("tls-other", "other-web.crt")):
            (d / tls_dir).mkdir()
            shutil.copy(d / "ca.crt", d / tls_dir / "ca.crt")
            shutil.copy(d / leaf, d / tls_dir / "web.crt")
        # The server's key with other names, for core-curl.sh's choice of name: a DNS name first,
        # else an IPv4 address, else an IPv6 address.
        for tls_dir, sans in (("tls-dns", "DNS:core.home.arpa,IP:10.123.0.1"), ("tls-v6", "IP:fd00::5")):
            (d / tls_dir).mkdir()
            shutil.copy(d / "ca.crt", d / tls_dir / "ca.crt")
            (d / tls_dir / "ext").write_text(_leaf_ext(sans))
            _openssl(
                "x509", "-req", "-in", str(d / "web.csr"), "-CA", str(d / "ca.crt"), "-CAkey", str(d / "ca.key"),
                "-days", "1", "-extfile", str(d / tls_dir / "ext"), "-out", str(d / tls_dir / "web.crt"),
            )
        server_ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        server_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        server_ctx.load_cert_chain(d / "web.leaf", d / "web.key")

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                body = json.dumps({"host": self.headers.get("Host")}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args) -> None:
                pass

        class Server(http.server.ThreadingHTTPServer):
            def handle_error(self, request, client_address) -> None:
                pass  # the rejected handshakes the tests make

        cls.server = Server(("127.0.0.1", 0), Handler)
        cls.server.socket = server_ctx.wrap_socket(cls.server.socket, server_side=True)
        cls.url = f"https://127.0.0.1:{cls.server.server_address[1]}/"
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()
        cls.tmp.cleanup()

    def _env(self, ca: str = "ca.crt", tls_name: str = "10.123.0.1", cert: str = "web.crt") -> dict:
        return {
            "PICKET_E2_CA": str(self.dir / ca),
            "PICKET_E2_TLS_NAME": tls_name,
            "PICKET_E2_CERT": str(self.dir / cert),
        }

    def _open(self, ca: str = "ca.crt", tls_name: str = "10.123.0.1", cert: str = "web.crt") -> dict:
        with mock.patch.dict(os.environ, self._env(ca, tls_name, cert)):
            opener = mod._build_loopback_opener(mod._core_tls())
        with opener.open(self.url, timeout=5) as r:
            return json.loads(r.read())

    def test_verifies_the_certificate_against_its_name_on_loopback(self) -> None:
        got = self._open("ca.crt", "10.123.0.1")
        self.assertEqual(got["host"], self.url.removeprefix("https://").rstrip("/"))

    def test_rejects_a_name_the_certificate_does_not_carry(self) -> None:
        for name in ("10.123.0.2", "127.0.0.1", "core.home.arpa"):
            with self.assertRaises(urllib.error.URLError, msg=name):
                self._open("ca.crt", name)

    def test_rejects_another_root(self) -> None:
        with self.assertRaises(urllib.error.URLError):
            self._open("other-ca.crt", "10.123.0.1")

    def test_rejects_another_certificate_from_the_same_root_for_the_same_name(self) -> None:
        with self.assertRaises(urllib.error.URLError) as e:
            self._open(cert="other-web.crt")
        self.assertIn("not the one in", str(e.exception))

    def test_rejects_a_missing_certificate_file(self) -> None:
        with self.assertRaises(urllib.error.URLError):
            self._open(cert="missing.crt")

    def test_context_verifies(self) -> None:
        with mock.patch.dict(os.environ, self._env()):
            ctx = mod._core_tls().context
        self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(ctx.check_hostname)

    def test_needs_the_root_the_name_and_the_certificate(self) -> None:
        full = self._env()
        for missing in (*full, None):
            env = {} if missing is None else {k: v for k, v in full.items() if k != missing}
            with mock.patch.dict(os.environ, env, clear=True), self.assertRaises(SystemExit, msg=env):
                mod._core_tls()

    def _core_curl(self, tls_dir: str, *args: str) -> subprocess.CompletedProcess:
        env = {"PATH": os.environ.get("PATH", ""), "PICKET_CORE_TLS": str(self.dir / tls_dir)}
        return subprocess.run(["sh", str(CORE_CURL), *args], env=env, capture_output=True, text=True, timeout=30)

    def test_core_curl_picks_a_dns_name_then_ipv4_then_ipv6(self) -> None:
        for tls_dir, want in (("tls-dns", "core.home.arpa"), ("tls", "10.123.0.1"), ("tls-v6", "fd00::5")):
            r = self._core_curl(tls_dir, "--tls-name")
            self.assertEqual(r.returncode, 0, r.stderr)
            got = r.stdout.strip()
            if ":" in want:
                self.assertEqual(ipaddress.ip_address(got), ipaddress.ip_address(want))
            else:
                self.assertEqual(got, want)

    @unittest.skipUnless(shutil.which("curl"), "needs curl")
    def test_core_curl_verifies_on_loopback_with_its_host(self) -> None:
        # tls: by IPv4 address; tls-v6: by IPv6 address, which curl writes compressed.
        for tls_dir in ("tls", "tls-v6"):
            r = self._core_curl(tls_dir, "-sS", "--max-time", "10", self.url)
            self.assertEqual(r.returncode, 0, f"{tls_dir}: {r.stderr}")
            self.assertEqual(json.loads(r.stdout)["host"], self.url.removeprefix("https://").rstrip("/"))

    @unittest.skipUnless(shutil.which("curl"), "needs curl")
    def test_core_curl_rejects_another_certificate_from_the_same_root(self) -> None:
        r = self._core_curl("tls-other", "-sS", "--max-time", "10", self.url)
        self.assertEqual(r.returncode, 90, r.stderr)  # CURLE_SSL_PINNEDPUBKEYNOTMATCH

    @unittest.skipUnless(shutil.which("curl"), "needs curl")
    def test_core_curl_rejects_another_name(self) -> None:
        # tls-dns: core.home.arpa, which the server's certificate doesn't carry.
        r = self._core_curl("tls-dns", "-sS", "--max-time", "10", self.url)
        self.assertEqual(r.returncode, 60, r.stderr)  # CURLE_PEER_FAILED_VERIFICATION

    def test_core_curl_refuses_insecure_and_other_urls(self) -> None:
        for args in (("-k", self.url), ("-sk", self.url), ("--insecure", self.url), ("https://127.0.0.2:1/",),
                     ("http://127.0.0.1:1/",), ("-s",)):
            r = self._core_curl("tls", *args)
            self.assertEqual(r.returncode, 2, f"{args}: {r.stderr}")


if __name__ == "__main__":
    unittest.main()
