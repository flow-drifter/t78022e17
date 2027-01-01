"""The daily check of Mozilla's roots. No network needed."""
import base64
import csv
import hashlib
import io
import json
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

import roots


def der(tag, *contents):
    body = b"".join(contents)
    size = len(body)
    length = bytes([size]) if size < 128 else bytes([0x82]) + size.to_bytes(2, "big")
    return bytes([tag]) + length + body


def certificate(key, version=True):
    """The PEM of a certificate with the fields of a real one, and the hash of its public key."""
    spki = der(0x30, der(0x30, b"\x06\x01\x2a"), der(0x03, key * 60))
    parts = [der(0xA0, b"\x02\x01\x02")] if version else []
    parts += [der(0x02, key), der(0x30), der(0x30, b"issuer"), der(0x30, b"dates"), der(0x30, b"subject"), spki]
    whole = der(0x30, der(0x30, *parts), der(0x30), der(0x03, b"signature"))
    text = base64.encodebytes(whole).decode()
    return f"-----BEGIN CERTIFICATE-----\n{text}-----END CERTIFICATE-----", hashlib.sha256(spki).hexdigest()


ONE, ONE_KEY = certificate(b"one")
TWO, TWO_KEY = certificate(b"two", version=False)


def library(**certificates):
    return "pub const TLS_SERVER_ROOTS = &[" + "".join(
        f'\n  /*\n   * Issuer: CN=x\n   * Label: {json.dumps(name)}\n'
        + "".join(f"   * {line}\n" for line in pem.splitlines())
        + '   */\n  TrustAnchor {\n    subject_public_key_info: Der::from_slice(b""),\n  },\n'
        for name, pem in certificates.items()) + "];"


def report(*rows):
    out = io.StringIO()
    table = csv.writer(out)
    table.writerow(["Trust Bits", "Distrust for TLS After Date", "PEM Info"])
    table.writerows([bits, date, f"'{pem}'"] for bits, date, pem in rows)
    return out.getvalue()


@patch("roots.FEWEST", 1)
class RootTests(unittest.TestCase):
    def found(self, *rows, left_out=()):
        shipped = roots.shipped(library(One=ONE, Two=TWO))
        return list(roots.findings(shipped, set(left_out), roots.mozilla(report(*rows))))

    def test_reads_the_key_of_each_shipped_root(self):
        shipped = roots.shipped(library(One=ONE, Two=TWO))
        self.assertEqual({key: name for key, (name, _) in shipped.items()}, {ONE_KEY: "One", TWO_KEY: "Two"})

    def test_reads_the_list_in_the_source(self):
        keys = roots.distrusted(roots.SOURCE.read_text())
        self.assertEqual(len(keys), roots.SOURCE.read_text().count("        distrust_after:"))

    def test_an_empty_list_in_the_source(self):
        self.assertEqual(roots.distrusted("DISTRUSTED: &[Distrusted] = &[];\n\nfn other() -> [u8; 1] { [1] }"), set())

    def test_nothing_while_mozilla_trusts_every_root(self):
        self.assertEqual(self.found(("Websites", "", ONE), ("Websites;Email", "", TWO)), [])

    def test_a_distrust_after_date(self):
        [found] = self.found(("Websites", "", ONE), ("Websites", "2026.11.16", TWO))
        self.assertIn(f'name: "Two",\n        spki_sha256: "{TWO_KEY}",\n        distrust_after: "2026-11-16",', found)
        self.assertEqual(self.found(("Websites", "", ONE), ("Websites", "2026.11.16", TWO), left_out=[TWO_KEY]), [])

    def test_a_removed_root_and_one_only_for_email(self):
        for rows in ([("Websites", "", ONE)], [("Websites", "", ONE), ("Email", "", TWO)]):
            [found] = self.found(*rows)
            self.assertIn("Mozilla has removed it", found)
            self.assertIn('name: "Two"', found)

    def test_another_certificate_of_the_key_keeps_it(self):
        rows = [("Websites", "2026.11.16", TWO), ("Websites", "", TWO)]
        for order in (rows, rows[::-1]):
            self.assertEqual(self.found(("Websites", "", ONE), *order), [])

    def test_a_changed_form_fails(self):
        one = ("Websites", "", ONE)
        cut = base64.b64encode(base64.b64decode("".join(ONE.split("\n")[1:-1]))[:-4]).decode()
        for error, read, text in (
            (ValueError, roots.shipped, library(One=ONE) + "subject_public_key_info:"),
            (ValueError, roots.shipped, ""),
            (ValueError, roots.distrusted,
             'DISTRUSTED: &[Distrusted] = &[\n Distrusted { spki_sha256: "other" }\n];'),
            (ValueError, roots.mozilla, report(("Websites", "soon", ONE))),
            (ValueError, roots.mozilla, report(("Websites,Email", "", ONE))),
            (KeyError, roots.mozilla, report(one).replace("Distrust for TLS", "Distrust")),
            (ValueError, roots.mozilla, report()),
            (ValueError, roots.certificate, cut),
        ):
            with self.subTest(read=read.__name__, text=text[-60:]), self.assertRaises(error):
                read(text)

    @patch("roots.toml", return_value={"package": [{"name": "webpki-roots", "version": "1.0.0", "checksum": "0" * 64}]})
    @patch("roots.download", return_value=b"another file")
    def test_another_crate_than_the_locked_one_fails(self, _download, _toml):
        with self.assertRaisesRegex(ValueError, "checksum"):
            roots.crate()

    def published(self, body, *issues):
        with patch("roots.gh", return_value=json.dumps(issues)) as gh:
            roots.publish(body)
        return [call.args[1] for call in gh.call_args_list[1:]]

    def test_one_issue_that_is_kept_current_and_closed(self):
        issue = {"number": 7, "title": roots.TITLE, "body": "found\r\n"}
        other = {**issue, "title": roots.TITLE + " too"}
        self.assertEqual(self.published("found\n", other), ["create"])
        self.assertEqual(self.published("found\n", issue), [])
        self.assertEqual(self.published("found more\n", issue), ["edit"])
        self.assertEqual(self.published("", issue), ["close"])
        self.assertEqual(self.published("", other), [])

    @patch("roots.publish")
    @patch("roots.download")
    @patch("roots.crate", return_value=library(One=ONE, Two=TWO))
    def test_writes_an_issue_only_when_asked_and_never_after_a_failure(self, _crate, download, publish):
        source = patch("roots.distrusted", return_value=set())
        download.return_value = report(("Websites", "", ONE)).encode()
        with source, redirect_stdout(io.StringIO()) as summary:
            with patch.dict("os.environ", {"ISSUE": "false"}):
                roots.main()
            publish.assert_not_called()
            self.assertIn('name: "Two"', summary.getvalue())
            with patch.dict("os.environ", {"ISSUE": "true"}):
                roots.main()
                self.assertIn('name: "Two"', publish.call_args.args[0])
                publish.reset_mock()
                download.return_value = report(("Websites", "", ONE), ("Websites", "", TWO)).encode()
                roots.main()
                publish.assert_called_once_with("")
                publish.reset_mock()
                download.return_value = b"<html>Down for maintenance</html>"
                with self.assertRaises(ValueError):
                    roots.main()
                publish.assert_not_called()


if __name__ == "__main__":
    unittest.main()
