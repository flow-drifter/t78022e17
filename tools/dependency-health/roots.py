"""Check that Mozilla still trusts every root certificate that Picket trusts for TLS.

Picket trusts what `webpki-roots` in Cargo.lock holds, less DISTRUSTED in crates/picket-api/src/roots.rs,
which says why. Run from the repository root. With ISSUE=true it opens an issue for what it finds, keeps
that issue current, and closes it when it no longer applies.
"""
import base64
import csv
import hashlib
import io
import json
import os
import re
import subprocess
import tarfile
from pathlib import Path

from report import CARGO_LOCK, toml
from upstream import download

# CCADB's list of the roots in Mozilla's program, which `webpki-roots` is made from.
MOZILLA = "https://ccadb.my.salesforce-sites.com/mozilla/IncludedCACertificateReportPEMCSV"
SOURCE = Path("crates/picket-api/src/roots.rs")
TITLE = "Mozilla no longer trusts a root certificate that Picket trusts"
# Mozilla trusts more than 100 roots for websites. Far fewer means that the list has changed its form.
FEWEST = 50
TRUST_BITS = {"Websites", "Email", "All Trust Bits Turned Off"}
PEM = re.compile(r"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", re.DOTALL)


def fields(der):
    """The elements of a DER sequence's contents, each whole and as its contents."""
    while der:
        size, head = der[1], 2
        if size & 0x80:
            head += size & 0x7F
            size = int.from_bytes(der[2:head], "big")
        if len(der) < head + size:
            raise ValueError("A certificate is cut short")
        yield der[:head + size], der[head:head + size]
        der = der[head + size:]


def certificate(pem):
    """The SHA-256 of a certificate and of its public key (SubjectPublicKeyInfo), in hex."""
    der = base64.b64decode("".join(pem.split()), validate=True)
    [(_, body)] = fields(der)
    parts = list(fields(next(fields(body))[1]))
    # An explicit version, [0], comes first in every certificate but those of version 1.
    key = parts[6 if parts[0][0][0] == 0xA0 else 5][0]
    return hashlib.sha256(der).hexdigest(), hashlib.sha256(key).hexdigest()


def shipped(source):
    """The roots in the source of `webpki-roots`: name and certificate hash by key hash."""
    roots = {}
    for entry in source.split("-----END CERTIFICATE-----")[:-1]:
        entry += "-----END CERTIFICATE-----"
        label = json.loads(re.search(r"^ +\* Label: (\".*\")$", entry, re.MULTILINE)[1])
        fingerprint, key = certificate(PEM.search(re.sub(r"^ +\* ", "", entry, flags=re.MULTILINE))[1])
        roots[key] = (label, fingerprint)
    if not roots or len(roots) != source.count("subject_public_key_info:"):
        raise ValueError("webpki-roots has changed its form")
    return roots


def distrusted(source):
    """The key hashes in DISTRUSTED."""
    entries = re.search(r"DISTRUSTED: &\[Distrusted\] = &\[(.*?)\];", source, re.DOTALL)[1]
    keys = set(re.findall(r'spki_sha256: "([0-9a-f]{64})"', entries))
    if len(keys) != entries.count("Distrusted {"):
        raise ValueError(f"DISTRUSTED in {SOURCE} has changed its form")
    return keys


def mozilla(text):
    """The roots that Mozilla trusts for websites: the distrust-after date (or "") by key hash."""
    dates = {}
    for row in csv.DictReader(io.StringIO(text), strict=True):
        bits = set(row["Trust Bits"].split(";"))
        if not bits <= TRUST_BITS:
            raise ValueError(f"Unknown trust bits: {bits - TRUST_BITS}")
        if "Websites" not in bits:
            continue
        date = row["Distrust for TLS After Date"].strip()
        if date and not re.fullmatch(r"\d{4}\.\d\d\.\d\d", date):
            raise ValueError(f"Not a date: {date!r}")
        key = certificate(PEM.search(row["PEM Info"])[1])[1]
        # Another certificate of the same key that has no date keeps the key trusted.
        dates[key] = min(date.replace(".", "-"), dates.get(key, "9"))
    if len(dates) < FEWEST:
        raise ValueError(f"Mozilla's list has only {len(dates)} roots for websites")
    return dates


def crate():
    """The source of the `webpki-roots` in Cargo.lock, checked against its checksum."""
    [package] = [p for p in toml(CARGO_LOCK)["package"] if p["name"] == "webpki-roots"]
    name = f'webpki-roots-{package["version"]}'
    packed = download(f"https://static.crates.io/crates/webpki-roots/{name}.crate")
    if hashlib.sha256(packed).hexdigest() != package["checksum"]:
        raise ValueError(f"{name} doesn't match its checksum in Cargo.lock")
    with tarfile.open(fileobj=io.BytesIO(packed)) as files:
        return files.extractfile(f"{name}/src/lib.rs").read().decode()


def entry(name, fingerprint, key, date):
    pairs = ":".join(re.findall("..", fingerprint.upper()))
    return f"""    // Certificate SHA-256 {pairs}
    Distrusted {{
        name: {json.dumps(name, ensure_ascii=False)},
        spki_sha256: "{key}",
        distrust_after: "{date}",
    }},"""


def findings(roots, left_out, dates):
    """A section of the report for each root that Picket trusts and Mozilla doesn't, or only until a date."""
    for key, (name, fingerprint) in sorted(roots.items(), key=lambda root: root[1]):
        date = dates.get(key)
        if key in left_out or date == "":
            continue
        if date is None:
            what = ("Mozilla has removed it, or no longer trusts it for websites. Update `webpki-roots` if a release "
                    "leaves it out. Otherwise add this entry, with the date of Mozilla's change:")
            date = "YYYY-MM-DD"
        else:
            what = f"Mozilla trusts no TLS certificate from it that is issued after {date}. Add this entry:"
        # The name comes from outside: it stays in the code block.
        yield f"{what}\n\n````rust\n{entry(name, fingerprint, key, date)}\n````\n"


def gh(*args, **options):
    return subprocess.run(["gh", *args], check=True, text=True, stdout=subprocess.PIPE, **options).stdout


def publish(body):
    """One open issue at most, which has `body`; none without one."""
    found = json.loads(gh("issue", "list", "--state", "open", "--author", "app/github-actions", "--limit", "100",
                          "--search", f'"{TITLE}" in:title', "--json", "number,title,body"))
    issue = next((i for i in found if i["title"] == TITLE), None)
    if body and not issue:
        gh("issue", "create", "--title", TITLE, "--body-file", "-", input=body)
    elif body and issue["body"].split() != body.split():
        gh("issue", "edit", str(issue["number"]), "--body-file", "-", input=body)
    elif issue and not body:
        gh("issue", "close", str(issue["number"]), "--comment",
           "This no longer applies: Mozilla trusts every root certificate that Picket trusts on `main`.")


def main():
    roots = shipped(crate())
    left_out = distrusted(SOURCE.read_text())
    if left_out - roots.keys():
        raise ValueError("DISTRUSTED has a root that webpki-roots doesn't hold")
    found = list(findings(roots, left_out, mozilla(download(MOZILLA).decode())))
    print("### Root certificates\n")
    print(f"Picket trusts {len(roots) - len(left_out)} of Mozilla's roots and leaves out {len(left_out)}. "
          f"Mozilla no longer trusts {len(found)} of those that Picket trusts.\n")
    intro = (f"Picket trusts these roots on `main` (`{SOURCE}`), and Mozilla doesn't. The daily check closes "
             "this issue once that is no longer so. Closed by hand, it comes back.\n")
    body = "\n".join([intro, *found])
    if found:
        print(body)
    if os.environ.get("ISSUE") == "true":
        publish(body if found else "")


if __name__ == "__main__":
    main()
