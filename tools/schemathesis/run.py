#!/usr/bin/env python3
"""Tests a real Core with requests that Schemathesis generates from its OpenAPI document.

Fails if a request causes a server error, if an answer doesn't match the document, or if too few
operations ever succeed. Starts Core, a test edge and a local server in a network namespace with
nothing but loopback, so no request can leave the machine. See docs/ci-security.md.

  uv run --locked --no-build --project tools/schemathesis tools/schemathesis/run.py

Settings, all environment variables:
  PICKET_CORE_BIN, PICKET_TEST_EDGE_BIN  the executables (default: in target/ci)
  SCHEMATHESIS_OUT      the directory for the JUnit reports and logs (default: target/schemathesis)
  SCHEMATHESIS_SEED     repeats an earlier run's requests (default: random)
  SCHEMATHESIS_SECONDS  default: 600. In a much shorter run, one operation can use up the time of the rest.
"""

from __future__ import annotations

import http.server
import json
import os
import secrets
import socket
import socketserver
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import xml.etree.ElementTree as ET
from pathlib import Path

from api import ORIGIN, Api
from sample_data import add_objects, connect_edge, send_queries, wait_for

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
SCHEMA = ROOT / "ui/src/api/openapi.json"
ISOLATED = "PICKET_SCHEMATHESIS_ISOLATED"
# Fixed ports: nothing else runs in the network namespace.
DNS_PORT, HTTPS_PORT, EDGE_PORT = 5300, 8099, 5335

# These end the session, need a WebSocket or change how Core is reached.
EXCLUDED = ("signIn", "getSession", "signOut", "changePassword", "uiEvents", "rotateLanca", "downloadBackup",
            "putSettings")
CHECKS = "not_a_server_error,status_code_conformance,content_type_conformance,response_schema_conformance"
# Runs reach 211 or 212 of the 223 operations tested (December 2026). Most of the
# rest need what the sample data lacks, such as a UniFi client, an edge release or a DNSSEC failure. Broken sample data
# loses many more: without any, only about 140 succeed.
MIN_SUCCEEDED = 200


def isolate(program: str, *args: str) -> None:
    """Runs this program again with loopback as its only network.

    An empty /run hides the host's Unix sockets, such as a DNS resolver's, which a network
    namespace doesn't. The instance is kept there too: Core's many writes needn't wait for a disk.
    It has a host name of its own, which an edge tells Core. The edge gives the files it makes as root
    to picket. Only id 0 exists here, so picket has it."""
    if os.environ.get(ISOLATED):
        if [name for _, name in socket.if_nameindex()] != ["lo"]:
            sys.exit("run.py: this network namespace has more than loopback")
        return
    setup = """set -e
hostname picket.home.arpa
ip link set lo up
mount -t tmpfs tmpfs /run
printf '127.0.0.1 localhost picket.home.arpa\\n' > /run/hosts
mount --bind /run/hosts /etc/hosts
for db in passwd group; do
    { cat /etc/$db; echo picket:x:0:0::/:/bin/false; } > /run/$db
    mount --bind /run/$db /etc/$db
done
exec "$@"
"""
    os.environ[ISOLATED] = "1"
    os.execvp("unshare", ["unshare", "--map-root-user", "--net", "--uts", "--mount", "sh", "-c", setup, "sh",
                          sys.executable, program, *args])


class Dns(socketserver.BaseRequestHandler):
    """Answers every name with 192.0.2.80."""

    def handle(self) -> None:
        packet, server = self.request
        question = packet[12 : packet.index(b"\0", 12) + 5]
        is_a = question[-4:-2] == b"\0\1"
        answer = struct.pack(">3HIH4B", 0xC00C, 1, 1, 60, 4, 192, 0, 2, 80) if is_a else b""
        header = packet[:2] + struct.pack(">5H", 0x8180, 1, int(is_a), 0, 0)
        server.sendto(header + question + answer, self.client_address)


class Web(http.server.BaseHTTPRequestHandler):
    """Serves a blocklist at every path but `/risk/`, which answers lookups."""

    def do_GET(self) -> None:
        risk = self.path.startswith("/risk/")
        body = b'{"risk": 8}' if risk else b"||downloaded.example^\n||shared.example^\n"
        self.send_response(200)
        self.send_header("Content-Type", "application/json" if risk else "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_: object) -> None:
        """No line for each request."""


def start_servers(work: Path) -> str:
    """Starts the DNS and HTTPS servers. Returns the certificate that verifies the second."""
    cert, key = work / "web.crt", work / "web.key"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
                    "-subj", "/CN=lists", "-addext", "subjectAltName=IP:127.0.0.1", "-addext", "basicConstraints=critical,CA:FALSE",
                    "-days", "2", "-keyout", key, "-out", cert], check=True, capture_output=True)
    web = http.server.ThreadingHTTPServer(("127.0.0.1", HTTPS_PORT), Web)
    tls = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    tls.load_cert_chain(cert, key)
    web.socket = tls.wrap_socket(web.socket, server_side=True)
    dns = socketserver.ThreadingUDPServer(("127.0.0.1", DNS_PORT), Dns)
    for server in (web, dns):
        threading.Thread(target=server.serve_forever, daemon=True).start()
    return cert.read_text()


def output(*command: object) -> str:
    return subprocess.run([str(c) for c in command], check=True, stdout=subprocess.PIPE, text=True).stdout


def start(log: Path, *command: object, **env: str) -> subprocess.Popen[bytes]:
    with log.open("wb") as stream:
        return subprocess.Popen([str(c) for c in command], stdout=stream, stderr=stream,
                                env={**os.environ, "PICKET_CLOCK_SYNCED": "1", "NO_COLOR": "1", **env})


def start_core(processes: list, binary: Path, data: Path, log: Path) -> Api:
    """Creates an instance, starts it and signs in."""
    password = output(binary, "init", "--data-dir", data).split()[-1]
    return run_core(processes, binary, data, log, password)


def run_core(processes: list, binary: Path, data: Path, log: Path, password: str) -> Api:
    """Starts an instance and signs in."""
    core = start(log, binary, "run", "--data-dir", data)
    processes.append(core)
    api = Api(str(data / "lanca/ca.crt"))

    def healthy() -> bool:
        if core.poll() is not None:
            raise RuntimeError(f"Core exited with {core.returncode}")
        try:
            return api.http.get(ORIGIN + "/healthz", verify=api.ca, timeout=5).ok
        except OSError:
            return False

    wait_for("Core", healthy)
    api.sign_in(password)
    return api


def start_edges(processes: list, binary: Path, identity: str, work: Path, out: Path) -> tuple[str, dict[str, str]]:
    """Starts a UniFi controller and two edges: one to connect, one that keeps asking to join.

    Returns the first edge's key and what Core needs to connect it to the controller."""
    controller = subprocess.Popen([binary, "controller"], stdout=subprocess.PIPE, text=True)
    processes.append(controller)
    connection = json.loads(controller.stdout.readline())
    config = work / "edge.json"
    config.write_text(json.dumps({"core_url": "https://127.0.0.1:7443", "core_key": identity, "updates_enabled": False}))
    keys = []
    for i in range(2):
        dirs = ("--config", config, "--data-dir", work / f"edge{i}", "--runtime-dir", work / f"run{i}")
        keys.append(output(binary, "key", *dirs).strip())
        processes.append(start(out / f"edge{i}.log", binary, "run", *dirs, PICKET_TEST_DNS=f"127.0.0.1:{EDGE_PORT + i}"))
    return keys[0], connection


def stop(processes: list[subprocess.Popen]) -> None:
    for process in reversed(processes):
        process.terminate()
    hung = []
    for process in processes:
        try:
            process.wait(timeout=30)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
            hung.append(str(process.args))
    if hung:
        raise RuntimeError(f"still running 30 s after SIGTERM: {'; '.join(hung)}")


def run_schemathesis(api: Api, run: dict, seed: int, seconds: int, work: Path, out: Path) -> tuple[int, int]:
    """Returns Schemathesis's exit status and the number of operations that succeeded."""
    succeeded = out / "succeeded.txt"
    succeeded.write_text("")
    run_file = work / "run.json"
    run_file.write_text(json.dumps({
        **run, "ca": api.ca, "cookie": api.cookie, "headers": api.headers, "seed": seed, "succeeded": str(succeeded),
    }))
    print(f"Seed {seed}: repeat with SCHEMATHESIS_SEED={seed}", flush=True)
    report = out / "junit-operations.xml"
    report.unlink(missing_ok=True)
    status = subprocess.run(
        ["st", "--config-file", HERE / "schemathesis.toml", "run", SCHEMA, "--url", ORIGIN, "--tls-verify", api.ca, "--header", f"Cookie: {api.cookie}",
         *(x for operation in EXCLUDED for x in ("--exclude-operation-id", operation)),
         "--checks", CHECKS, "--phases", "coverage,fuzzing", "--continue-on-failure", "--warnings", "off",
         "--seed", str(seed), "--max-time", str(seconds), "--generation-database", "none",
         "--report", "junit", "--report-junit-path", report],
        check=False, cwd=work,
        env={**os.environ, "PYTHONPATH": str(HERE), "SCHEMATHESIS_HOOKS": "hooks", "PICKET_RUN": str(run_file)},
    ).returncode
    # 1 means that it found failures, which its report names.
    if status not in (0, 1) or not report.exists():
        raise RuntimeError(f"Schemathesis ended with status {status} before it finished")
    return status, len(succeeded.read_text().splitlines())


def test(out: Path) -> int:
    core = Path(os.environ.get("PICKET_CORE_BIN", ROOT / "target/ci/picket-core")).resolve()
    edge_binary = Path(os.environ.get("PICKET_TEST_EDGE_BIN", ROOT / "target/ci/picket-test-edge")).resolve()
    seed = int(os.environ.get("SCHEMATHESIS_SEED") or secrets.randbelow(2**32))
    seconds = int(os.environ.get("SCHEMATHESIS_SECONDS", "600"))
    processes: list[subprocess.Popen] = []
    with tempfile.TemporaryDirectory(dir="/run") as tmp:
        work = Path(tmp)
        try:
            ca = start_servers(work)
            api = start_core(processes, core, work / "core", out / "core.log")
            samples = add_objects(api, ca, DNS_PORT, HTTPS_PORT)
            identity = output(core, "identity", "--data-dir", work / "core").strip()
            key, controller = start_edges(processes, edge_binary, identity, work, out)
            edge = connect_edge(api, key, controller)
            send_queries(api, EDGE_PORT)
            run = {"samples": samples, "edge": edge, "controller": controller}
            status, succeeded = run_schemathesis(api, run, seed, seconds, work, out)
        finally:
            stop(processes)
    print(f"{succeeded} operations succeeded at least once; at least {MIN_SUCCEEDED} must")
    if succeeded < MIN_SUCCEEDED:
        raise RuntimeError(f"only {succeeded} operations ever succeeded, not {MIN_SUCCEEDED}: is the sample data broken?")
    return status


def write_report(path: Path, problem: str) -> None:
    """A JUnit report of one test for what Schemathesis's own report doesn't cover, so that CI's
    test report opens an issue for that too."""
    suite = ET.Element("testsuite", name="schemathesis", tests="1", failures=str(int(bool(problem))))
    case = ET.SubElement(suite, "testcase", classname="schemathesis", name="sample data lets most operations succeed")
    if problem:
        ET.SubElement(case, "failure", message=problem)
    ET.ElementTree(suite).write(path)


def main() -> int:
    isolate(__file__)
    out = Path(os.environ.get("SCHEMATHESIS_OUT", ROOT / "target/schemathesis")).resolve()
    out.mkdir(parents=True, exist_ok=True)
    problem = ""
    try:
        return test(out)
    except Exception as e:
        problem = f"{type(e).__name__}: {e}"
        raise
    finally:
        write_report(out / "junit-run.xml", problem)


if __name__ == "__main__":
    sys.exit(main())
