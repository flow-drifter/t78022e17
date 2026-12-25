"""Checks the installed reader of connection names as root on a disposable host.

This stands in for the edge: it opens the edge's socket as the edge's user, and systemd starts the
reader (picket-edge-names.path). Then it checks what the reader may do, that it reports a name from
the kernel's copies of a real connection, that it comes back after faults, and that it ends with
the socket.
"""

import contextlib
import json
import os
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
from pathlib import Path

SOCKET = Path("/run/picket/names.sock")
SERVICE = "picket-edge-names.service"
NAME = "reader-check.example.com"
LOGGERS = [Path("/proc/sys/net/netfilter/nf_log") / family for family in ("2", "10")]
RULE = ["-o", "lo", "-p", "tcp", "--sport", "443", "-j", "NFLOG", "--nflog-group", "880"]
RULES = [RULE, [w.replace("--sport", "--dport") for w in RULE]]


def run(*args: str) -> str:
    return subprocess.run(args, check=True, capture_output=True, text=True).stdout.strip()


def show(prop: str, unit: str = SERVICE) -> str:
    return run("systemctl", "show", "-P", prop, unit)


def expect(what: str, ok: object) -> None:
    if not ok:
        raise SystemExit(f"FAILED: {what}")
    print(f"ok: {what}", flush=True)


def until(what: str, condition, seconds: float = 60) -> None:
    deadline = time.monotonic() + seconds
    while not condition():
        if time.monotonic() >= deadline:
            raise SystemExit(f"FAILED: {what} within {seconds} s")
        time.sleep(0.1)
    print(f"ok: {what}", flush=True)


def suricata() -> list[int]:
    found = subprocess.run(["pgrep", "-f", "^/data/picket/bin/current/suricata "], check=False,
                           capture_output=True, text=True)
    return [int(p) for p in found.stdout.split()]


@contextlib.contextmanager
def as_edge():
    """The other side reads who opened the socket."""
    picket = 880
    os.setegid(picket)
    os.seteuid(picket)
    try:
        yield
    finally:
        os.seteuid(0)
        os.setegid(0)


def accept(listener: socket.socket):
    connection, _ = listener.accept()
    connection.settimeout(60)
    peer = int.from_bytes(connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)[4:8], sys.byteorder)
    expect(f"the reader has a user of systemd's making ({peer})", 61184 <= peer <= 65519)
    reports = connection.makefile()
    expect("it shows that it is alive", "alive" in json.loads(reports.readline()))
    return connection, reports


def client_hello() -> bytes:
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    client = ssl.create_default_context().wrap_bio(incoming, outgoing, server_hostname=NAME)
    with contextlib.suppress(ssl.SSLWantReadError):
        client.do_handshake()
    return outgoing.read()


def connect_once() -> None:
    with socket.create_server(("127.0.0.1", 443)) as server:
        def answer():
            peer, _ = server.accept()
            with peer:
                peer.recv(4096)
                peer.sendall(b"\0")
        thread = threading.Thread(target=answer)
        thread.start()
        with socket.create_connection(("127.0.0.1", 443)) as client:
            client.sendall(client_hello())
            client.recv(1)
        thread.join()


def check_confined(pid: int) -> None:
    lines = Path(f"/proc/{pid}/status").read_text().splitlines()
    status = {key: value for key, value in (line.split(":", 1) for line in lines)}
    net_admin = 1 << 12
    expect("Suricata's only capability is CAP_NET_ADMIN",
           {int(status[c], 16) for c in ("CapEff", "CapPrm", "CapBnd")} == {net_admin})
    expect("its memory is locked", int(status["VmLck"].split()[0]) > 0)
    group = Path("/sys/fs/cgroup") / show("ControlGroup").lstrip("/")
    expect("its memory is limited, without swap",
           [(group / f).read_text().strip() for f in ("memory.max", "memory.swap.max")] == [str(128 << 20), "0"])
    inside = Path(f"/proc/{pid}/root")
    expect("it sees nothing of the edge's", not (inside / "data/picket/etc").exists()
           and not (inside / "data/picket/var").exists() and list((inside / "run/picket").iterdir())
           == [inside / "run/picket/names.sock"])


def main() -> None:
    expect("off: only the path unit is active",
           show("ActiveState") == "inactive" and show("ActiveState", "picket-edge-names.path") == "active"
           and not suricata())
    loggers = [p.read_text() for p in LOGGERS]
    subprocess.run(["modprobe", "-a", "nfnetlink_log", "xt_NFLOG"], check=True)
    with as_edge():
        listener = socket.socket(socket.AF_UNIX)
        listener.bind(str(SOCKET))
        SOCKET.chmod(0o666)
        listener.listen()
    listener.settimeout(60)
    try:
        connection, reports = accept(listener)
        (pid,) = suricata()
        check_confined(pid)

        for rule in RULES:
            run("iptables", "-w", "-t", "mangle", "-A", "OUTPUT", *rule)
        connect_once()
        name = next(r["name"] for r in map(json.loads, reports) if "name" in r)
        expect("it reports the name of a connection", name == {
            "client": "127.0.0.1", "server": "127.0.0.1", "port": 443, "kind": "tls", "name": NAME})
        expect("the journal doesn't have it", NAME not in run("journalctl", "-u", SERVICE, "-b", "--no-pager"))
        expect("the kernel's default loggers are as they were", [p.read_text() for p in LOGGERS] == loggers)

        os.kill(pid, signal.SIGKILL)
        expect("killed, it lets go of the edge", not [r for r in reports if "name" in r])
        connection.close()
        connection, reports = accept(listener)
        run("systemctl", "set-property", "--runtime", SERVICE, "MemoryMax=4M")
        expect("out of memory, it lets go of the edge", not [r for r in reports if "name" in r])
        connection.close()
        run("systemctl", "set-property", "--runtime", SERVICE, "MemoryMax=128M")
        connection, reports = accept(listener)
    finally:
        for rule in RULES:
            subprocess.run(["iptables", "-w", "-t", "mangle", "-D", "OUTPUT", *rule], check=False, capture_output=True)
        SOCKET.unlink()
        run("systemctl", "revert", SERVICE)
    listener.close()
    connection.shutdown(socket.SHUT_RDWR)
    connection.close()
    until("without the socket Suricata ends", lambda: not suricata(), 10)
    until("and so does the service", lambda: show("ActiveState") == "inactive", 30)
    expect("the path unit is ready for the next time", show("ActiveState", "picket-edge-names.path") == "active")
    expect("the kernel's default loggers are as they were", [p.read_text() for p in LOGGERS] == loggers)


if __name__ == "__main__":
    main()
