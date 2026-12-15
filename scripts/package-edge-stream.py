#!/usr/bin/env python3
"""Exercise the installed updater through the edge's actual local stream protocol."""

import json
import socket
import sys
import time
from pathlib import Path


def receive(stream: socket.socket, count: int) -> bytes:
    data = stream.recv(count, socket.MSG_WAITALL)
    if len(data) != count:
        raise RuntimeError("updater closed the stream before the handoff")
    return data


def stream_release(directory: Path, digest: str) -> None:
    binaries = ("picket-edge", "picket-edge-helper", "picket-edge-update")
    deadline = time.monotonic() + 60
    with socket.socket(socket.AF_UNIX) as stream:
        stream.settimeout(30)
        while True:
            try:
                stream.connect("/data/picket/bin/.update.sock")
                break
            except (FileNotFoundError, ConnectionRefusedError, PermissionError):
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.05)
        if receive(stream, 32).hex() != digest:
            raise RuntimeError("unexpected updater manifest")
        for index, name in enumerate(binaries):
            if receive(stream, 1) != bytes([index]):
                raise RuntimeError(f"expected request for {name}")
            with (directory / name).open("rb") as payload:
                stream.sendfile(payload)
            stream.sendall(bytes([index]))
        if receive(stream, 1) != b"\xff":
            raise RuntimeError("expected durable binaries")
        # An unenrolled edge sends a zero policy digest and no bound listeners.
        stream.sendall(bytes(32) + bytes(8))
        if receive(stream, 1) != b"\xff":
            raise RuntimeError("expected durable handoff")


if __name__ == "__main__":
    directory, pending = map(Path, sys.argv[1:])
    stream_release(directory, json.loads(pending.read_text())["blake3"])
