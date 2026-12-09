"""A forwarding proxy for the runner image's proxy test (proxy-test.sh): HTTP CONNECT or SOCKS5,
without authentication. Usage: test-proxy.py http|socks5 PORT."""
import asyncio
import socket
import struct
import sys


async def pipe(reader, writer):
    try:
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
    finally:
        writer.close()


async def http_connect(reader, writer):
    head = await reader.readuntil(b"\r\n\r\n")
    method, authority, _ = head.split(b"\r\n", 1)[0].decode().split(" ", 2)
    if method != "CONNECT":
        writer.write(b"HTTP/1.1 405 Method Not Allowed\r\n\r\n")
        return None
    host, port = authority.rsplit(":", 1)
    return host.strip("[]"), int(port), b"HTTP/1.1 200 Connection established\r\n\r\n"


async def socks5(reader, writer):
    _, n = await reader.readexactly(2)
    await reader.readexactly(n)
    writer.write(b"\x05\x00")
    _, _, _, atyp = await reader.readexactly(4)
    if atyp == 1:
        host = socket.inet_ntoa(await reader.readexactly(4))
    elif atyp == 3:
        host = (await reader.readexactly((await reader.readexactly(1))[0])).decode()
    elif atyp == 4:
        host = socket.inet_ntop(socket.AF_INET6, await reader.readexactly(16))
    else:
        return None
    (port,) = struct.unpack("!H", await reader.readexactly(2))
    return host, port, b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00"


async def handle(reader, writer, kind):
    try:
        dest = await (http_connect if kind == "http" else socks5)(reader, writer)
        if dest is None:
            return
        host, port, ok = dest
        up_reader, up_writer = await asyncio.open_connection(host, port)
        print(f"{kind}: tunnel to {host}:{port}", flush=True)
        writer.write(ok)
        await writer.drain()
        await asyncio.gather(pipe(reader, up_writer), pipe(up_reader, writer))
    except asyncio.IncompleteReadError as e:
        if e.partial:  # not a health check's bare connection
            print(f"{kind}: {e!r}", flush=True)
    except (OSError, ValueError) as e:
        print(f"{kind}: {e!r}", flush=True)
    finally:
        writer.close()


async def main():
    kind, port = sys.argv[1], int(sys.argv[2])
    server = await asyncio.start_server(lambda r, w: handle(r, w, kind), "0.0.0.0", port)
    async with server:
        await server.serve_forever()


asyncio.run(main())
