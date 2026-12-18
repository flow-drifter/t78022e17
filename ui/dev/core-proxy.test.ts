// The development proxy's target: which settings it accepts, and that on a real Vite server each
// route (the events WebSocket included) verifies a remote core's certificate and host name while
// a loopback address keeps the local test instance's exception.
import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import type { AddressInfo } from "node:net";
import os from "node:os";
import path from "node:path";
import tls from "node:tls";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import { createServer, type ViteDevServer } from "vite";
import { coreProxy, coreTarget, DEFAULT_CORE_URL } from "./core-proxy";

/* eslint-disable no-restricted-syntax -- these write to network sockets, not a document */

describe("coreTarget", () => {
  it.each([
    [undefined, DEFAULT_CORE_URL, false],
    ["https://127.0.0.1:8443", "https://127.0.0.1:8443", false],
    ["https://127.0.0.1:18443/", "https://127.0.0.1:18443", false],
    ["https://127.1.2.3:8443", "https://127.1.2.3:8443", false],
    ["https://[::1]:8443", "https://[::1]:8443", false],
    ["https://[0:0:0:0:0:0:0:1]:8443", "https://[::1]:8443", false],
    ["http://127.0.0.1:8080", "http://127.0.0.1:8080", false],
    ["https://192.0.2.10:8443", "https://192.0.2.10:8443", true],
    ["https://[fdab:cdef:1234::10]:8443", "https://[fdab:cdef:1234::10]:8443", true],
    ["https://[::ffff:127.0.0.1]:8443", "https://[::ffff:7f00:1]:8443", true],
    ["https://core.home.arpa:8443", "https://core.home.arpa:8443", true],
    ["https://localhost:8443", "https://localhost:8443", true],
    ["https://127.example.com:8443", "https://127.example.com:8443", true],
    ["https://127.0.0.1.example.com", "https://127.0.0.1.example.com", true],
  ])("%s goes to %s, verified: %s", (value, origin, verify) => {
    expect(coreTarget(value)).toEqual({ origin, verify });
  });

  it.each([
    ["", /must start with https:\/\//],
    ["https://", /not a URL/],
    ["core.home.arpa:8443", /must start with https:\/\//],
    ["https:core.home.arpa", /must start with https:\/\//],
    ["http:127.1", /must start with https:\/\//],
    ["ftp://core.home.arpa", /must start with https:\/\//],
    ["https://core.home.arpa:8443/api", /no path, query or fragment/],
    ["https://core.home.arpa:8443/?x=1", /no path, query or fragment/],
    ["https://admin:secret@core.home.arpa:8443", /must not hold a user name or password/],
    ["http://core.home.arpa:8443", /plain HTTP/],
    ["http://localhost:8443", /plain HTTP/],
    ["http://192.0.2.10:8443", /plain HTTP/],
  ])("refuses %j", (value, message) => {
    expect(() => coreTarget(value)).toThrow(message);
  });

  it("never repeats a password it refuses", () => {
    expect(() => coreTarget("https://admin:secret@core.home.arpa:8443")).toThrow(/^(?!.*secret)/);
    expect(() => coreTarget("https://admin:secret@[bad")).toThrow(/^(?!.*secret)/);
  });
});

// --- the proxy on a Vite server, in front of a fake core ---------------------------------------

let dir = "";
const pem = (name: string) => fs.readFileSync(path.join(dir, name), "utf8");
const defaultCAs = tls.getCACertificates("default");

/** A CA, and certificates from it for `localhost` and for another name. */
beforeAll(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), "core-proxy-"));
  const openssl = (...args: string[]) => execFileSync("openssl", args, { cwd: dir, stdio: "pipe" });
  const key = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes"];
  openssl("req", "-x509", ...key, "-keyout", "ca.key", "-out", "ca.crt", "-subj", "/CN=dev proxy test CA", "-days", "2", "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign");
  for (const name of ["localhost", "other.example"]) {
    fs.writeFileSync(path.join(dir, `${name}.ext`), `subjectAltName=DNS:${name}\nextendedKeyUsage=serverAuth\n`);
    openssl("req", "-new", ...key, "-keyout", `${name}.key`, "-out", `${name}.csr`, "-subj", `/CN=${name}`);
    openssl("x509", "-req", "-in", `${name}.csr`, "-CA", "ca.crt", "-CAkey", "ca.key", "-days", "2", "-extfile", `${name}.ext`, "-out", `${name}.crt`);
  }
});
afterAll(() => {
  fs.rmSync(dir, { recursive: true, force: true });
});

let cleanup: (() => Promise<void>)[] = [];
afterEach(async () => {
  tls.setDefaultCACertificates(defaultCAs);
  const done = cleanup.reverse();
  cleanup = [];
  for (const c of done) await c();
});

/** A fake core on 127.0.0.1 with `name`'s certificate: it answers each request and WebSocket with the path and Origin it got. */
async function fakeCore(name: string) {
  const seen: string[] = [];
  const server = https.createServer({ key: pem(`${name}.key`), cert: pem(`${name}.crt`) }, (req, res) => {
    seen.push(req.url ?? "");
    res.setHeader("content-type", "application/json");
    res.end(JSON.stringify({ path: req.url, origin: req.headers.origin ?? null }));
  });
  server.on("upgrade", (req: http.IncomingMessage, socket: import("node:stream").Duplex) => {
    seen.push(req.url ?? "");
    const accept = crypto
      .createHash("sha1")
      .update(`${String(req.headers["sec-websocket-key"])}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
      .digest("base64");
    socket.write(`HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`);
    const text = Buffer.from(JSON.stringify({ path: req.url, origin: req.headers.origin ?? null }));
    socket.end(Buffer.concat([Buffer.from([0x81, text.length]), text]));
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  cleanup.push(
    () =>
      new Promise((resolve) => {
        server.closeAllConnections();
        server.close(() => {
          resolve();
        });
      }),
  );
  return { port: (server.address() as AddressInfo).port, seen };
}

/** A Vite dev server proxying to `target` as `npm run dev` does. */
async function vite(target: string): Promise<string> {
  const server: ViteDevServer = await createServer({
    configFile: false,
    root: dir,
    logLevel: "silent",
    optimizeDeps: { noDiscovery: true, include: [] },
    server: { host: "127.0.0.1", port: 0, strictPort: false, hmr: false, watch: null, proxy: coreProxy(coreTarget(target)) },
  });
  await server.listen();
  cleanup.push(() => server.close());
  const address = server.httpServer?.address() as AddressInfo;
  return `127.0.0.1:${address.port}`;
}

/** What each route answers through the proxy at `at`: the status and body, or the socket's first message. */
async function routes(at: string) {
  const request = (method: string, p: string) =>
    new Promise<{ status: number; body: string }>((resolve, reject) => {
      // A page sends its Origin with a mutation; core sees its own.
      const headers = method === "GET" ? {} : { origin: `http://${at}`, "x-picket-ui": "1" };
      const r = http.request(`http://${at}${p}`, { method, headers }, (res) => {
        let body = "";
        res.on("data", (c: Buffer) => (body += c.toString()));
        res.on("end", () => {
          resolve({ status: res.statusCode ?? 0, body });
        });
      });
      r.on("error", reject);
      r.end();
    });
  // A WebSocket upgrade: core's first message, else the status or error the proxy ended it with.
  const socket = new Promise<string>((resolve) => {
    const r = http.request(`http://${at}/api/ui/v1/events`, {
      headers: { connection: "Upgrade", upgrade: "websocket", "sec-websocket-version": "13", "sec-websocket-key": crypto.randomBytes(16).toString("base64"), origin: `http://${at}` },
    });
    r.on("upgrade", (_res, s, head) => {
      let buf = head;
      const frame = () => {
        if (buf.length >= 2 && buf.length >= 2 + (buf[1] ?? 0)) {
          resolve(buf.subarray(2, 2 + (buf[1] ?? 0)).toString());
          s.destroy();
        }
      };
      s.on("data", (d: Buffer) => {
        buf = Buffer.concat([buf, d]);
        frame();
      });
      s.on("close", () => {
        resolve("closed");
      });
      frame();
    });
    r.on("response", (res) => {
      resolve(`status ${res.statusCode ?? 0}`);
      res.resume();
    });
    r.on("error", (e) => {
      resolve(`error ${e.message}`);
    });
    r.end();
  });
  return {
    signIn: await request("POST", "/api/ui/v1/session"),
    identity: await request("GET", "/api/ui/v1/identity"),
    events: await socket,
  };
}

/** Every route reached `core` at `origin`, the Origin rewritten to core's own. */
function expectReached(r: Awaited<ReturnType<typeof routes>>, origin: string) {
  expect(r.signIn).toEqual({ status: 200, body: JSON.stringify({ path: "/api/ui/v1/session", origin }) });
  expect(r.identity).toEqual({ status: 200, body: JSON.stringify({ path: "/api/ui/v1/identity", origin: null }) });
  expect(r.events).toBe(JSON.stringify({ path: "/api/ui/v1/events", origin }));
}

describe("the proxy", () => {
  it("keeps the certificate exception for a loopback address", async () => {
    const core = await fakeCore("localhost");
    const at = await vite(`https://127.0.0.1:${core.port}`);
    expectReached(await routes(at), `https://127.0.0.1:${core.port}`);
  });

  it("refuses a remote core whose certificate this machine doesn't trust", async () => {
    const core = await fakeCore("localhost");
    const at = await vite(`https://localhost:${core.port}`);
    const r = await routes(at);
    for (const route of [r.signIn, r.identity]) expect(route.status).toBe(502);
    expect(r.events).toMatch(/^(closed|error)/);
    expect(core.seen).toEqual([]);
  });

  it("reaches a remote core whose certificate a trusted CA issued for its name", async () => {
    tls.setDefaultCACertificates([...defaultCAs, pem("ca.crt")]);
    const core = await fakeCore("localhost");
    const at = await vite(`https://localhost:${core.port}`);
    expectReached(await routes(at), `https://localhost:${core.port}`);
  });

  it("refuses a trusted certificate for another name", async () => {
    tls.setDefaultCACertificates([...defaultCAs, pem("ca.crt")]);
    const core = await fakeCore("other.example");
    const at = await vite(`https://localhost:${core.port}`);
    const r = await routes(at);
    for (const route of [r.signIn, r.identity]) expect(route.status).toBe(502);
    expect(r.events).toMatch(/^(closed|error)/);
    expect(core.seen).toEqual([]);
  });
});
