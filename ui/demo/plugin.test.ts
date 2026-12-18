// The demo plugin on a real HTTP server, as `npm run demo` and its preview serve it: the events
// socket is released when the page goes, and request bodies are bounded as core bounds them.
import http from "node:http";
import net from "node:net";
import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import type { PreviewServer } from "vite";
import { picketDemo } from "./plugin";

/* eslint-disable no-restricted-syntax -- these write to network sockets, not a document */

type Middleware = (req: http.IncomingMessage, res: http.ServerResponse, next: () => void) => void;

const LIMIT = 1024 * 1024;
let cleanup: (() => Promise<void>)[] = [];

afterEach(async () => {
  const done = cleanup.reverse();
  cleanup = [];
  for (const c of done) await c();
});

/** The plugin on a server of its own, with an agent that keeps connections. Closing it waits for every connection to end. */
async function start() {
  const used: Middleware[] = [];
  const server = http.createServer((req, res) => {
    const run = (i: number): void => {
      const m = used[i];
      if (m) return m(req, res, () => run(i + 1));
      res.statusCode = 404;
      res.end();
    };
    run(0);
  });
  const hook = picketDemo().configurePreviewServer;
  if (typeof hook !== "function") throw new Error("the plugin has no preview server hook");
  await hook.call({} as never, { middlewares: { use: (m: Middleware) => used.push(m) }, httpServer: server } as unknown as PreviewServer);
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = (server.address() as AddressInfo).port;
  const agent = new http.Agent({ keepAlive: true });
  let closing: Promise<unknown> | undefined;
  const close = () => {
    agent.destroy();
    return (closing ??= new Promise((resolve) => server.close(resolve)));
  };
  cleanup.push(async () => void (await close()));
  return { server, port, agent, close };
}

/** A request with a body sent whole (with its length) or chunked; the answer's status and JSON. */
function request(at: { port: number; agent: http.Agent }, method: string, path: string, body?: string, chunked = false) {
  return new Promise<{ status: number; json: unknown }>((resolve, reject) => {
    const headers: http.OutgoingHttpHeaders = { "content-type": "application/json" };
    if (body !== undefined && !chunked) headers["content-length"] = Buffer.byteLength(body);
    const req = http.request({ host: "127.0.0.1", port: at.port, agent: at.agent, method, path: `/api/ui/v1${path}`, headers }, (res) => {
      const chunks: Buffer[] = [];
      res.on("data", (c: Buffer) => chunks.push(c));
      res.on("end", () => {
        const text = Buffer.concat(chunks).toString("utf8");
        resolve({ status: res.statusCode ?? 0, json: text ? (JSON.parse(text) as unknown) : undefined });
      });
    });
    req.on("error", reject);
    if (body !== undefined && chunked) {
      // Two chunks, so the count spans them.
      req.write(body.slice(0, 1000));
      req.end(body.slice(1000));
    } else req.end(body);
  });
}

/** An open socket to the events endpoint (or `path`) once its upgrade is answered, with what came back. */
async function upgrade(port: number, path = "/api/ui/v1/events", until = "\r\n\r\n") {
  const socket = net.connect(port, "127.0.0.1");
  cleanup.push(async () => void socket.destroy());
  const ended = new Promise<void>((resolve) => socket.once("end", resolve));
  const closed = new Promise<void>((resolve) => socket.once("close", () => resolve()));
  socket.on("error", () => {});
  socket.write(`GET ${path} HTTP/1.1\r\nHost: demo\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n`);
  let head = "";
  await new Promise<void>((resolve) => {
    const read = (c: Buffer) => {
      head += c.toString("latin1");
      if (!head.includes(until)) return;
      socket.off("data", read);
      resolve();
    };
    socket.on("data", read);
  });
  return { socket, head, ended, closed };
}

/** The server's open connections. */
const connections = (server: http.Server) => new Promise<number>((resolve, reject) => server.getConnections((e, n) => (e ? reject(e) : resolve(n))));

/** A profile's create body, padded with spaces to `size` bytes. */
const profile = (id: string, size?: number) => {
  const json = JSON.stringify({ id, name: id });
  return size === undefined ? json : json.padEnd(size);
};

describe("the demo's events socket", () => {
  it("stays open while the page is idle and closes when the page closes it", async () => {
    const at = await start();
    const events = await upgrade(at.port);
    expect(events.head).toMatch(/^HTTP\/1\.1 101 /);
    // Idle while the page makes its other requests: the socket stays.
    expect((await request(at, "GET", "/session")).status).toBe(200);
    expect(events.socket.destroyed).toBe(false);
    expect(await connections(at.server)).toBe(2);
    // A masked close frame, then the end of the connection: the demo ends its side too.
    events.socket.write(Buffer.from([0x88, 0x80, 1, 2, 3, 4]));
    events.socket.end();
    await events.ended;
    await events.closed;
  });

  it.each(["destroy", "resetAndDestroy"] as const)("is released when the page goes without closing it (%s)", async (how) => {
    const at = await start();
    const events = await upgrade(at.port);
    events.socket[how]();
    await events.closed;
    // Closing the server waits for every connection to end, the events socket's included.
    await at.close();
    expect(await connections(at.server)).toBe(0);
  });

  it("leaves other upgrades to whoever handles them", async () => {
    const at = await start();
    // Vite's own socket, answered by its own handler after the demo's.
    at.server.on("upgrade", (req: http.IncomingMessage, socket: net.Socket) => {
      if (req.url === "/vite-hmr") socket.end("HTTP/1.1 101 Switching Protocols\r\nX-Handler: vite\r\n\r\n");
    });
    const other = await upgrade(at.port, "/vite-hmr", "X-Handler: vite\r\n\r\n");
    expect(other.head).not.toContain("Sec-WebSocket-Accept");
    await other.closed;
  });
});

describe("the demo's request bodies", () => {
  it("are taken up to 1 MiB, sent whole or chunked", async () => {
    const at = await start();
    const exact = profile("at-limit", LIMIT);
    expect(Buffer.byteLength(exact)).toBe(LIMIT);
    expect((await request(at, "POST", "/profiles", exact)).status).toBe(201);
    expect((await request(at, "POST", "/profiles", profile("chunked-at-limit", LIMIT), true)).status).toBe(201);
  });

  it("are refused one byte over 1 MiB without being handled", async () => {
    const at = await start();
    for (const chunked of [false, true]) {
      const id = chunked ? "chunked-over" : "over";
      const over = await request(at, "POST", "/profiles", profile(id, LIMIT + 1), chunked);
      expect(over).toEqual({ status: 413, json: { error: { code: "bad_body", message: "the body is over 1 MiB" } } });
      expect((await request(at, "GET", `/profiles/${id}`)).status).toBe(404);
    }
    // The next request on the server is answered as usual.
    expect((await request(at, "POST", "/profiles", profile("after"))).status).toBe(201);
    expect((await request(at, "GET", "/profiles/after")).status).toBe(200);
  });

  it("cut off before their end are not handled", async () => {
    const at = await start();
    const body = profile("cut");
    // The whole JSON is sent, but the body was to be one byte longer: it never ends.
    await new Promise<void>((resolve) => {
      const req = http.request({ host: "127.0.0.1", port: at.port, method: "POST", path: "/api/ui/v1/profiles", headers: { "content-type": "application/json", "content-length": Buffer.byteLength(body) + 1 } });
      req.on("error", () => resolve());
      req.on("close", () => resolve());
      req.write(body, () => req.destroy());
    });
    expect((await request(at, "GET", "/profiles/cut")).status).toBe(404);
    expect((await request(at, "POST", "/profiles", body)).status).toBe(201);
    expect((await request(at, "GET", "/profiles/cut")).status).toBe(200);
  });
});
