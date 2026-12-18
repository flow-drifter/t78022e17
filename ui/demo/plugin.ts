// `npm run demo`: the UI against seeded data instead of a core (DESIGN §10). A Vite plugin, used
// only in demo mode, that answers the UI API from memory and serves the events WebSocket. For
// screenshots and manual review; never part of the build core embeds.
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import type { IncomingMessage, ServerResponse } from "node:http";
import type { Duplex } from "node:stream";
import path from "node:path";
import type { HttpServer, Plugin } from "vite";
import { handle, uiEvents } from "./api";
import { packagedBuilds } from "./extension";
import { rootFile } from "./network";
import { seed, type DemoState } from "./seed";

const PREFIX = "/api/ui/v1";
const WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
/** UI API request bodies are capped, as core caps them (apps/picket-core/src/web/mod.rs `API_BODY_LIMIT`). */
const BODY_LIMIT = 1024 * 1024;

/** A request's body as read: its JSON (undefined when empty or not JSON), over the limit, or cut off. */
type Body = { json: unknown } | "too_large" | "aborted";

/**
 * Reads a request's body, counting bytes as they arrive (a chunked body too): past the limit the
 * rest is read but not kept. A request cut off before its end settles as aborted.
 */
function readBody(req: IncomingMessage): Promise<Body> {
  return new Promise((resolve) => {
    const chunks: Buffer[] = [];
    let size = 0;
    req.on("data", (c: Buffer) => {
      size += c.length;
      if (size <= BODY_LIMIT) {
        chunks.push(c);
        return;
      }
      chunks.length = 0;
      resolve("too_large");
    });
    req.on("end", () => {
      if (size > BODY_LIMIT) return;
      const text = Buffer.concat(chunks).toString("utf8");
      try {
        resolve({ json: text ? (JSON.parse(text) as unknown) : undefined });
      } catch {
        resolve({ json: undefined });
      }
    });
    // After `end` these change nothing: the read has settled.
    req.on("error", () => resolve("aborted"));
    req.on("close", () => resolve("aborted"));
  });
}

/** Core's answer to a body over the limit; the request is not handled. */
const tooLarge = { status: 413, body: { error: { code: "bad_body", message: "the body is over 1 MiB" } } };

function middleware(state: DemoState, icon: Buffer, iconId: string) {
  return (req: IncomingMessage, res: ServerResponse, next: () => void) => {
    const protocol = "encrypted" in req.socket && req.socket.encrypted ? "https" : "http";
    const url = new URL(req.url ?? "/", `${protocol}://${req.headers.host ?? "demo.invalid"}`);
    if (url.pathname === PREFIX + "/unifi/icons/" + iconId) {
      res.setHeader("content-type", "image/png");
      res.setHeader("cache-control", "private, max-age=3600");
      return void res.end(icon);
    }
    // The LAN CA root, which core serves outside the UI API.
    const root = rootFile(state, url.pathname);
    if (root) {
      res.statusCode = 200;
      res.setHeader("content-type", root.type);
      res.setHeader("cache-control", "no-store");
      res.end(root.body);
      return;
    }
    // A listed extension build, which core serves outside the UI API without a session.
    const name = /^\/browser-extension\/([^/]+)$/.exec(url.pathname)?.[1];
    if (name !== undefined) {
      const b = state.extension().find((x) => x.view.file === name);
      res.statusCode = b ? 200 : 404;
      res.setHeader("cache-control", "no-store");
      if (!b) return void res.end("not found\n");
      res.setHeader("content-type", "application/octet-stream");
      res.end(b.body);
      return;
    }
    if (!url.pathname.startsWith(`${PREFIX}/`)) return next();
    void readBody(req)
      .then((body) => {
        // No one is left to answer.
        if (body === "aborted") return;
        const a = body === "too_large" ? tooLarge : handle(state, req.method ?? "GET", url.pathname.slice(PREFIX.length), url.searchParams, body.json);
        res.statusCode = a.status;
        res.setHeader("cache-control", "no-store");
        // An answer without a body (204) has no content type either.
        if (a.body === undefined) return void res.end();
        res.setHeader("content-type", "application/json");
        // The demo serves its sample downloads alongside the UI.
        if (url.pathname === PREFIX + "/identity" && a.status === 200) {
          const identity = a.body as { services: { downloads: string; root: string } };
          identity.services.downloads = url.origin;
          identity.services.root = url.origin;
        }
        res.end(JSON.stringify(a.body));
      })
      // A handler that throws on an unexpected request answers 500 rather than taking the dev
      // server down with an unhandled rejection.
      .catch((e: unknown) => {
        console.error("demo API:", e);
        if (res.headersSent) return void res.destroy();
        res.statusCode = 500;
        res.setHeader("cache-control", "no-store");
        res.end();
      });
  };
}

/** How often the demo sends the events its builds give. */
const EVENTS_MS = 500;

/** One unmasked WebSocket text frame (RFC 6455 §5.2), as a server sends it. */
function textFrame(text: string): Buffer {
  const payload = Buffer.from(text, "utf8");
  const n = payload.length;
  // FIN and the text opcode, then the length: in 7 bits, or 126 and 16 bits, or 127 and 64 bits.
  if (n < 126) return Buffer.concat([Buffer.from([0x81, n]), payload]);
  if (n <= 0xffff) {
    const head = Buffer.from([0x81, 126, 0, 0]);
    head.writeUInt16BE(n, 2);
    return Buffer.concat([head, payload]);
  }
  const head = Buffer.from([0x81, 127, 0, 0, 0, 0, 0, 0, 0, 0]);
  head.writeBigUInt64BE(BigInt(n), 2);
  return Buffer.concat([head, payload]);
}

/**
 * Accepts the UI's events socket and keeps it open while the page is there, so the page shows
 * "Live", and sends it the events core would send as the demo's builds end (demo/api.ts
 * `uiEvents`). What the page sends is read and dropped, and the socket is closed when the page
 * ends the connection or it fails. Other upgrades (Vite's own) are left alone.
 */
function serveEvents(state: DemoState, httpServer: HttpServer | null) {
  if (!httpServer) return;
  const sockets = new Set<Duplex>();
  httpServer.on("upgrade", (req: IncomingMessage, socket: Duplex) => {
    if (!req.url?.startsWith(`${PREFIX}/events`)) return;
    const key = req.headers["sec-websocket-key"];
    if (typeof key !== "string") return socket.destroy();
    const accept = createHash("sha1").update(key + WS_GUID).digest("base64");
    // eslint-disable-next-line no-restricted-syntax -- a network socket, not a document
    socket.write(`HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`);
    sockets.add(socket);
    socket.on("end", () => socket.end());
    socket.on("close", () => sockets.delete(socket));
    socket.on("error", () => socket.destroy());
    socket.resume();
  });
  const timer = setInterval(() => {
    for (const event of uiEvents(state)) {
      const frame = textFrame(JSON.stringify(event));
      // eslint-disable-next-line no-restricted-syntax -- a network socket, not a document
      for (const socket of sockets) if (socket.writable) socket.write(frame);
    }
  }, EVENTS_MS);
  // The dev server exits on its own; the timer goes with it.
  timer.unref();
  httpServer.on("close", () => clearInterval(timer));
}

export function picketDemo(): Plugin {
  const fixtures = {
    ...(JSON.parse(readFileSync(path.resolve(__dirname, "../src/test/fixtures/w5.json"), "utf8")) as Record<string, unknown>),
    ...(JSON.parse(readFileSync(path.resolve(__dirname, "../src/test/fixtures/core.json"), "utf8")) as Record<string, unknown>),
    // Core's catalogue of alert kinds (each kind's area, what it is raised from, whether it keeps evidence), as a real core answered it.
    "/alert-kinds": JSON.parse(readFileSync(path.resolve(__dirname, "../src/test/fixtures/alert-kinds.json"), "utf8")) as unknown,
  };
  const icon = readFileSync(path.resolve(__dirname, "console.png"));
  const iconId = createHash("sha256").update(icon).digest("hex");
  const state = seed(fixtures, Date.now(), iconId);
  // The archives `npm run package` leaves in browser-extension/dist, when there are any.
  const dist = path.resolve(__dirname, "../../browser-extension/dist");
  state.extension = () => packagedBuilds(dist);
  return {
    name: "picket-demo",
    configureServer(server) {
      server.middlewares.use(middleware(state, icon, iconId));
      serveEvents(state, server.httpServer);
    },
    configurePreviewServer(server) {
      server.middlewares.use(middleware(state, icon, iconId));
      serveEvents(state, server.httpServer);
    },
  };
}
