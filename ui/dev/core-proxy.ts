// `npm run dev` proxies the API and the UI's events WebSocket to a running picket-core named by
// PICKET_CORE_DEV_URL. Its certificate and host name are verified, except for a loopback IP
// address: a local test instance's managed certificate names core, not 127.0.0.1 or ::1.
import net from "node:net";
import type { ProxyOptions } from "vite";

/** The local test instance `npm run dev` proxies to when PICKET_CORE_DEV_URL is unset. */
export const DEFAULT_CORE_URL = "https://127.0.0.1:8443";

/** Where the development proxy sends requests. */
export interface CoreTarget {
  /** Core's origin: what the proxy connects to and the Origin core expects. */
  origin: string;
  /** Whether the proxy verifies core's certificate and host name: false only for a loopback IP address. */
  verify: boolean;
}

/** Whether a URL's hostname is an IP address in 127.0.0.0/8 or ::1. A name, `localhost` included, never is. */
export function isLoopbackAddress(hostname: string): boolean {
  // The URL parser has already normalised the address: `127.1` is `127.0.0.1`, `[0::1]` is `[::1]`.
  if (net.isIPv4(hostname)) return hostname.startsWith("127.");
  return hostname === "[::1]";
}

/** Reads PICKET_CORE_DEV_URL (`value`; the local test instance when unset). Throws a message saying what is wrong. */
export function coreTarget(value: string | undefined): CoreTarget {
  const raw = value ?? DEFAULT_CORE_URL;
  // No message repeats the setting: it may hold a password.
  if (!/^https?:\/\//i.test(raw)) throw new Error("PICKET_CORE_DEV_URL must start with https:// (http:// only for a loopback address)");
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new Error("PICKET_CORE_DEV_URL is not a URL");
  }
  if (url.username || url.password) throw new Error(`PICKET_CORE_DEV_URL for ${url.origin} must not hold a user name or password: sign in on the page`);
  if (url.pathname !== "/" || url.search || url.hash) throw new Error(`PICKET_CORE_DEV_URL must be core's origin, ${url.origin}, with no path, query or fragment`);
  const loopback = isLoopbackAddress(url.hostname);
  if (url.protocol === "http:" && !loopback) {
    throw new Error(
      `PICKET_CORE_DEV_URL ${url.origin} is plain HTTP to a host that isn't a loopback address: use https:// and a name core's certificate holds, from a CA this machine trusts (ui/README.md)`,
    );
  }
  return { origin: url.origin, verify: !loopback };
}

/** The development server's proxy routes to core. */
export function coreProxy(target: CoreTarget): Record<string, ProxyOptions> {
  const route = { target: target.origin, secure: target.verify, changeOrigin: true };
  return {
    "/api/ui/v1/events": {
      ...route,
      ws: true,
      configure: (proxy) => {
        // Core checks that the WebSocket's Origin is its own.
        proxy.on("proxyReqWs", (req) => req.setHeader("origin", target.origin));
      },
    },
    "/api": {
      ...route,
      configure: (proxy) => {
        // Core refuses a mutation, signing in included, whose Origin isn't its own. Its session
        // cookie comes back through the proxy: browsers keep a Secure cookie for http://localhost.
        proxy.on("proxyReq", (req) => {
          if (req.getHeader("origin")) req.setHeader("origin", target.origin);
        });
      },
    },
  };
}
