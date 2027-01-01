// Answers a request of the console from the simulated Core.
import type { Core } from "./core";
import { FileAnswer, Refusal, statusOf, type Call, type Handler, type RouteName, type Routes } from "./routes";

const PREFIX = "/api/ui/v1";

interface Compiled {
  name: RouteName;
  method: string;
  segments: string[];
}

/** What the page works with even while its reads fail: who is signed in, and how the console looks. */
const ALWAYS_READ = new Set<RouteName>(["GET /session", "GET /identity", "GET /account"]);

/** What a browser without a session can do. */
const SIGNED_OUT = new Set<RouteName>(["POST /session", "DELETE /session"]);

/** A request for a route that the simulator doesn't have. The demo's tests fail on it. */
export class UnknownRoute extends Error {}

export class Dispatcher {
  readonly #routes: Partial<Routes>;
  readonly #compiled: Compiled[];

  constructor(routes: Partial<Routes>) {
    this.#routes = routes;
    this.#compiled = (Object.keys(routes) as RouteName[]).map((name) => {
      const [method = "", path = ""] = name.split(" ");
      return { name, method, segments: path.split("/").slice(1) };
    });
  }

  /** The route of a path, with the values in it. A literal segment goes before a parameter. */
  match(method: string, path: string): { name: RouteName; values: Record<string, string> } | undefined {
    const given = path.split("/").slice(1);
    let best: { route: Compiled; literals: number } | undefined;
    for (const route of this.#compiled) {
      if (route.method !== method || route.segments.length !== given.length) continue;
      if (!route.segments.every((s, i) => s.startsWith("{") || s === given[i])) continue;
      const literals = route.segments.filter((s) => !s.startsWith("{")).length;
      if (!best || literals > best.literals) best = { route, literals };
    }
    if (!best) return undefined;
    const values: Record<string, string> = {};
    for (const [i, segment] of best.route.segments.entries()) {
      if (segment.startsWith("{")) values[segment.slice(1, -1)] = decodeURIComponent(given[i] ?? "");
    }
    return { name: best.route.name, values };
  }

  answer(core: Core, method: string, url: URL, body: unknown): Response {
    const path = url.pathname.slice(PREFIX.length);
    const route = url.pathname.startsWith(PREFIX + "/") ? this.match(method, path) : undefined;
    if (!route) throw new UnknownRoute(`The demo has no answer for ${method} ${url.pathname}`);
    try {
      if (!SIGNED_OUT.has(route.name) && !core.areas.system.session.signedIn) throw new Refusal(401, "unauthenticated", "sign in first");
      if (method === "GET" && core.faults.has("reads") && !ALWAYS_READ.has(route.name)) {
        throw new Refusal(503, "unavailable", "the database is busy");
      }
      const call = { path: route.values, query: Object.fromEntries(url.searchParams), body, now: core.now() };
      const handler = this.#routes[route.name] as unknown as Handler<RouteName>;
      return response(route.name, handler(core, call as unknown as Call));
    } catch (error) {
      if (error instanceof Refusal) return refused(error);
      throw error;
    }
  }
}

function response(name: RouteName, answer: unknown): Response {
  if (answer instanceof FileAnswer) {
    const headers = new Headers({ "Content-Type": answer.type });
    if (answer.name) headers.set("Content-Disposition", `attachment; filename="${answer.name}"`);
    return new Response(answer.content, { headers });
  }
  const status = statusOf(name, answer);
  return status === 204 ? new Response(null, { status }) : Response.json(answer, { status });
}

const refused = ({ status, code, message, more }: Refusal) => Response.json({ error: { code, message, ...more } }, { status });

/** A request's body: JSON where it says so, else the file as it is. */
export async function bodyOf(request: Request): Promise<unknown> {
  if (request.method === "GET" || request.method === "DELETE" && !request.headers.has("Content-Type")) return undefined;
  const type = request.headers.get("Content-Type") ?? "";
  // A list to import is text, whatever the page calls the file.
  if (type.startsWith("application/octet-stream") && !new URL(request.url).pathname.endsWith("/import")) return request.blob();
  const text = await request.text();
  if (!type.includes("json")) return text;
  return text ? (JSON.parse(text) as unknown) : undefined;
}
