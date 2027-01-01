import { EDGE_CABIN } from "../demo/ids";
// Every GET route the simulator answers, against Core's OpenAPI document: missing, wrong and unknown fields, and
// numbers, addresses and list lengths out of bounds. The widths of whole numbers and `uniqueItems` are left out.
import fixtures from "virtual:review-data";
import { describe, expect, it, vi } from "vitest";
import doc from "../src/api/openapi.json";
import { checkSchema } from "../src/test/contract";
import { handle } from "../demo/api";
import { SQS_QUEUES } from "../demo/connections";
import { seed, type DemoState } from "../demo/seed";
import { session } from "./model";

type Schema = Record<string, unknown>;

const PREFIX = "/api/ui/v1";
const schemas = doc.components.schemas as unknown as Record<string, Schema>;
const paths = doc.paths as unknown as Record<string, { get?: { responses: Record<string, { content?: Record<string, { schema: Schema }> }> } }>;

function resolve(s: Schema): Schema {
  return typeof s.$ref === "string" ? resolve(schemas[s.$ref.split("/").pop() ?? ""] ?? {}) : s;
}

/** A schema's fields with those of its `allOf` parts, and what it says of others. */
function fieldsOf(schema: Schema): { known: Record<string, Schema>; others: unknown } {
  const s = resolve(schema);
  const parts = ((s.allOf as Schema[] | undefined) ?? []).map(fieldsOf);
  return {
    known: { ...Object.fromEntries(parts.flatMap((p) => Object.entries(p.known))), ...(s.properties as Record<string, Schema> | undefined) },
    others: parts.reduce((o, p) => o ?? p.others, s.additionalProperties),
  };
}

/** The fields of an answer its schema doesn't name; `checkSchema` finds the other errors. */
function unknownFields(schema: Schema, v: unknown, at = ""): string[] {
  const s = resolve(schema);
  if (v === null || typeof v !== "object") return [];
  const variants = (s.oneOf ?? s.anyOf) as Schema[] | undefined;
  if (variants) {
    const match = variants.find((x) => checkSchema(x, v).length === 0);
    return match ? unknownFields(match, v, at) : [];
  }
  if (Array.isArray(v)) return s.items ? v.flatMap((x) => unknownFields(s.items as Schema, x, `${at}[]`)) : [];
  const { known, others } = fieldsOf(s);
  const open = typeof others === "object" && others !== null ? (others as Schema) : null;
  if (Object.keys(known).length === 0 && !open) return [];
  return Object.entries(v).flatMap(([k, x]) => {
    const field = known[k] ?? open;
    if (field) return unknownFields(field, x, `${at}.${k}`);
    return others ? [] : [`${at}.${k}: unknown`];
  });
}

/** The queries of the routes that need one. */
const QUERIES: Record<string, string> = {
  "/bundles/{id}/explain": "name=ads.example.net",
  "/ignore-preview": "feed=hagezi-adblock-light&rule=%7C%7Cads.example.net%5E&bundle=block-common&name=ads.example.net",
  "/metrics": "series=queries&window=24h",
};

/** The ids a path can name, by what comes before them. */
const IDS: Record<string, (s: DemoState) => (string | number | null | undefined)[]> = {
  "/alerts/": (s) => s.alerts.map((a) => a.id),
  "/bundles/": (s) => s.bundles.map((b) => b.def.id),
  "/diagnostics/edges/": (s) => s.edges.map((e) => e.def.id),
  "/edges/": (s) => s.edges.map((e) => e.def.id),
  "/feed-providers/": (s) => (handle(s, "GET", "/feed-providers", new URLSearchParams(), undefined, now).body as { items: { id: string }[] }).items.map((p) => p.id),
  "/feeds/": (s) => s.feeds.map((f) => f.id),
  "/profiles/": (s) => s.profiles.map((p) => p.id),
  "/sqs-queues/": () => SQS_QUEUES.map((q) => q.id),
};

/** The routes the simulator answers: those the console reads. */
const SIMULATED = [
  "/alert-kinds", "/alerts/{id}", "/alerts/{id}/evidence", "/bundle-status", "/bundles/{id}/explain", "/diagnostics/core", "/diagnostics/edges/{id}", "/dnssec/results",
  "/edges/{id}/resolved", "/feed-providers", "/feed-providers/{id}/checks", "/feed-providers/{id}/listing", "/feeds/{id}/checks", "/feeds/{id}/picket-rules", "/feeds/{id}/resolved", "/feeds/{id}/runs",
  "/feeds/{id}/status", "/identity", "/ignore-preview", "/metrics", "/profiles/{id}/resolved", "/queues", "/settings", "/sqs-queues/{id}/status", "/unifi/clients", "/unifi/devices",
  "/unifi/network-policies", "/unifi/networks", "/unifi/status",
] as const;
/** The answers that aren't a 200: an offline edge has no live diagnostics. */
const REFUSED: Record<string, number> = { [`/diagnostics/edges/${EDGE_CABIN}`]: 503 };

type Answer = ReturnType<typeof handle>;

const now = vi.hoisted(() => {
  const at = Date.UTC(2026, 10, 20, 12);
  // The console takes the time when its module loads.
  vi.setSystemTime(at);
  return at;
});
vi.mock("../demo/api", async (original) => {
  const api = await original<typeof import("../demo/api")>();
  return { ...api, handle: vi.fn(api.handle) };
});

/** The state behind a console's session: the one its requests go to. */
function stateOf(dataSet: "basic" | "full"): DemoState {
  vi.mocked(handle).mockClear();
  session(dataSet).read();
  const [first] = vi.mocked(handle).mock.calls;
  if (!first) throw new Error("The session made no request");
  vi.mocked(handle).mockClear();
  return first[0];
}

describe.each([["simulator", () => seed(structuredClone(fixtures), now)], ["console", () => stateOf("basic")], ["console with Full data", () => stateOf("full")]] as const)("the answers of the %s", (_, make) => {
  const state = make();
  const get = (path: string, query = "") => handle(state, "GET", path, new URLSearchParams(query), undefined, now);
  /** Whether the simulator has no such route, as opposed to no such record. */
  const absent = (template: string, { status, body }: Answer) =>
    status === 404 && (!template.includes("{") || (body as { error: { message: string } }).error.message === "no such UI API endpoint");

  /** The paths of a route: one for each record its id can name. */
  function targets(template: string): string[] {
    const [before = "", after] = template.split("{id}");
    if (after === "/picket-rules") return state.feeds.filter((f) => f.picket).map((f) => `${before}${f.id}${after}`);
    return after === undefined ? [template] : (IDS[before]?.(state) ?? ["x"]).map((id) => before + encodeURIComponent(String(id)) + after);
  }

  const routes = Object.entries(paths).flatMap(([full, { get: op }]) => {
    const schemaOf = (status: string) => op?.responses[status]?.content?.["application/json"]?.schema;
    return schemaOf("200") ? [{ template: full.slice(PREFIX.length), schemaOf }] : [];
  });

  it("covers the simulated routes", () => {
    const simulated = routes.map((r) => r.template).filter((t) => !targets(t).every((path) => absent(t, get(path, QUERIES[t]))));
    expect(simulated).toEqual(SIMULATED);
  });

  it.each(routes.filter((r) => (SIMULATED as readonly string[]).includes(r.template)))("$template matches Core's schema", ({ template, schemaOf }) => {
    const asked = targets(template);
    expect(asked).not.toEqual([]);
    const errors = asked.flatMap((path) => {
      const { status, body } = get(path, QUERIES[template]);
      if (status !== (REFUSED[path] ?? 200)) return [`${path} answers ${status}`];
      const schema = schemaOf(String(status));
      if (!schema) return [`${path} has no schema for ${status}`];
      const sent: unknown = JSON.parse(JSON.stringify(body));
      return [...checkSchema(schema, sent, ""), ...unknownFields(schema, sent)];
    });
    expect([...new Set(errors.map((e) => e.replace(/\[\d+\]/g, "[]")))]).toEqual([]);
  });
});
