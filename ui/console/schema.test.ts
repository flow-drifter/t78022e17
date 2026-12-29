// Every GET route the simulator answers, against Core's OpenAPI document: missing, wrong and unknown fields, and
// numbers, addresses and list lengths out of bounds. The widths of whole numbers and `uniqueItems` are left out.
import fixtures from "virtual:review-data";
import { describe, expect, it, vi } from "vitest";
import doc from "../src/api/openapi.json";
import { checkSchema } from "../src/test/contract";
import core from "../src/test/fixtures/core.json";
import wave5 from "../src/test/fixtures/w5.json";
import { handle } from "../demo/api";
import { seed, type DemoState } from "../demo/seed";
import { session } from "./model";

type Schema = Record<string, unknown>;
type Rec = Record<string, unknown>;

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
  "/bundles/{id}/public-suffixes/rules": "feed=manual-block&suffix=example",
  "/metrics": "series=queries&window=24h",
  "/trial-results": "profile=default&bundle=block-social-trial&window=24h",
};

/** Where the ids in a path come from: the list that names the records, and the field it does so in. */
const RECORDS: Record<string, [list: string, field: string]> = {
  "/alerts/{id}": ["/alerts", "id"],
  "/bundles/{id}": ["/bundles", "id"],
  "/devices/{id}": ["/unifi/clients", "id"],
  "/diagnostics/edges/{id}": ["/edges", "id"],
  "/dnssec/results/{id}": ["/dnssec/results", "id"],
  "/edges/{id}": ["/edges", "id"],
  "/feed-providers/{id}": ["/feed-providers", "id"],
  "/feeds/{id}": ["/feeds", "id"],
  "/forward-zones/{id}": ["/forward-zones", "id"],
  "/logs/{id}": ["/alerts/102/evidence", "id"],
  "/lookup-providers/{id}": ["/lookup-providers", "id"],
  "/profiles/{id}": ["/profiles", "id"],
  "/proxies/{id}": ["/proxies", "id"],
  "/queues/{id}": ["/queues", "id"],
  "/sqs-queues/{id}": ["/sqs-queues", "id"],
  "/trust-stores/{id}": ["/trust-stores", "id"],
  "/unifi/controllers/{edge}": ["/unifi/controllers", "edge"],
  "/upstream-groups/{id}": ["/upstream-groups", "id"],
  "/upstreams/{id}": ["/upstreams", "id"],
};

/** The routes the simulator answers. */
const SIMULATED = [
  "/account", "/alert-kinds", "/alerts", "/alerts/{id}", "/alerts/{id}/evidence", "/alerts/{id}/evidence/export", "/attention", "/browser-extension", "/bundle-status",
  "/bundles", "/bundles/{id}", "/bundles/{id}/explain", "/bundles/{id}/safety-findings", "/bundles/{id}/status", "/config-changes", "/config/issues", "/diagnostics/core",
  "/diagnostics/edges/{id}", "/diagnostics/sources", "/dnssec/queue", "/dnssec/results", "/edges", "/edges/pending", "/edges/{id}", "/edges/{id}/resolved",
  "/edges/{id}/status", "/feed-presets", "/feed-provider-status", "/feed-providers", "/feed-providers-review", "/feed-providers/{id}", "/feed-providers/{id}/checks",
  "/feed-providers/{id}/discoveries", "/feed-providers/{id}/listing", "/feed-providers/{id}/resolved", "/feed-providers/{id}/status", "/feed-status", "/feeds",
  "/feeds/{id}", "/feeds/{id}/checks", "/feeds/{id}/resolved", "/feeds/{id}/runs", "/feeds/{id}/runs/{run}", "/feeds/{id}/schedule", "/feeds/{id}/status",
  "/forward-zones", "/forward-zones/{id}", "/identity", "/instance/recovery", "/jobs", "/lookup-modules", "/lookup-providers", "/lookup-providers/{id}",
  "/lookup-providers/{id}/status", "/metrics", "/profiles", "/profiles/{id}", "/profiles/{id}/resolved", "/proxies", "/proxies/{id}", "/queues", "/queues/{id}",
  "/safety-findings", "/secrets", "/session", "/settings", "/sqs-queue-status", "/sqs-queues", "/sqs-queues/{id}", "/sqs-queues/{id}/status", "/temp-allows",
  "/trial-results", "/trust-stores", "/trust-stores/{id}", "/unifi/bindings", "/unifi/clients", "/unifi/controllers", "/unifi/controllers/{edge}", "/unifi/devices",
  "/unifi/known-devices", "/unifi/network-policies", "/unifi/networks", "/unifi/profile-usage", "/unifi/status", "/unifi/writes", "/upstream-group-presets",
  "/upstream-groups", "/upstream-groups/{id}", "/upstream-groups/{id}/resolved", "/upstream-presets", "/upstreams", "/upstreams/{id}", "/upstreams/{id}/resolved",
] as const;
/** The answers that aren't a 200: an offline edge has no live diagnostics. */
const REFUSED: Record<string, number> = { "/diagnostics/edges/e-cabin": 503 };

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
  // The console's fixtures, and those of the simulated routes that no console page reads.
  const unread = Object.fromEntries(["/config-changes", "/safety-findings", "/lookup-providers/q9/status"].map((path) => [path, ({ ...wave5, ...core } as Rec)[path]]));
  const state = make();
  Object.assign(state.fixtures, unread);
  const get = (path: string, query = "") => handle(state, "GET", path, new URLSearchParams(query), undefined, now);
  /** Whether the simulator has no such route, as opposed to no such record. */
  const absent = (template: string, { status, body }: Answer) =>
    status === 404 && (!template.includes("{") || (body as { error: { message: string } }).error.message === "no such UI API endpoint");

  /** Every record of a list, over all its pages. */
  function recordsOf(list: string): Rec[] {
    const records: Rec[] = [];
    let cursor: string | null | undefined;
    do {
      const { status, body } = get(list, cursor ? "cursor=" + encodeURIComponent(cursor) : "");
      if (status !== 200) throw new Error(`${list} answers ${status}`);
      if (Array.isArray(body)) return body as Rec[];
      const page = body as { items: Rec[]; next_cursor?: string | null };
      records.push(...page.items);
      cursor = page.next_cursor;
    } while (cursor);
    return records;
  }

  /** The paths of a route: one for each record its ids can name. A second id is one its parent path lists. */
  function targets(template: string, at = 0): string[] {
    const start = template.indexOf("{", at);
    if (start < 0) return [template];
    const end = template.indexOf("}", start) + 1;
    const [list, field] = RECORDS[template.slice(0, end)] ?? [template.slice(0, start - 1), "id"];
    return recordsOf(list).flatMap((r) => {
      if (r[field] === undefined) throw new Error(`A record of ${list} has no ${field}`);
      const path = template.slice(0, start) + encodeURIComponent(r[field] as string | number);
      return targets(path + template.slice(end), path.length);
    });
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
