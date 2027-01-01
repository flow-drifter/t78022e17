// Every route that the console calls has an answer, and every answer has the form of Core's.
import { readdirSync, readFileSync, statSync } from "node:fs";
import path from "node:path";
import { describe, expect, test } from "vitest";
import openapi from "@/api/openapi.json";
import { routes, UNANSWERED } from "./index";
import { SAMPLES, type Sample } from "./samples";
import { testCore } from "./testing";
import { FEED } from "./world";

const source = path.resolve(import.meta.dirname, "../src");

function sourceFiles(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const file = path.join(dir, name);
    if (statSync(file).isDirectory()) return name === "test" ? [] : sourceFiles(file);
    return /\.tsx?$/.test(name) && !/\.test\.|schema\.d\.ts$/.test(name) ? [file] : [];
  });
}

/** The console's requests in its source: `client.GET("/api/ui/v1/…")` and `request("PUT", `/feeds/${id}/file`)`. */
function requestsInSource(): Set<string> {
  const found = new Set<string>();
  for (const file of sourceFiles(source)) {
    const text = readFileSync(file, "utf8");
    for (const [, method, url] of text.matchAll(/client\.(GET|POST|PUT|DELETE)\(\s*["`]\/api\/ui\/v1([^"`]+)["`]/g)) found.add(`${method} ${url}`);
    for (const [, method, url] of text.matchAll(/(?:request|sendFile)(?:<[^(]*>)?\(\s*"(GET|POST|PUT|DELETE)",\s*["`]([^"`]+)["`]/g)) found.add(`${method} ${url}`);
    for (const [, url] of text.matchAll(/\b(?:download|saveUrl)\(\s*["`]([^"`]+)["`]/g)) found.add(`GET ${url}`);
  }
  return found;
}

/** A path with its parameters left open, however they are written. */
const shape = (name: string) => name.replace(/\$?\{[^}]*\}(?:\)\})?/g, "{}");

const documented = Object.entries(openapi.paths).flatMap(([url, operations]) =>
  Object.keys(operations).map((method) => `${method.toUpperCase()} ${url.slice("/api/ui/v1".length)}`));

test("the simulator answers every operation of Core but those the console doesn't call", () => {
  expect([...Object.keys(routes), ...UNANSWERED].sort()).toEqual([...documented].sort());
  const unanswered = new Set(UNANSWERED.map(shape));
  const asked = [...requestsInSource()].map(shape);
  expect(asked.length).toBeGreaterThan(80);
  expect(asked.filter((name) => unanswered.has(name))).toEqual([]);
});

/** Where the ids come from, to read each kind of record by. */
const LISTS: Record<string, { from: string; id: (row: Record<string, unknown>) => unknown }> = {
  "/alerts/{id}": { from: "/alerts?limit=500", id: (r) => r.id },
  "/bundles/{id}": { from: "/bundles?limit=500", id: (r) => r.id },
  "/devices/{id}": { from: "/unifi/known-devices", id: (r) => r.id },
  "/edges/{id}": { from: "/edges", id: (r) => r.id },
  "/feed-providers/{id}": { from: "/feed-providers", id: (r) => r.id },
  "/feeds/{id}": { from: "/feeds?limit=500", id: (r) => r.id },
  "/forward-zones/{id}": { from: "/forward-zones", id: (r) => r.id },
  "/logs/{id}": { from: "/logs?limit=500", id: (r) => r.id },
  "/lookup-providers/{id}": { from: "/lookup-providers", id: (r) => r.id },
  "/plugins/{module}": { from: "/plugins", id: (r) => r.module },
  "/profiles/{id}": { from: "/profiles", id: (r) => r.id },
  "/proxies/{id}": { from: "/proxies", id: (r) => r.id },
  "/sqs-queues/{id}": { from: "/sqs-queues", id: (r) => r.id },
  "/trust-stores/{id}": { from: "/trust-stores", id: (r) => r.id },
  "/upstream-groups/{id}": { from: "/upstream-groups", id: (r) => r.id },
  "/upstreams/{id}": { from: "/upstreams", id: (r) => r.id },
  "/diagnostics/edges/{id}": { from: "/edges", id: (r) => r.id },
};

/** What a route can't do without. */
const QUERY: Record<string, string> = {
  "/metrics": "series=queries,by_decision.block,core_rss",
  "/references": "kind=profile&id=default",
  "/bundles/{id}/explain": "name=ads.example.net",
  // The JSON export of a long list takes seconds to check.
  "/feeds/{id}/export": "as=file",
  // So does that of every query.
  "/logs/export": "qname=telemetry.vendor.example",
  "/ignore-preview": `bundle=block-common&feed=${FEED.manualBlock}&rule=${encodeURIComponent("||telemetry.vendor.example^")}`,
  "/bundles/{id}/public-suffixes/rules": `suffix=pages.example&feed=${FEED.oisd}`,
  "/trial-results": "profile=default&bundle=block-common",
};

/** Reads that only some records take: a downloaded feed has no file to edit. */
const REFUSED: Record<string, number> = {
  "GET /feeds/{id}/file": 422,
  "GET /feeds/{id}/picket-rules": 404,
  "GET /bundles/{id}/public-suffixes/rules": 404,
  "GET /diagnostics/edges/{id}": 503,
  "GET /diagnostics/edges/{id}/export": 503,
};
/** Only for a built-in module, and the list has uploaded plugins. */
const NOT_LISTED = "GET /plugins/{module}/built-in";

/** Of a long list, the first records, the last ones and some between. */
const sampleOf = (ids: string[]) => ids.filter((_, i) => i < 15 || i >= ids.length - 5 || i % 17 === 0);

/** The addresses to read a route at: for each record that is looked at, or the one it has. */
function readsOf(name: string, ids: Record<string, string[]>): string[] {
  const [method = "", template = ""] = name.split(" ");
  const root = Object.keys(LISTS).find((r) => template === r || template.startsWith(r + "/"));
  const rest = root ? template.slice(root.length) : template;
  // A record of a record: the areas' own tests read those.
  if (method !== "GET" || rest.includes("{")) return [];
  const query = QUERY[template] ? `?${QUERY[template]}` : "";
  return root ? (ids[root] ?? []).map((id) => root.replace(/\{[^}]+\}/, encodeURIComponent(id)) + rest + query) : [template + query];
}

describe.each(Object.keys(SAMPLES) as Sample[])("in the sample %s", (sample) => {
  test("every read answers in Core's form", async () => {
    const { get } = testCore(sample);
    const ids: Record<string, string[]> = {};
    for (const [root, { from, id }] of Object.entries(LISTS)) {
      const { body } = await get(from);
      const rows = (Array.isArray(body) ? body : (body as { items: unknown[] }).items) as Record<string, unknown>[];
      ids[root] = sampleOf(rows.map((row) => String(id(row))));
    }
    const broken: string[] = [];
    const answered = new Set<string>();
    for (const name of Object.keys(routes).filter((n) => n !== NOT_LISTED)) {
      for (const url of readsOf(name, ids)) {
        const { status, body } = await get(url).catch((error: unknown) => ({ status: 0, body: String(error) }));
        if (status === 200) answered.add(name);
        else if (status !== REFUSED[name]) broken.push(`${url}: ${status} ${JSON.stringify(body).slice(0, 300)}`);
      }
    }
    expect(broken.slice(0, 20)).toEqual([]);
    // A new installation has nothing of these.
    if (sample !== "new") expect(Object.keys(REFUSED).filter((name) => !answered.has(name))).toEqual([]);
  });
});
