import { BOOTS } from "../demo/seed";
import fixtures from "virtual:review-data";
import { describe, expect, it } from "vitest";
import { traceOf } from "../demo/trace";
import type { DataSet } from "./data-set";
import { session } from "./model";

const load = (dataSet: DataSet) => {
  const demo = session(dataSet);
  return { demo, data: demo.read() };
};
const { demo, data } = load("full");
const kinds = (fixtures["/alert-kinds"] as { kind: string }[]).map((k) => k.kind);

describe.each([["Basic", load("basic").data], ["Full", data]] as const)("the demo's %s data", (_, { alerts, queries }) => {
  it("has one alert for each key, as Core does", () => {
    const keys = alerts.map((a) => a.dedupe_key);
    expect(keys.filter((key, i) => keys.indexOf(key) !== i)).toEqual([]);
    expect(alerts.filter((a) => !kinds.includes(a.kind) || (a.dedupe_key !== a.kind && !a.dedupe_key.startsWith(a.kind + ":")))).toEqual([]);
  });

  it("gives every query a record ID of Core's form", () => {
    expect(new Set(queries.map((q) => q.id)).size).toBe(queries.length);
    const read = (id: string) => Buffer.from(id, "base64url").toString();
    expect(queries.filter((q) => read(q.id) !== [q.ts.slice(0, 13), q.edge, BOOTS[q.edge], q.seq].join("\t")).map((q) => q.id)).toEqual([]);
  });
});

describe("the demo's Full data", () => {
  it("shows every alert kind open", () => {
    expect(kinds.length).toBeGreaterThan(100);
    const open = new Set(data.alerts.filter((a) => a.state === "open").map((a) => a.kind));
    // Core raises and resolves a repaired redirect in one step.
    expect(kinds.filter((kind) => !open.has(kind))).toEqual(["dns_redirect_repaired"]);
    expect(data.alerts.some((a) => a.kind === "dns_redirect_repaired")).toBe(true);
  });

  it("names only records it has in its alerts", () => {
    const has = (rows: readonly { id?: string }[], id: unknown) => !id || rows.some((r) => r.id === id);
    expect(data.alerts.filter((a) => {
      const d = a.details as { proxy?: string; provider?: string; profile?: string; record?: string; examples?: { record?: unknown }[] };
      const cited = [d.record, ...(d.examples ?? []).map((e) => e.record)].filter((id) => typeof id === "string");
      return !(has(data.edges, a.edge) && has(data.feeds, a.feed) && has(data.bundles, a.bundle) && has(data.providers, a.feed_provider) &&
        has(data.proxies, d.proxy) && has([...data.lookups, ...data.providers], d.provider) && has(data.profiles, d.profile) &&
        cited.every((id) => data.queries.some((q) => q.id === id)));
    }).map((a) => a.dedupe_key)).toEqual([]);
  });

  it("is the same on every load", () => {
    const again = load("full").data;
    for (const list of ["alerts", "clients", "unifi", "networks", "profiles", "feeds", "bundles", "upstreams", "groups", "secrets"] as const) {
      const names = (rows: readonly object[]) => rows.map((r) => ["id", "name", "title"].map((k) => (r as Record<string, unknown>)[k]).join(" ")).sort((a, b) => a.localeCompare(b));
      expect(names(again[list]), list).toEqual(names(data[list]));
      expect(new Set(data[list].map((r) => String((r as { id?: string | number }).id))).size, list).toBe(data[list].length);
    }
    const rules = (rows: typeof data) => [...rows.groups, ...rows.lookups, ...rows.providers].flatMap((r) => r.effectiveRules.map((rule) => rule.id));
    expect(rules(data).length).toBeGreaterThan(0);
    expect(rules(again)).toEqual(rules(data));
  });

  it("shows the rare states", () => {
    expect(data.queries.some((q) => (q.upstream as { stale?: boolean } | null)?.stale)).toBe(true);
    expect(data.queries.some((q) => traceOf(q).truncated)).toBe(true);
    expect(data.queries.some((q) => q.async_waterfall?.truncated)).toBe(true);
    const fixed = data.policies.filter((p) => !p.editable).map((p) => p.reason);
    expect(new Set(fixed)).toEqual(new Set(["the network is disabled in UniFi", "Picket can't limit the destinations of a VPN network"]));
    expect(demo.systemStatus().queues?.find((q) => q.id === "heavy")).toMatchObject({ ready: 120, status: { state: "running" } });
  });
});
