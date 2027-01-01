// What one area says must fit the others: the pages link from one to the next.
import { describe, expect, test } from "vitest";
import type { Alert, LogRecord } from "@/api/types";
import { Dispatcher } from "./http";
import { createCore, routes } from "./index";
import { SAMPLES, type Sample } from "./samples";
import { START } from "./testing";
import { manualClock } from "./time";

type Row = Record<string, unknown>;

/** A simulated Core to read whole lists from. answers.test.ts checks their form. */
function sampleCore(sample: Sample) {
  const core = createCore({ sample, startedAt: START, clock: manualClock(START), faults: new Set() });
  const dispatcher = new Dispatcher(routes);
  const get = (path: string) => dispatcher.answer(core, "GET", new URL(`/api/ui/v1${path}`, "http://demo.example"), undefined);
  const all = async (path: string): Promise<Row[]> => {
    const rows: Row[] = [];
    for (let cursor = ""; ; ) {
      const body = (await get(`${path}?limit=500${cursor}`).json()) as Row[] | { items: Row[]; next_cursor?: string | null };
      if (Array.isArray(body)) return body;
      rows.push(...body.items);
      if (!body.next_cursor) return rows;
      cursor = `&cursor=${body.next_cursor}`;
    }
  };
  return {
    get, all, queries: (): LogRecord[] => core.areas.traffic.records(0, START),
    /** The providers that were asked about the queries. */
    lookups: () => core.areas.traffic.log.between(0, START).flatMap((q) => q.checks.map((c) => c.provider)),
  };
}

describe.each(Object.keys(SAMPLES) as Sample[])("in the sample %s", (sample) => {
  test("alerts and queries name only records that are there, and each alert has a key of its own", async () => {
    const { all, queries, lookups } = sampleCore(sample);
    const ids = async (path: string) => new Set((await all(path)).map((row) => row.id));
    const log = queries();
    const [feed_provider, lookup_provider] = [await ids("/feed-providers"), await ids("/lookup-providers")];
    const known = {
      edge: await ids("/edges"), feed: await ids("/feeds"), bundle: await ids("/bundles"), feed_provider, lookup_provider, provider: new Set([...feed_provider, ...lookup_provider]),
      profile: await ids("/profiles"), proxy: await ids("/proxies"), record: new Set<unknown>(log.map((q) => q.id)),
    };
    const kinds = Object.keys(known) as (keyof typeof known)[];
    /** What of `row` is the ID of a record. */
    const refsOf = (of: string, row: Row) => kinds.flatMap((kind) => (typeof row[kind] === "string" ? [{ of, kind, id: row[kind] }] : []));
    const alerts = (await all("/alerts")) as unknown as Alert[];
    // An alert can name a query that has expired since. Its ID begins with the hour of the query.
    const keptFrom = Math.min(...log.map((q) => Date.parse(q.ts)));
    const isExpired = (query: string) => Date.parse(Buffer.from(query, "base64url").toString().replace(/\t.*/s, ":00Z")) < keptFrom;
    const named = [
      ...alerts.flatMap((a) => [...refsOf(a.dedupe_key, { ...a }), ...refsOf(`details of ${a.dedupe_key}`, a.details as Row)]),
      ...log.flatMap((q) => [
        { ...q, ...(q.reason as Row | null) }, ...(q.trial_bundles ?? []).map((bundle) => ({ bundle })),
      ].flatMap((row) => refsOf(`query ${q.id}`, row))),
      ...lookups().map((id) => ({ of: "query with a lookup", kind: "lookup_provider" as const, id })),
    ];
    for (const kind of ["bundle", "lookup_provider"]) expect(sample === "new" || named.some((n) => n.kind === kind && n.of.startsWith("query")), kind).toBe(true);
    const missing = named.filter(({ kind, id }) => !known[kind].has(id) && !(kind === "record" && isExpired(id))).map(({ of, kind, id }) => `${of}: ${kind} ${id}`);
    expect([...new Set(missing)]).toEqual([]);
    expect(new Set(alerts.map((a) => a.dedupe_key)).size).toBe(alerts.length);
    expect(alerts.filter((a) => a.dedupe_key !== a.kind && !a.dedupe_key.startsWith(`${a.kind}:`)).map((a) => a.dedupe_key)).toEqual([]);
  });

  test("the same records are there on each load", async () => {
    const [first, second] = [sampleCore(sample), sampleCore(sample)];
    for (const path of ["/alerts", "/feeds", "/bundles", "/profiles", "/upstream-groups", "/lookup-providers", "/unifi/clients", "/secrets"]) {
      expect(await second.all(path), path).toEqual(await first.all(path));
    }
    expect(second.queries()).toEqual(first.queries());
  });
});

test("an address in an answer is of the kind that was asked for", () => {
  const queries = sampleCore("full").queries();
  const wrong = (type: string, form: RegExp) => queries.filter((q) => q.qtype === type && q.answers.some((a) => /^[\d.]+$|:/.test(a) && !form.test(a)));
  expect(wrong("A", /^[\d.]+$/)).toEqual([]);
  expect(wrong("AAAA", /:/)).toEqual([]);
  expect(queries.some((q) => q.qtype === "AAAA" && q.answers.some((a) => a.includes(":")))).toBe(true);
});

test("a window or a series that Core doesn't know is refused, also one named like a property of every object", () => {
  const { get } = sampleCore("basic");
  for (const word of ["2h", "constructor", "__proto__", "toString"]) {
    expect(get(`/metrics?series=core_rss&window=${word}`).status, word).toBe(400);
    expect(get(`/metrics?series=${word}`).status, word).toBe(400);
  }
});
