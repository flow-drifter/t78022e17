// The query log, what is counted from it, the charts, the queues and the diagnostic lines.
import { describe, expect, test } from "vitest";
import type { Chart, LogRecord } from "@/api/types";
import { createCore } from "../index";
import { EDGE_CABIN, EDGE_HOME, EDGE_OFFICE } from "../ids";
import type { Schemas } from "../routes";
import { SAMPLES, type Sample } from "../samples";
import { START, testCore } from "../testing";
import { DAY, HOUR, iso, manualClock, MINUTE } from "../time";
import { BUNDLE, DEVICE, FEED, LOOKUP, PROFILE } from "../world";

type Page = Schemas["LogPage"];
type Totals = Schemas["LogTotals"];
const samples = Object.keys(SAMPLES) as Sample[];
const sum = (points: unknown[][]) => points.reduce((n, [, v]) => n + Number(v ?? 0), 0);
const range = (from: number, to: number) => `from=${iso(from)}&to=${iso(to)}`;

async function pagesOf(get: ReturnType<typeof testCore>["get"], path: string) {
  const items: LogRecord[] = [];
  let cursor: string | null | undefined;
  do {
    const { body }: { body: Page } = await get<Page>(path + (cursor ? `&cursor=${cursor}` : ""));
    items.push(...body.items);
    cursor = body.next_cursor;
  } while (cursor);
  return items;
}

test.each(samples)("every list of %s answers in Core's form, a page at a time", async (sample) => {
  const { get } = testCore(sample);
  const empty = sample === "new";
  const { body: totals } = await get<Totals>("/logs/totals?most=true");
  expect(totals.total > 0).toBe(!empty);
  const { body } = await get<Page>("/logs?limit=500");
  expect(body.items).toHaveLength(Math.min(500, totals.total));
  expect(body.items.map((r) => r.ts)).toEqual(body.items.map((r) => r.ts).sort().reverse());
  for (const path of ["/devices", "/devices?clients_only=true&per_edge=true", "/diagnostics/core", "/diagnostics/sources", "/queues", "/coverage", "/profiles/default/reach"]) {
    expect((await get(path)).status).toBe(200);
  }
  const { body: coverage } = await get<Schemas["Coverage"]>("/coverage");
  expect(coverage.query_logs.retained_from === null).toBe(empty);
});

describe("the queries", () => {
  test("are the same in another tab, and go on while the page is open", async () => {
    const { core, clock, get } = testCore();
    const before = (await get<Page>("/logs?limit=500")).body.items;
    clock.advance(2 * HOUR);
    const after = await pagesOf(get, `/logs?limit=500&${range(START, START + 2 * HOUR)}`);
    expect(after.length).toBeGreaterThan(20);
    const later = createCore({ sample: "basic", startedAt: START, clock: manualClock(START + 2 * HOUR) });
    expect(later.areas.traffic.records(START - HOUR, START + 2 * HOUR)).toEqual(core.areas.traffic.records(START - HOUR, START + 2 * HOUR));
    expect((await get<LogRecord>(`/logs/${before[0]?.id}`)).body).toMatchObject({ id: before[0]?.id, qname: before[0]?.qname });
  });

  test("end when they expire, and a longer retention brings none back", async () => {
    const { core, clock, get, ask } = testCore("outage");
    const oldest = core.areas.traffic.records(0, START).at(-1);
    expect(Date.parse(oldest?.ts ?? "")).toBeGreaterThan(START - 12 * HOUR);
    const settings = { ...core.settings, retention: { ...core.settings.retention, short_term: "3d" } };
    expect((await ask("PUT", "/settings", { retention: settings.retention })).status).toBe(200);
    expect(core.areas.traffic.records(0, START).at(-1)?.id).toBe(oldest?.id);
    expect((await get(`/logs?${range(START - 2 * DAY, START - DAY)}`)).status).toBe(200);
    clock.advance(4 * DAY);
    expect((await get(`/logs/${oldest?.id}`)).status).toBe(404);
  });

  test("stop while a gateway is offline and while Core is down", () => {
    const { core } = testCore("outage");
    const records = core.areas.traffic.records(0, START);
    const cabin = records.filter((r) => r.edge === EDGE_CABIN).map((r) => Date.parse(r.ts));
    expect(Math.max(...cabin)).toBeLessThan(START - 3 * HOUR);
    const [outage] = core.outages;
    expect(records.filter((r) => Date.parse(r.ts) >= (outage?.from ?? 0) && Date.parse(r.ts) < (outage?.to ?? 0))).toEqual([]);
  });

  test("follow the lists, the allows and the access of each device", () => {
    const { core } = testCore();
    const records = core.areas.traffic.records(0, START);
    const of = (test: (r: LogRecord) => boolean) => records.filter(test);
    expect(new Set(of((r) => r.device === DEVICE.tv && r.qname.startsWith("c2.")).map((r) => r.decision))).toEqual(new Set(["block"]));
    expect(of((r) => r.decision === "refused").every((r) => r.profile === null && r.refusal)).toBe(true);
    expect(of((r) => r.edge === EDGE_OFFICE && Date.parse(r.ts) > START - 40 * MINUTE).every((r) => r.decision === "refused")).toBe(true);
    const videos = of((r) => r.device === DEVICE.tablet && r.qname === "videos.tv.example").map((r) => ({ allowed: r.decision === "allow", recent: Date.parse(r.ts) > START - 25 * MINUTE }));
    expect(videos.filter((v) => v.recent).every((v) => v.allowed)).toBe(true);
    expect(videos.some((v) => !v.recent && !v.allowed)).toBe(true);
    // Its log leaves out what was allowed.
    expect(of((r) => r.profile === PROFILE.guests && r.decision === "allow" && r.rcode === "NOERROR")).toEqual([]);
  });
});

describe("the filters", () => {
  test("narrow the list and its totals alike", async () => {
    const { core, get } = testCore();
    const tablet = core.world.devices.find((d) => d.mac === DEVICE.tablet);
    const filters = [
      `device=${tablet?.id}`, `exclude_device=${tablet?.id}`, "decision=block,servfail", "qname=example.com", "qname=www.example.com&match=exact", "qname=track&match=substring", `profile=${PROFILE.kids},${PROFILE.work}`,
      `bundle=${BUNDLE.kids}`, `would_block=${BUNDLE.trial}`, `lookup_provider=${LOOKUP.quad9}`, `edge=${EDGE_OFFICE}`, `network=${tablet?.network}`, "source_addr=192.0.2.27",
    ];
    const { body: all } = await get<Totals>("/logs/totals");
    for (const filter of filters) {
      const items = await pagesOf(get, `/logs?limit=500&${filter}`);
      const { body } = await get<Totals>(`/logs/totals?most=true&${filter}`);
      expect(body.total, filter).toBe(items.length);
      expect((await get<Schemas["LogExport"]>(`/logs/export?${filter}`)).body.items, filter).toEqual(items);
      expect(items.length, filter).toBeGreaterThan(0);
      expect(items.length, filter).toBeLessThan(all.total);
      expect(new Set(items.map((r) => r.id)).size).toBe(items.length);
      expect(body.over_time.reduce((n, l) => n + sum(l.points), 0)).toBe(body.total);
    }
  });

  test("refuse what Core refuses", async () => {
    const { get } = testCore();
    for (const query of ["device=nobody", "decision=maybe", "cursor=%21", "limit=501"]) expect((await get(`/logs?${query}`)).status).toBe(400);
    expect(await get(`/logs?${range(START - 9 * DAY, START - 8 * DAY)}`)).toMatchObject({ status: 422, body: { error: { code: "range_not_retained" } } });
    expect((await get("/logs/nonsense")).status).toBe(400);
  });
});

test("a query's page has its steps within its time, its lookups and what blocked it", async () => {
  const { core, get } = testCore();
  const records = core.areas.traffic.records(0, START);
  const detail = async (test: (r: LogRecord) => boolean) => (await get<Schemas["LogDetail"]>(`/logs/${records.find(test)?.id}`)).body;

  const asked = await detail((r) => r.has_inline_lookups === true && r.has_trace === true && r.decision === "allow");
  expect(asked.lookups.map((l) => l.provider)).toEqual([LOOKUP.quad9]);
  const total = (asked.us as { total: number }).total;
  expect(Math.max(...(asked.trace?.spans ?? []).map((s) => s.start_us + s.duration_us))).toBeLessThanOrEqual(total);
  expect(asked.answer?.decoded?.answer.map((a) => a.data)).toEqual(expect.arrayContaining(asked.answers));

  const background = await detail((r) => r.has_background_lookups === true);
  expect(background.async_waterfall?.spans.map((s) => s.provider)).toEqual([LOOKUP.reputation]);

  const blocked = await detail((r) => r.qname === "ads.example.net" && r.profile === PROFILE.kids);
  expect(blocked.attribution?.matches[0]).toMatchObject({ feed: FEED.light, role: "decisive" });
  expect(blocked.temporary_allow).toMatchObject({ eligible: true, max_duration_s: 3600 });
  expect(blocked.device_context).toMatchObject({ mac: blocked.device, location: "observed" });
  // Without a UniFi controller nobody can be let through.
  const office = await detail((r) => r.edge === EDGE_OFFICE && r.decision === "block");
  expect(office.temporary_allow?.eligible).toBe(false);
});

describe("the charts", () => {
  const decisions = ["allow", "block", "rewrite", "refused", "servfail"];

  test("agree with the log, on all gateways together and on each", async () => {
    const { core, get } = testCore();
    const day = range(START - DAY, START);
    const { body: all } = await get<Chart>(`/metrics?series=queries,${decisions.map((d) => `by_decision.${d}`).join(",")}&${day}`);
    const [queries = 0, ...by] = all.series.map((l) => sum(l.points));
    expect(by.reduce((a, b) => a + b, 0)).toBe(queries);
    expect(queries).toBe(core.areas.traffic.log.between(START - DAY, START).length);
    const { body: blocked } = await get<Totals>(`/logs/totals?decision=block&${day}`);
    expect(by[1]).toBe(blocked.total);
    const { body: each } = await get<Chart>(`/metrics?series=queries&edge=each&${day}`);
    expect(each.series.reduce((n, l) => n + sum(l.points), 0)).toBe(queries);
  });

  test("have no readings where nobody measured", async () => {
    const { core, get } = testCore("outage");
    const { body } = await get<Chart>(`/metrics?series=queries,core_rss&edge=each&${range(START - DAY, START)}`);
    const [outage] = core.outages;
    const gap = (points: unknown[][], from: number, to: number) => points.filter(([t]) => Number(t) * 1000 >= from && (Number(t) + body.step_s) * 1000 <= to).every(([, v]) => v === null);
    for (const line of body.series) expect(gap(line.points, outage?.from ?? 0, outage?.to ?? 0)).toBe(true);
    const cabin = body.series.find((l) => l.edge === EDGE_CABIN);
    expect(gap(cabin?.points ?? [], START - 3 * HOUR, START)).toBe(true);
    const { body: fresh } = await testCore("new").get<Chart>(`/metrics?series=core_rss&${range(START - DAY, START)}`);
    expect(fresh.range.clipped).toBe(true);
  });

  test("reach back as far as the query log", async () => {
    const { core, get } = testCore();
    const { body } = await get<Chart>(`/metrics?series=queries&${range(START - 30 * DAY, START)}`);
    expect(body.range).toMatchObject({ clipped: true, retained_from: iso(core.areas.traffic.log.keptFrom()) });
  });

  test("take keyed and percentile series, and refuse unknown ones", async () => {
    const { get } = testCore();
    const { body } = await get<Chart>(`/metrics?series=lookups.${LOOKUP.quad9}.calls,lookups.${LOOKUP.quad9}.call_ms.count,latency_us.p50,latency_us.p99&edge=${EDGE_HOME}`);
    const [calls, counted, usual, slow] = body.series.map((l) => sum(l.points));
    expect(calls).toBeGreaterThan(0);
    expect(counted).toBe(calls);
    expect(slow).toBeGreaterThan(usual ?? 0);
    const [, , median, slowest] = body.series.map((l) => l.overall);
    expect(median).toBeGreaterThan(0);
    expect(slowest).toBeGreaterThan(median ?? 0);
    expect(body.series[0]?.overall).toBeUndefined();
    // A gateway that called nobody has no time, and all together aren't slower than each.
    const { body: together } = await get<Chart>(`/metrics?series=lookups.${LOOKUP.quad9}.call_ms.p50`);
    const { body: each } = await get<Chart>(`/metrics?series=lookups.${LOOKUP.quad9}.call_ms.p50&edge=each`);
    const times = each.series.flatMap((l) => l.overall ?? []);
    expect(together.series[0]?.overall).toBeGreaterThan(0);
    expect(together.series[0]?.overall).toBeLessThan(Math.max(...times) * 1.5);
    for (const series of ["nonsense", "latency_us", "queries.p50", ""]) expect((await get(`/metrics?series=${series}`)).status).toBe(400);
  });
});

test("devices, protection and reach count the same queries", async () => {
  const { core, get } = testCore();
  const tablet = core.world.devices.find((d) => d.mac === DEVICE.tablet);
  const week = `from=${iso(core.areas.traffic.log.keptFrom())}`;
  const { body: devices } = await get<Schemas["DeviceList"]>(`/devices?${week}`);
  const row = devices.items.find((d) => d.mac === DEVICE.tablet);
  const { body: totals } = await get<Totals>(`/logs/totals?device=${tablet?.id}`);
  expect(row).toMatchObject({ id: tablet?.id, queries: totals.total, blocked: totals.by_decision.block });
  const { body: protection } = await get<Schemas["Protection"]>(`/devices/${tablet?.id}/protection?${week}`);
  expect(protection.observed.reduce((n, o) => n + o.queries, 0)).toBe(totals.total);
  const { body: reach } = await get<Schemas["Reach"]>(`/profiles/${PROFILE.kids}/reach?${week}`);
  expect(reach.devices.filter((d) => d.device === DEVICE.tablet).reduce((n, d) => n + d.queries, 0)).toBe(totals.total);
  expect((await get("/devices/nobody/protection")).status).toBe(404);
  const { body: clients } = await get<Schemas["DeviceList"]>("/devices?clients_only=true");
  expect(clients.items.some((d) => d.mac === DEVICE.gateway)).toBe(false);
});

test("a trial counts what its bundle would have blocked", async () => {
  const { get } = testCore();
  const path = `/trial-results?profile=${PROFILE.default}&bundle=${BUNDLE.trial}&window=72h`;
  const { body } = await get<Schemas["TrialResults"]>(path);
  expect(body.total).toBe((await pagesOf(get, `/logs?limit=500&profile=${PROFILE.default}&would_block=${BUNDLE.trial}`)).length);
  expect(body.names.map((n) => n.name)).toEqual(["chat.social.example"]);
  expect(body.observing_since).not.toBeNull();
});

test("diagnostic lines filter, page and download, but not those of an offline gateway", async () => {
  const { get } = testCore("outage");
  type Lines = Schemas["DiagPage"];
  const { body: first } = await get<Lines>("/diagnostics/core?limit=5");
  const { body: next } = await get<Lines>(`/diagnostics/core?limit=5&cursor=${first.next_cursor}`);
  expect(next.items.some((l) => first.items.some((f) => f.id === l.id))).toBe(false);
  const { body: bad } = await get<Lines>("/diagnostics/core?severity=warn&component=feeds");
  expect(bad.items.length).toBeGreaterThan(0);
  expect(bad.items.every((l) => l.area === "feeds" && l.severity !== "info")).toBe(true);
  expect((await get<string>(`/diagnostics/edges/${EDGE_HOME}/export?process=helper`)).body).toContain("iptables-restore failed");
  expect((await get(`/diagnostics/edges/${EDGE_CABIN}`)).status).toBe(503);
});
