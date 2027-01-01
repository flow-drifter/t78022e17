// Alerts and their evidence, temporary allows, and the DNSSEC audit.
import { describe, expect, test } from "vitest";
import type { Alert, LogRecord } from "@/api/types";
import catalogue from "@/test/fixtures/alert-kinds.json";
import { EDGE_CABIN, EDGE_HOME } from "../ids";
import type { Schemas } from "../routes";
import { SAMPLES, type Sample } from "../samples";
import { START, testCore } from "../testing";
import { DAY, HOUR, iso, MINUTE, SECOND } from "../time";
import { DEVICE, LEFT_REDIRECT, NETWORK, PROFILE } from "../world";

type Alerts = Schemas["RangedPage"];
type Evidence = Schemas["EvidenceView"];
type Allows = Schemas["RangedPage4"];
const samples = Object.keys(SAMPLES) as Sample[];

const listOf = async ({ get }: ReturnType<typeof testCore>, query = "") => (await get<Alerts>(`/alerts?limit=500${query}`)).body.items;
async function alertOf(core: ReturnType<typeof testCore>, kind: string, state = "open"): Promise<Alert> {
  const alert = (await listOf(core, `&kind=${kind}&state=${state}`))[0];
  if (!alert) throw new Error(`no ${kind}`);
  return alert;
}

test.each(samples)("the alerts of %s and everything they lead to answer in Core's form", async (sample) => {
  const core = testCore(sample);
  const alerts = await listOf(core);
  const { body: counts } = await core.get<Schemas["AlertCounts"]>("/alerts/counts");
  expect(counts.total).toBe(alerts.length);
  const { body: attention } = await core.get<Schemas["Attention"]>("/attention");
  expect(attention.counts.total).toBe(alerts.filter((a) => a.state === "open").length);
  // Every kind once, and not each of the hundred alike.
  for (const { id } of new Map(alerts.map((a) => [a.kind, a])).values()) {
    expect((await core.get(`/alerts/${id}`)).status).toBe(200);
    expect((await core.get(`/alerts/${id}/evidence`)).status).toBe(200);
  }
  for (const path of ["/temp-allows", "/allow-grants", "/dnssec/results", "/alert-kinds"]) expect((await core.get(path)).status).toBe(200);
  expect(alerts.length > 0).toBe(sample !== "new");
});

test("the full sample has every kind, and more than a page", async () => {
  const core = testCore("full");
  const alerts = await listOf(core);
  const kinds = new Set(alerts.map((a) => a.kind));
  expect(catalogue.map((k) => k.kind).filter((k) => !kinds.has(k))).toEqual([]);
  const open = new Set(alerts.filter((a) => a.state === "open").map((a) => a.kind));
  // A repair is over when its alert is raised.
  expect([...kinds].filter((k) => !open.has(k))).toEqual(["dns_redirect_repaired"]);
  const { body: first } = await core.get<Alerts>("/alerts");
  const { body: second } = await core.get<Alerts>(`/alerts?cursor=${first.next_cursor}`);
  expect([...first.items, ...second.items].map((a) => a.id)).toEqual(alerts.slice(0, 200).map((a) => a.id));
  for (const path of ["/temp-allows", "/dnssec/results"]) {
    const { body: page } = await core.get<{ items: object[]; next_cursor: string }>(path);
    const { body: next } = await core.get<{ items: object[] }>(`${path}?cursor=${page.next_cursor}`);
    expect(next.items.length, path).toBeGreaterThan(0);
    expect(page.items).not.toContainEqual(next.items[0]);
  }
});

test("the filters take what Core's do", async () => {
  const core = testCore();
  const all = await listOf(core);
  const checks: [query: string, test: (a: Alert) => boolean][] = [
    ["state=resolved", (a) => a.state === "resolved"], ["area=lists", (a) => a.area === "lists"], ["severity=critical", (a) => a.severity === "critical"],
    ["type=security", (a) => a.type === "security"], [`edge=${EDGE_CABIN}`, (a) => a.edge === EDGE_CABIN],
    [`from=${iso(START - 3 * HOUR)}`, (a) => Date.parse(a.last_seen) >= START - 3 * HOUR],
  ];
  for (const [query, test] of checks) {
    const found = await listOf(core, `&${query}`);
    expect(found.map((a) => a.id), query).toEqual(all.filter(test).map((a) => a.id));
    expect(found.length, query).toBeGreaterThan(0);
  }
});

describe("resolving", () => {
  test("lasts for what is over, and can be taken back", async () => {
    const core = testCore();
    const { id } = await alertOf(core, "category_blocked");
    expect((await core.ask("POST", `/alerts/${id}/resolve`)).body).toMatchObject({ state: "resolved", resolved_by_hand: true });
    core.clock.advance(MINUTE);
    expect((await core.get<Schemas["AlertDetail"]>(`/alerts/${id}`)).body.alert.state).toBe("resolved");
    expect((await core.ask("POST", `/alerts/${id}/reopen`)).body).toMatchObject({ state: "open", resolved_by_hand: false });
    const { body } = await core.get<Schemas["AlertDetail"]>(`/alerts/${id}`);
    expect(body.history.slice(-2).map((h) => h.change)).toEqual(["resolved", "reopened_by_hand"]);
  });

  test("brings back an alert whose cause still holds, and tells the page", async () => {
    const core = testCore();
    const told: unknown[] = [];
    core.core.listen((event) => {
      if (event.type === "alert") told.push(event.data);
    });
    const { id } = await alertOf(core, "edge_offline");
    await core.ask("POST", `/alerts/${id}/resolve`);
    expect(await listOf(core, "&kind=edge_offline&state=open")).toEqual([]);
    core.clock.advance(10 * SECOND);
    expect(await alertOf(core, "edge_offline")).toMatchObject({ id, count: 2 });
    expect(told).toHaveLength(2);
  });

  test("isn't taken back once the cause is gone", async () => {
    const core = testCore();
    const { id } = await alertOf(core, "feed_down", "resolved");
    expect((await core.ask("POST", `/alerts/${id}/reopen`)).status).toBe(409);
  });
});

test("an alert goes with its cause: a dismissed redirect", async () => {
  const core = testCore();
  const alert = await alertOf(core, "network_cleanup_failed");
  expect(alert.dedupe_key).toBe(`network_cleanup_failed:${EDGE_HOME}:${NETWORK.guestLab}:ipv4`);
  expect((await core.ask("DELETE", `/unifi/network-policies/cleanup/${LEFT_REDIRECT.marker}`)).status).toBe(204);
  expect(await alertOf(core, "network_cleanup_failed", "resolved")).toMatchObject({ id: alert.id, resolved_by_hand: false });
});

test("a deleted gateway leaves no alert about a redirect of its own", async () => {
  const core = testCore();
  const redirects = async () => (await core.get<{ items: Alert[] }>("/alerts?state=open&kind=network_cleanup_failed")).body.items;
  expect(await redirects()).toHaveLength(1);
  expect((await core.ask("DELETE", `/edges/${EDGE_HOME}`)).status).toBe(200);
  expect(await redirects()).toEqual([]);
});

test("a deleted alert is gone, unless its cause still holds", async () => {
  const core = testCore();
  const [over, lasting] = [await alertOf(core, "category_blocked"), await alertOf(core, "edge_offline")];
  for (const { id } of [over, lasting]) expect((await core.ask("DELETE", `/alerts/${id}`)).status).toBe(204);
  expect((await core.get(`/alerts/${over.id}`)).status).toBe(404);
  core.clock.advance(10 * SECOND);
  expect((await alertOf(core, "edge_offline")).id).not.toBe(lasting.id);
  expect(await listOf(core, "&kind=category_blocked&state=open")).toEqual([]);
});

describe("evidence", () => {
  test("is of the queries that raised the alert, each to open and all to save", async () => {
    const core = testCore();
    const alert = await alertOf(core, "category_blocked");
    const { body } = await core.get<Evidence>(`/alerts/${alert.id}/evidence`);
    expect(body.total).toBe(alert.count);
    expect(body.items.every((r) => r.device === DEVICE.tv && r.decision === "block")).toBe(true);
    expect(body.items[0]?.id).toBe((alert.details as { record: string }).record);
    expect((await core.get<LogRecord>(`/logs/${body.items[0]?.id}`)).body.qname).toBe("c2.malware-hub.example");
    expect((await core.get(`/alerts/${alert.id}/evidence/${body.items[1]?.id}`)).body).toMatchObject({ item: { id: body.items[1]?.id } });
    const { body: saved } = await core.get<Schemas["AlertEvidenceExport"]>(`/alerts/${alert.id}/evidence/export`);
    expect(saved.evidence.items).toEqual(body.items);
    const { body: page } = await core.get<Evidence>(`/alerts/${alert.id}/evidence?limit=3`);
    expect((await core.get<Evidence>(`/alerts/${alert.id}/evidence?limit=3&cursor=${page.next_cursor}`)).body.items).toHaveLength(1);
  });

  test("stays when the log has dropped the query", async () => {
    const core = testCore("outage");
    const alert = await alertOf(core, "category_blocked", "resolved");
    const { body } = await core.get<Evidence>(`/alerts/${alert.id}/evidence`);
    expect(body.total).toBe(1);
    expect((await core.get(`/logs/${body.items[0]?.id}`)).status).toBe(404);
  });
});

describe("temporary allows", () => {
  const blockedFor = (core: ReturnType<typeof testCore>, device: string, name: string) =>
    core.core.areas.traffic.records(0, core.clock.now()).find((r) => r.device === device && r.qname === name && r.decision === "block");

  test("asked for a blocked query let the device through once the gateway made them", async () => {
    const core = testCore();
    const record = blockedFor(core, DEVICE.kidsConsole, "videos.tv.example");
    const ask = (body: object) => core.ask<Schemas["GrantAnswer"]>("POST", `/edges/${EDGE_HOME}/allows`, { record: record?.id, duration_s: 1800, ...body });
    const { body: made } = await ask({});
    expect(made).toMatchObject({ created: true, grant: { state: "requested", target: "videos.tv.example" } });
    core.clock.advance(5 * SECOND);
    expect((await ask({})).body).toMatchObject({ created: false, grant: { id: made.grant.id, state: "made", allow_state: "active" } });
    const console = core.core.world.devices.find((d) => d.mac === DEVICE.kidsConsole);
    if (!console) throw new Error("no console");
    expect(core.core.areas.alerts.allowFor(console, "videos.tv.example", core.clock.now())).toBe(made.grant.id);

    expect((await core.ask("POST", `/edges/${EDGE_HOME}/allows/${made.grant.id}/revoke`, {})).status).toBe(200);
    expect((await core.get<Schemas["AllowGrantPage"]>(`/allow-grants?record=${record?.id}`)).body.items[0]).toMatchObject({ allow_state: "revoke_pending" });
    core.clock.advance(5 * SECOND);
    expect((await core.get<Schemas["AllowGrantPage"]>(`/allow-grants?record=${record?.id}`)).body.items[0]).toMatchObject({ state: "revoked" });
    expect(core.core.areas.alerts.allowFor(console, "videos.tv.example", core.clock.now())).toBeUndefined();
  });

  test("are refused past the profile's limit, for no block, and on another gateway", async () => {
    const core = testCore();
    const blocked = blockedFor(core, DEVICE.tablet, "ads.example.net");
    const allowed = core.core.areas.traffic.records(0, START).find((r) => r.decision === "allow" && r.edge === EDGE_HOME);
    const ask = async (edge: string, record: string | undefined, duration_s: number) => (await core.ask("POST", `/edges/${edge}/allows`, { record, duration_s })).status;
    expect(await ask(EDGE_HOME, blocked?.id, 7200)).toBe(409);
    expect(await ask(EDGE_HOME, allowed?.id, 600)).toBe(409);
    expect(await ask(EDGE_CABIN, blocked?.id, 600)).toBe(422);
    expect(await ask(EDGE_HOME, blocked?.id, 5)).toBe(422);
  });

  test("wait on an offline gateway, and end when their time is up", async () => {
    const core = testCore();
    const views = async (query: string) => (await core.get<Allows>(`/temp-allows?${query}`)).body.items;
    const [cabin] = await views(`edge=${EDGE_CABIN}&state=active`);
    await core.ask("POST", `/edges/${EDGE_CABIN}/allows/${cabin?.allow_id}/revoke`, {});
    core.clock.advance(MINUTE);
    expect((await views(`edge=${EDGE_CABIN}`))[0]).toMatchObject({ state: "active", revoke_pending: true });
    core.clock.advance(DAY);
    expect((await views(`edge=${EDGE_HOME}&state=active`))).toEqual([]);
  });

  test("one that the gateway refused has its alert", async () => {
    const core = testCore();
    const { body } = await core.get<Schemas["AllowGrantPage"]>("/allow-grants?state=refused");
    const alert = await alertOf(core, "temporary_allow_refused");
    expect(body.items[0]).toMatchObject({ alert_id: alert.id, profile: PROFILE.guests });
  });
});

test("the DNSSEC audit checks each answer once a day, and the bogus one has its alert", async () => {
  const core = testCore();
  type Results = Schemas["DnssecResultPage"];
  const { body } = await core.get<Results>("/dnssec/results?limit=500");
  expect(new Set(body.items.map((r) => r.id)).size).toBe(body.items.length);
  const { body: bogus } = await core.get<Results>("/dnssec/results?outcome=bogus");
  expect(bogus.items).toHaveLength(1);
  const record = core.core.areas.traffic.records(0, START).find((r) => r.answer_id === bogus.items[0]?.answer_id);
  expect(record).toMatchObject({ qname: bogus.items[0]?.name, received_at: bogus.items[0]?.received_at });
  const alert = await alertOf(core, "dnssec_bogus");
  expect((await core.get<Evidence>(`/alerts/${alert.id}/evidence`)).body.answers.map((a) => a.source)).toContain("validator");
});

test("a delay set for a kind shows in the catalogue", async () => {
  const core = testCore();
  const { alerts } = core.core.settings;
  expect((await core.ask("PUT", "/settings", { alerts: { ...alerts, delays: { edge_offline: "10m" } } })).status).toBe(200);
  const { body } = await core.get<Schemas["AlertKindView"][]>("/alert-kinds");
  expect(body.find((k) => k.kind === "edge_offline")?.delay).toMatchObject({ effective_s: 600, overridden: true });
});
