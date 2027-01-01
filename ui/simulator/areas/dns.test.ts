import { describe, expect, test } from "vitest";
import type { Schemas } from "../routes";
import { SAMPLES, type Sample } from "../samples";
import { testCore } from "../testing";
import { EDGE_CABIN, EDGE_HOME, EDGE_OFFICE } from "../ids";
import { MINUTE, SECOND } from "../time";
import { GROUP, LOOKUP, PLUGIN, ZONE } from "../world";

type Page<T> = { items: T[]; next_cursor: string | null };
type Refused = { error: { code: string; issues?: Schemas["Issue"][] } };
type View = { stored: Record<string, unknown>; effective: Record<string, unknown>; provenance: Record<string, unknown>; preset_problem?: string };

const fieldOf = ({ body }: { body: Refused }) => body.error.issues?.[0]?.field;
const codeOf = ({ body }: { body: Refused }) => body.error.issues?.[0]?.code;

describe.each(Object.keys(SAMPLES) as Sample[])("the sample %s", (sample) => {
  test("answers each list of the area in Core's form", async () => {
    const { get } = testCore(sample);
    for (const path of ["/upstreams", "/upstream-groups", "/forward-zones"]) {
      const { body } = await get<Page<{ id: string }>>(`${path}?limit=50`);
      expect(body.next_cursor !== null, path).toBe(sample === "full");
    }
    for (const path of ["/lookup-providers", "/lookup-provider-status", "/lookup-modules", "/upstream-presets", "/upstream-group-presets"]) expect((await get(path)).status, path).toBe(200);
    const groups = (await get<Page<{ id: string }>>("/upstream-groups")).body.items.map((g) => g.id);
    expect(groups.slice(0, 2)).toEqual([GROUP.cloudflare, GROUP.security]);
    for (const { id } of (await get<Page<{ id: string }>>("/lookup-providers")).body.items) expect((await get(`/lookup-providers/${id}/status`)).status).toBe(200);
  });
});

describe("upstream groups", () => {
  test("own the members that their preset gives them", async () => {
    const { ask, get } = testCore();
    const member = `${GROUP.cloudflare}--dot-v4a`;
    expect((await get(`/upstreams/${member}`)).body).toMatchObject({ owner: GROUP.cloudflare, ip: "1.1.1.1" });
    expect((await get<View>(`/upstreams/${member}/resolved`)).body.effective).toMatchObject({ owner: GROUP.cloudflare, tls_host: "one.one.one.one" });
    expect(codeOf(await ask<Refused>("PUT", `/upstreams/${member}`, { id: member, name: "Mine" }))).toBe("owned_member");
    // A group that leaves one out has it no longer.
    await ask("PUT", `/upstream-groups/${GROUP.cloudflare}`, { name: "Cloudflare", preset: { id: "cloudflare", params: {} }, exclude: ["dot-v4a"] });
    expect((await get(`/upstreams/${member}`)).status).toBe(404);
    const { body } = await get<Schemas["UpstreamGroupDef"]>(`/upstream-groups/${GROUP.cloudflare}`);
    expect(body).toMatchObject({ system: true, exclude: ["dot-v4a"] });
    expect(body).not.toHaveProperty("preset_members");
    expect((await ask("DELETE", `/upstream-groups/${GROUP.cloudflare}`)).status).toBe(409);
  });

  test("refuse what Core refuses", async () => {
    const { ask } = testCore();
    const group = (body: object) => ask<Refused>("POST", "/upstream-groups", { id: "g", name: "G", preset: null, ...body });
    expect(codeOf(await group({ upstreams: [] }))).toBe("no_upstreams");
    expect(codeOf(await group({ preset: { id: "nextdns", params: {} } }))).toBe("bad_preset");
    const upstream = (body: object) => ask<Refused>("POST", "/upstreams", { id: "u", name: "U", preset: null, operator: "lan", protocol: "udp", ip: "192.0.2.9", port: 53, ...body });
    expect(codeOf(await upstream({ ip: "9.9.9.9" }))).toBe("plain_public");
    expect(codeOf(await upstream({ operator: null }))).toBe("operator_missing");
    expect(fieldOf(await upstream({ protocol: "dot" }))).toBe("tls_host");
    expect((await upstream({})).status).toBe(201);
    expect((await group({ upstreams: ["u"] })).status).toBe(201);
    expect((await ask("DELETE", "/upstreams/u")).status).toBe(422);
  });

  test("have a health of their own for Core and each gateway", async () => {
    const { core, get } = testCore();
    core.config.profiles.save({ id: "p", name: "P", upstream_group: GROUP.security });
    const health = async (sender: string) => (await get<Schemas["UpstreamGroupHealth"]>(`/upstream-groups/${GROUP.security}/health?sender=${sender}`)).body;
    expect((await health("core")).members[0]?.state).toBe("no_data");
    // A gateway's figures are those of its log: every answer that didn't come from its cache.
    const home = (await health(EDGE_HOME)).members.reduce((n, m) => n + m.queries_24h, 0);
    const logged = (await get<Schemas["LogTotals"]>(`/logs/totals?edge=${EDGE_HOME}`)).body.total;
    expect(home).toBeGreaterThan(100);
    expect(home).toBeLessThan(logged);
    expect((await health(EDGE_CABIN))).toMatchObject({ online: false, members: [{ state: "offline" }, { state: "offline" }, { state: "skipped" }, { state: "skipped" }, { state: "offline" }] });
    expect((await get(`/upstream-groups/${GROUP.security}/health?sender=nobody`)).status).toBe(404);
    const office = (await get<Schemas["UpstreamGroupHealth"]>(`/upstream-groups/${GROUP.office}/health`)).body;
    const path = (await get<Schemas["UpstreamHealth"]>(`/upstreams/${office.members[0]?.upstream_id}/health`)).body.paths;
    expect(path).toMatchObject([{ label: "Via Outbound proxy", group: GROUP.office }]);
  });
});

test("a forward zone is named by its domain, and its names go to its group", async () => {
  const { core, ask } = testCore();
  expect(fieldOf(await ask<Refused>("POST", "/forward-zones", { id: "z", zone: "not a name", group: GROUP.lan }))).toBe("zone");
  expect((await ask("POST", "/forward-zones", { id: "z", zone: "Lab.Home.Example.", group: GROUP.quad9 })).status).toBe(201);
  core.config.profiles.save({ id: "p", name: "P", upstream_group: GROUP.cloudflare, forward_zones: [ZONE.home, "z"] });
  const { answererOf } = core.areas.dns;
  expect(answererOf("p", "printer.home.example")).toMatchObject({ group: GROUP.lan, ip: "192.0.2.53" });
  expect(answererOf("p", "a.lab.home.example").group).toBe(GROUP.quad9);
  expect(answererOf("p", "www.example.com")).toMatchObject({ group: GROUP.cloudflare, operator: "cloudflare" });
  expect(answererOf(null, "www.example.com").group).toBe(GROUP.security);
});

describe("lookup providers", () => {
  const url = `/lookup-providers/${LOOKUP.quad9}`;

  test("resolve over the module's defaults and the preset", async () => {
    const { ask } = testCore();
    const draft = async (body: object, module = "dns") => (await ask<View>("POST", `/lookup-modules/${module}/resolve`, body)).body;
    expect((await draft({ preset: null, before_answer_timeout_ms: 999 })).provenance.before_answer_timeout_ms).toEqual({ source: "override", inherited: 150, inherited_from: "default" });
    const quad9 = await draft({ preset: { id: "quad9", params: {} }, config: { qtype: "AAAA" } });
    expect(quad9.provenance["config.qtype"]).toEqual({ source: "override", preset: "quad9", inherited: "A", inherited_from: "preset" });
    expect(quad9.provenance["config.rules"]).toEqual({ source: "preset", preset: "quad9" });
    expect((await draft({ preset: { id: "quad9", params: { transport: "doh" } } })).preset_problem).toContain("transport");
    expect((await draft({ preset: { id: "nextdns", params: { self_test: "x.example" } } })).effective).toMatchObject({ category: "mixed", config: { self_test: { name: "x.example" } } });
    expect((await draft({}, PLUGIN.reputation)).effective).toMatchObject({ module: PLUGIN.reputation });
  });

  test("are saved on what was read, and refuse wrong settings", async () => {
    const { ask, get } = testCore();
    const view = (await get<View & { revision: string }>(`${url}/resolved`)).body;
    const put = (body: object, query = "") => ask<Refused>("PUT", url + query, { ...view.stored, ...body });
    expect(fieldOf(await put({ config: { servers: { group: "nowhere" } } }))).toBe("config.servers");
    expect((await put({ fail_mode: "closed" }, `?base_revision=${view.revision}`)).status).toBe(200);
    expect((await get<View>(`${url}/resolved`)).body.effective.fail_mode).toBe("closed");
    expect((await put({ name: "Other" }, `?base_revision=${view.revision}`)).body.error.code).toBe("intent_changed");
    expect(fieldOf(await ask<Refused>("POST", "/lookup-providers", { id: "h", name: "H", module: "http_json", config: { url: "https://x.example/", verdict: { path: "$.a", block_if: "> 1" } } }))).toBe("config.url");
  });

  test("forget their verdicts where asked, which each gateway confirms", async () => {
    const { core, clock, ask, get } = testCore();
    core.config.profiles.save({ id: "p", name: "P", lookup_providers: [{ provider: LOOKUP.quad9, timing: "before_answer" }] });
    const status = async () => (await get<Schemas["LookupProviderStatus"]>(`${url}/status`)).body;
    const before = await status();
    expect(before.instances.map((i) => [i.where, i.online])).toEqual([["core", true], [EDGE_HOME, true], [EDGE_OFFICE, true], [EDGE_CABIN, false]]);
    const { body } = await ask<Schemas["LookupFlushed"]>("POST", `${url}/flush`, {});
    expect(body).toMatchObject({ confirmed: false, pending_edges: [EDGE_HOME, EDGE_OFFICE, EDGE_CABIN] });
    expect(body.cache_generation).not.toBe(before.cache_generation);
    clock.advance(5 * SECOND);
    const after = await status();
    expect(after.cache_generation).toBe(body.cache_generation);
    expect(after.instances.map((i) => i.flush_state)).toEqual(["confirmed", "confirmed", "confirmed", "pending"]);
    core.areas.dns.lookups.flushOnEdge(EDGE_HOME, LOOKUP.quad9, "request-1");
    clock.advance(5 * SECOND);
    expect((await status()).flush_history[0]).toMatchObject({ scope: "edge", edge: EDGE_HOME, request_id: "request-1", confirmed: true });
  });

  test("test themselves, and answer again once a pause is over", async () => {
    const { clock, ask, get } = testCore();
    const paused = `/lookup-providers/${LOOKUP.reputation}`;
    expect((await ask<Schemas["SelfTestView"]>("POST", `${url}/test`, {})).body).toMatchObject({ result: "pass", trigger: "manual" });
    expect((await get<Schemas["LookupProviderStatus"]>(`${paused}/status`)).body.state).toBe("rate_limited");
    expect((await ask<Schemas["SelfTestView"]>("POST", `${paused}/test`, {})).body.result).toBe("inconclusive");
    clock.advance(13 * MINUTE);
    expect((await ask<Schemas["SelfTestView"]>("POST", `${paused}/test`, {})).body.result).toBe("pass");
    expect((await get<Schemas["LookupProviderStatus"]>(`${paused}/status`)).body).toMatchObject({ state: "active", retry_at: null });
  });
});
