import { describe, expect, test } from "vitest";
import type { Schemas } from "../routes";
import { EDGE_ANNEX, EDGE_CABIN, EDGE_HOME, EDGE_OFFICE, EDGE_WAREHOUSE, fingerprint } from "../ids";
import { SAMPLES, type Sample } from "../samples";
import { testCore } from "../testing";
import { BUNDLE, DEVICE, FEED, LEFT_REDIRECT, LOOKUP, NETWORK, PROFILE, SECRET, STORE } from "../world";

type Page<T> = { items: T[]; next_cursor: string | null };
type Refused = { error: { code: string; issues?: { field: string; code: string }[] } };

const DEFAULT_POLICY = { add_entries: true, granularity: "per_device", on_full: "reply_anyway", confirm_before_answer: false, destination: "off" } as const;

/** A simulated Core with the reads that several tests need. */
function network(sample: Sample = "basic") {
  const t = testCore(sample);
  const one = async <T>(path: string, which: (row: T) => boolean) => {
    const row = (await t.get<T[]>(path)).body.find(which);
    if (!row) throw new Error(`nothing in ${path}`);
    return row;
  };
  return {
    ...t,
    status: async (edge: string) => (await t.get<Schemas["EdgeStatusView"]>(`/edges/${edge}/status`)).body,
    unifi: (edge: string) => t.get<Schemas["StatusView"]>("/unifi/status").then(({ body }) => body.edges.find((e) => e.edge === edge)),
    client: (mac: string) => one<Schemas["ClientView"]>("/unifi/clients", (c) => c.mac === mac),
    device: (mac: string) => one<Schemas["DeviceView"]>("/unifi/devices", (d) => d.mac === mac),
    policy: (id: string) => one<Schemas["PolicyRow"]>("/unifi/network-policies", (p) => p.network === id),
    networkOf: (id: string) => one<Schemas["NetworkView"]>("/unifi/networks", (n) => n.id === id),
    profile: async (id: string) => (await t.get<Schemas["ProfileDef"]>(`/profiles/${id}`)).body,
    write: (edge: string, generation: string, op: Schemas["WriteRequest"]) => t.ask<Schemas["WriteView"] & Refused>("POST", "/unifi/writes", { edge, generation, op }),
  };
}

const LISTS = ["status", "controllers", "networks", "clients", "devices", "known-devices", "bindings", "network-policies", "profile-usage", "writes"];

describe.each(Object.keys(SAMPLES) as Sample[])("in the sample %s", (sample) => {
  test("every list and every gateway answers in Core's form", async () => {
    const { get } = network(sample);
    for (const list of LISTS) await get(`/unifi/${list}`);
    await get("/edges/pending");
    const { body: profiles } = await get<Page<{ id: string }>>("/profiles?limit=500");
    for (const { id } of profiles.items.slice(0, 12)) {
      await get(`/profiles/${id}/resolved`);
      await get(`/profiles/${id}/lookup-scopes`);
    }
    const { body: edges } = await get<Page<{ id: string }>>("/edges");
    for (const { id } of edges.items) {
      await get(`/edges/${id}/status`);
      await get(`/edges/${id}/resolved`);
      for (const list of ["networks", "clients", "devices", "bindings", "network-policies", "writes"]) await get(`/unifi/${list}?edge=${id}`);
    }
    expect(edges.items.length > 0).toBe(sample !== "new");
  });
});

test("the many profiles of the full sample come in pages, each once", async () => {
  const { get } = network("full");
  const ids: string[] = [];
  let cursor: string | null = "";
  while (cursor !== null) {
    const { body }: { body: Page<{ id: string }> } = await get(`/profiles?limit=25${cursor && `&cursor=${cursor}`}`);
    ids.push(...body.items.map((p) => p.id));
    cursor = body.next_cursor;
  }
  expect(new Set(ids).size).toBe(ids.length);
  expect(ids.length).toBeGreaterThan(60);
});

test("a new installation has the starter profile and no gateway", async () => {
  const { get } = network("new");
  expect((await get<Page<{ id: string }>>("/profiles")).body.items.map((p) => p.id)).toEqual([PROFILE.default]);
  expect((await get<Page<unknown>>("/edges/pending")).body.items).toEqual([]);
});

describe("the gateways", () => {
  test("Home runs everything, Office has no controller, and Cabin is offline", async () => {
    const { status, unifi } = network();
    const [home, office, cabin] = [await status(EDGE_HOME), await status(EDGE_OFFICE), await status(EDGE_CABIN)];
    expect(home.rollout.state).toBe("applied");
    expect(home.guard?.state).toBe("ok");
    expect(home.conditions).toMatchObject([{ kind: "unifi_assignment_conflict", key: `group:${DEVICE.laptop}`, severity: "warning" }]);
    expect(office.release_state).toMatchObject({ relation: "edge_newer", next: "downgrade" });
    expect(office.guard?.state).toBe("not_installed");
    expect(await unifi(EDGE_OFFICE)).toBeUndefined();
    expect(cabin).toMatchObject({ online: false, session: null, rollout: { state: "unconfirmed", config: { reason: "offline" } } });
    expect((await unifi(EDGE_CABIN))?.site.freshness).toBe("stale");
  });

  test("the full sample shows one in trouble, one that refuses DNS, and one that never connected", async () => {
    const { status, unifi, get } = network("full");
    expect(await status(EDGE_WAREHOUSE)).toMatchObject({
      activation: { state: "retrying" }, config_held: { reason: "over_budget" }, release_state: { relation: "edge_older", next: "blocked" }, rollout: { state: "failed" },
    });
    expect(await unifi(EDGE_ANNEX)).toMatchObject({ state: "expired", ready: false, last_read: { complete: false, error: { code: "unauthorized" } } });
    const { items } = (await get<Page<Schemas["EdgeView"]>>("/edges")).body;
    const never = items.find((e) => e.status?.last_seen === null);
    expect(await status(never?.id ?? "none")).toMatchObject({ online: false, hello: null, interfaces: { state: "never" } });
  });

  test("a saved setting is offered to the gateway and applied a little later", async () => {
    const { status, get, ask, clock, core } = network();
    const events: string[] = [];
    core.listen((e) => events.push(e.type));
    const { body: view } = await get<Schemas["View"]>(`/edges/${EDGE_HOME}/resolved`);
    const stored = view.stored as Schemas["EdgeDef"];
    const saved = await ask(`PUT`, `/edges/${EDGE_HOME}?base_revision=${view.revision ?? ""}`, { ...stored, cache: { size_mib: 32 } });
    expect(saved.status).toBe(200);
    expect((await status(EDGE_HOME)).activation?.state).toBe("activating");
    expect((await status(EDGE_HOME)).rollout.config).toMatchObject({ state: "pending", reason: "activating" });
    clock.advance(5_000);
    expect((await status(EDGE_HOME)).rollout.state).toBe("applied");
    expect(events).toContain("edge_status");
    const again = await ask<Refused>("PUT", `/edges/${EDGE_HOME}?base_revision=${view.revision ?? ""}`, stored);
    expect([again.status, again.body.error.code]).toEqual([409, "intent_changed"]);
  });

  test("an approved key becomes a gateway that connects, and its controller is read once it is set", async () => {
    const { status, unifi, get, ask, clock } = network();
    const [pending] = (await get<Page<Schemas["PendingEdge"]>>("/edges/pending")).body.items;
    const { body } = await ask<Schemas["Outcome"]>("POST", `/edges/pending/${pending?.key_path ?? ""}/approve`, { name: "Workshop" });
    const { id } = body;
    expect(id).toMatch(/^gw-[0-9a-f]{8}$/);
    expect((await get<Page<unknown>>("/edges/pending")).body.items).toEqual([]);
    expect((await status(id)).last_seen).toBeNull();
    clock.advance(10_000);
    expect(await status(id)).toMatchObject({ online: true, rollout: { state: "applied" } });

    const controller = { url: "https://192.0.2.9", api_key_secret: SECRET.homeController };
    await ask("PUT", `/unifi/controllers/${id}?revision=new`, controller);
    expect((await unifi(id))?.site.freshness).toBe("missing");
    clock.advance(10_000);
    expect(await unifi(id)).toMatchObject({ state: "active", site: { freshness: "fresh" } });
    expect((await get<unknown[]>(`/unifi/networks?edge=${id}`)).body).toHaveLength(1);
    const late = await ask<Refused>("PUT", `/unifi/controllers/${id}?revision=new`, controller);
    expect([late.status, late.body.error.code]).toEqual([409, "controller_changed"]);
  });

  test("a key is refused that is no key or that another gateway has", async () => {
    const { ask, get } = network();
    const codeOf = async (key: string) => (await ask<Refused>("POST", "/edges", { name: "Copy", key })).body.error.issues?.[0]?.code;
    expect(await codeOf("SHA256:short")).toBe("bad_key");
    const { body } = await get<Page<Schemas["EdgeView"]>>("/edges");
    expect(await codeOf(body.items[0]?.key ?? "")).toBe("duplicate_key");
    expect((await ask("POST", "/edges", { name: "Shed", key: fingerprint("shed") })).status).toBe(201);
  });

  test("a deleted gateway leaves its redirects to be removed by hand", async () => {
    const { ask, get, unifi, core } = network();
    await ask("DELETE", `/edges/${EDGE_CABIN}`);
    expect((await get<Page<{ id: string }>>("/edges")).body.items.map((e) => e.id)).not.toContain(EDGE_CABIN);
    expect(await unifi(EDGE_CABIN)).toBeUndefined();
    expect(core.areas.network.controllers().map((c) => c.edge)).toEqual([EDGE_HOME]);
    const rows = (await get<Schemas["PolicyRow"][]>("/unifi/network-policies")).body.filter((r) => r.edge === EDGE_CABIN);
    expect(rows).toMatchObject([{ network: NETWORK.cabin, editable: false, nat: [{ state: "cleanup_pending", error: { code: "unproven" } }] }]);
    expect((await ask("DELETE", `/unifi/network-policies/cleanup/${rows[0]?.nat[0]?.marker ?? ""}`)).status).toBe(204);
  });

  test("a flush waits until the gateway has done it", async () => {
    const { ask, status, clock, core } = network();
    await ask("POST", `/edges/${EDGE_HOME}/flush`, {});
    expect((await status(EDGE_HOME)).requests[0]).toMatchObject({ kind: "flush_dns", state: "pending" });
    await ask("POST", `/edges/${EDGE_CABIN}/flush`, {});
    clock.advance(5_000);
    expect((await status(EDGE_HOME)).requests[0]?.state).toBe("applied");
    expect((await status(EDGE_CABIN)).requests[0]?.state).toBe("pending");
    expect((await ask("POST", "/edges/gw-none/flush", {})).status).toBe(404);

    await ask("POST", `/edges/${EDGE_HOME}/flush`, { provider: LOOKUP.quad9 });
    expect(core.areas.dns.lookups.isPending(LOOKUP.quad9, EDGE_HOME)).toBe(true);
    clock.advance(10_000);
    expect(core.areas.dns.lookups.isPending(LOOKUP.quad9, EDGE_HOME)).toBe(false);
    const unused = await ask<Refused>("POST", `/edges/${EDGE_HOME}/flush`, { provider: LOOKUP.reputation });
    expect([unused.status, unused.body.error.code]).toEqual([409, "not_on_edge"]);
  });
});

describe("UniFi", () => {
  test("a new value of its API key starts a controller anew, and lets Picket in again where the old one was refused", async () => {
    const { ask, unifi, status, clock, get } = network("full");
    const before = await unifi(EDGE_ANNEX);
    await ask("PUT", `/secrets/${SECRET.cabinController}`, { display_name: "Another name" });
    expect((await unifi(EDGE_ANNEX))?.controller.generation).toBe(before?.controller.generation);
    await ask("PUT", `/secrets/${SECRET.cabinController}`, { value: "a made-up key" });
    expect((await unifi(EDGE_ANNEX))?.site.freshness).toBe("missing");
    clock.advance(10_000);
    const after = await unifi(EDGE_ANNEX);
    expect(after).toMatchObject({ state: "active", site: { freshness: "fresh" }, last_read: { complete: true } });
    expect(after?.controller.generation).not.toBe(before?.controller.generation);
    expect((await status(EDGE_ANNEX)).conditions.map((c) => (c as { kind: string }).kind)).not.toContain("unifi_controller");
    expect((await get<Schemas["BindingView"][]>(`/unifi/bindings?edge=${EDGE_ANNEX}`)).body.map((b) => b.state)).toEqual(["controller_changed"]);
  });

  test("a controller is read once, also when its other settings change meanwhile, and keeps its trust store", async () => {
    const { core, clock, ask, get, unifi } = network("basic");
    const { url } = core.areas.network.unifi.controllers.get(EDGE_HOME) ?? { url: "" };
    const save = (more: object) => ask("PUT", `/unifi/controllers/${EDGE_HOME}`, { url, api_key_secret: SECRET.homeController, trust_store: STORE.home, ...more });
    expect((await save({})).status).toBe(200);
    clock.advance(1_000);
    await save({ refresh_s: 600 });
    clock.advance(20_000);
    expect(await unifi(EDGE_HOME)).toMatchObject({ site: { freshness: "fresh" } });
    expect((await get<Schemas["References"]>(`/references?kind=trust_store&id=${STORE.home}`)).body.used_by).toContainEqual(expect.objectContaining({ kind: "edge", id: EDGE_HOME }));
    expect((await ask("DELETE", `/trust-stores/${STORE.home}`)).status).toBe(422);
  });

  test("what a client gets follows its network and its groups", async () => {
    const { client, device, core } = network();
    const ordinary = (v: { effective: Schemas["EffectiveView"][] }) => v.effective[0]?.ordinary;
    expect(ordinary(await client(DEVICE.build))).toMatchObject({ profile: PROFILE.default, selected: "network_profile" });
    expect(ordinary(await client(DEVICE.tablet))).toMatchObject({ profile: PROFILE.kids, selected: "group_profile" });
    expect(ordinary(await client(DEVICE.laptop))).toMatchObject({ refusal: "group_conflict" });
    expect(ordinary(await device(DEVICE.switch))).toMatchObject({ profile: PROFILE.default, selected: "device_tag" });
    const access = (name: string) => core.world.devices.filter((d) => d.name === name).map((d) => core.areas.network.accessOf(d))[0];
    expect(access("Lab sensor")?.refusal).toBe("network_unassigned");
    expect(access("New access point")?.refusal).toBe("pending_adoption");
    expect(access("Living room TV")?.named).toEqual([PROFILE.kids, PROFILE.media]);
  });

  test("a write goes to the controller, is read back, and then active on the gateway", async () => {
    const { write, client, get, clock, status } = network();
    const { generation } = await client(DEVICE.laptop);
    const states: [string | undefined, boolean | undefined][] = [];
    const look = async () => {
      const [w] = (await get<Schemas["WriteView"][]>(`/unifi/writes?edge=${EDGE_HOME}`)).body;
      states.push([w?.state, w?.activation[0]?.active]);
    };
    expect((await write(EDGE_HOME, generation, { set_profiles: { mac: DEVICE.laptop, profile: PROFILE.work, allowed: [PROFILE.work, PROFILE.kids] } })).status).toBe(202);
    await look();
    for (const ms of [1_500, 2_000, 4_000]) {
      clock.advance(ms);
      await look();
    }
    expect(states).toEqual([["requested", false], ["accepted", false], ["verified", false], ["verified", true]]);
    expect(await client(DEVICE.laptop)).toMatchObject({ profiles: [PROFILE.work], allowed: [PROFILE.kids] });
    expect((await status(EDGE_HOME)).conditions).toEqual([]);

    await write(EDGE_HOME, generation, { rename_client: { mac: DEVICE.laptop, name: "Study laptop" } });
    clock.advance(4_000);
    expect((await client(DEVICE.laptop)).name).toBe("Study laptop");
  });

  test("a write is refused for another controller, an old read and an unknown device", async () => {
    const { write, client, unifi } = network();
    const { generation } = await client(DEVICE.tv);
    const op = { rename_client: { mac: DEVICE.tv, name: "TV" } };
    expect((await write(EDGE_HOME, "0000000000000000", op)).body.error.code).toBe("controller_changed");
    expect((await write(EDGE_OFFICE, generation, op)).body.error.code).toBe("no_controller");
    expect((await write(EDGE_CABIN, (await unifi(EDGE_CABIN))?.controller.generation ?? "", op)).body.error.code).toBe("stale_read");
    expect((await write(EDGE_HOME, generation, { rename_client: { mac: "02:00:00:ff:ff:ff", name: "x" } })).status).toBe(422);
  });

  test("a network's profile decides for its clients, and its DNS is redirected once the gateway knows", async () => {
    const { ask, networkOf, policy, clock, get } = network();
    const lab = await networkOf(NETWORK.lab);
    const binding = { edge: EDGE_HOME, generation: lab.generation, object: lab.id, profile: PROFILE.default };
    const saved = await ask<Schemas["BindingView"][]>("POST", "/unifi/bindings", { base: {}, upsert: [binding, { ...binding, profile: PROFILE.guests, additional: true }] });
    expect(saved.body.map((b) => b.state)).toEqual(["active", "active"]);
    expect(await policy(NETWORK.lab)).toMatchObject({ redirect: true, nat: [], status: null });
    clock.advance(4_000);
    expect(await policy(NETWORK.lab)).toMatchObject({ nat: [{ state: "verified" }], status: { families: [{ dns: "redirect" }, { dns: "reject" }] } });
    const sensor = (await get<Schemas["ClientView"][]>("/unifi/clients")).body.find((c) => c.network_id === lab.id);
    expect(sensor?.effective[0]).toMatchObject({ ordinary: { profile: PROFILE.default }, named: { profiles: [PROFILE.default, PROFILE.guests] } });

    const stale = await ask<Refused>("POST", "/unifi/bindings", { base: {}, upsert: [binding] });
    expect([stale.status, stale.body.error.code]).toEqual([409, "intent_changed"]);
    const base = Object.fromEntries(saved.body.map((b) => [b.id, b.profile]));
    const orphans = await ask<Refused>("POST", "/unifi/bindings", { base, delete: [saved.body[0]?.id] });
    expect(orphans.body.error.code).toBe("has_additional");
    await ask("POST", "/unifi/bindings", { base, delete: saved.body.map((b) => b.id) });
    expect((await policy(NETWORK.lab)).nat).toMatchObject([{ state: "cleanup_pending", error: { code: "remove_pending" } }]);
    clock.advance(10_000);
    expect((await policy(NETWORK.lab)).nat).toEqual([]);
  });

  test("a destination policy is kept, and another key suspends it until it is confirmed again", async () => {
    const { ask, policy, clock, get } = network();
    const before = await policy(NETWORK.lab);
    const next = { ...DEFAULT_POLICY, network: NETWORK.lab, destination: "monitor" };
    const body = { edge: EDGE_HOME, generation: before.generation, base: before.policy, policy: next };
    expect((await ask<Schemas["PolicyRow"]>("PUT", "/unifi/network-policies", body)).body.policy).toEqual(next);
    expect((await ask<Refused>("PUT", "/unifi/network-policies", body)).body.error.code).toBe("intent_changed");
    clock.advance(5_000);
    expect((await policy(NETWORK.lab)).status?.destination).toBe("monitor");

    const controller = (await get<Schemas["ControllerView"][]>("/unifi/controllers")).body.find((c) => c.edge === EDGE_HOME);
    await ask("PUT", `/unifi/controllers/${EDGE_HOME}`, { url: controller?.url, api_key_secret: SECRET.cabinController, pin_sha256: controller?.pin_sha256 });
    clock.advance(10_000);
    const suspended = await policy(NETWORK.lab);
    expect(suspended.suspended).toMatch(/another controller/);
    expect((await get<Schemas["BindingView"][]>(`/unifi/bindings?edge=${EDGE_HOME}`)).body.every((b) => b.state === "controller_changed")).toBe(true);
    await ask("PUT", "/unifi/network-policies", { ...body, generation: suspended.generation, base: next });
    expect((await policy(NETWORK.lab)).suspended).toBeNull();
  });

  test("the redirect of a deleted network is dismissed once", async () => {
    const { ask, policy } = network();
    expect((await policy(NETWORK.guestLab)).nat).toMatchObject([{ state: "cleanup_pending", error: { code: "released" } }]);
    const path = `/unifi/network-policies/cleanup/${LEFT_REDIRECT.marker}`;
    expect((await ask("DELETE", path)).status).toBe(204);
    expect((await ask("DELETE", path)).status).toBe(404);
  });
});

describe("the profiles", () => {
  test("a new one is refused with a wrong id or a name in use, and its groups come to UniFi later", async () => {
    const { ask, get, client, write, clock } = network();
    const codeOf = async (body: unknown) => (await ask<Refused>("POST", "/profiles", body)).body.error.issues?.[0]?.code;
    expect(await codeOf({ id: "x_y", name: "X" })).toBe("bad_profile_id");
    expect(await codeOf({ id: "tele", name: "X", dns_name: "tv" })).toBe("duplicate_dns_name");
    expect((await ask("POST", "/profiles", { id: "lab", name: "Lab", block: [BUNDLE.block] })).status).toBe(201);
    const usage = async () => (await get<Schemas["ProfileUsage"][]>("/unifi/profile-usage?profile=lab")).body[0]?.objects.map((o) => o.state);
    expect(new Set(await usage())).toEqual(new Set(["missing"]));
    const { generation } = await client(DEVICE.tv);
    const op = { set_profiles: { mac: DEVICE.tv, profile: "lab" } };
    expect((await write(EDGE_HOME, generation, op)).body.error.code).toBe("not_ready");
    clock.advance(5_000);
    expect(new Set(await usage())).toEqual(new Set(["ready"]));
    expect((await write(EDGE_HOME, generation, op)).status).toBe(202);
  });

  test("a deleted one takes its groups with it, and its networks' clients get no answers", async () => {
    const { ask, networkOf, client } = network();
    await ask("DELETE", `/profiles/${PROFILE.guests}`);
    expect((await networkOf(NETWORK.guests)).bindings).toMatchObject([{ state: "profile_missing" }]);
    expect((await client(DEVICE.laptop)).profiles).toEqual([PROFILE.kids]);
    expect((await client(DEVICE.guestLaptop)).effective[0]?.ordinary.refusal).toBe("network_unassigned");
  });

  test("a trial starts with a bundle of its own and ends by stopping, keeping or promoting it", async () => {
    const { ask, profile, core } = network();
    const start = async () => (await ask<Schemas["TrialOutcome"]>("POST", `/profiles/${PROFILE.work}/trials`, { feed: FEED.social })).body;
    const of = ({ bundle }: { bundle: string }) => `/profiles/${PROFILE.work}/trials/${bundle}`;

    const stopped = await start();
    expect((await profile(PROFILE.work)).trial_bundles).toEqual([stopped.bundle]);
    expect(core.config.bundles.get(stopped.bundle)).toMatchObject({ trial_profile: PROFILE.work, feeds: [{ feed: FEED.social }] });
    const old = await ask<Refused>("DELETE", `${of(stopped)}?base_revision=${"0".repeat(32)}`);
    expect([old.status, old.body.error.code]).toEqual([409, "intent_changed"]);
    expect((await ask<Schemas["TrialOutcome"]>("DELETE", of(stopped))).body).toMatchObject({ deleted: true, bundle_revision: null });
    expect((await ask("DELETE", of(stopped))).status).toBe(404);

    const kept = await start();
    expect((await ask<Schemas["TrialOutcome"]>("POST", `${of(kept)}/keep`)).body.deleted).toBe(false);
    expect((await profile(PROFILE.work)).block).toContain(kept.bundle);
    expect(core.config.bundles.get(kept.bundle)?.trial_profile).toBeNull();

    const promoted = await start();
    expect((await ask("POST", `${of(promoted)}/promote`, { into: BUNDLE.allow })).status).toBe(422);
    const { body } = await ask<Schemas["TrialOutcome"]>("POST", `${of(promoted)}/promote`, { into: BUNDLE.block });
    expect(body).toMatchObject({ into: BUNDLE.block, deleted: true, effects: { builds: [BUNDLE.block] } });
    expect(core.config.bundles.get(BUNDLE.block)?.feeds?.map((f) => f.feed)).toContain(FEED.social);
    expect(core.areas.network.trials.all().filter((t) => t.profile === PROFILE.work && t.to !== null)).toHaveLength(3);
  });

  test("a name is checked step by step in the order of a gateway", async () => {
    const { ask } = network();
    const check = async (profile: string, name: string, more = {}) => (await ask<Schemas["NameCheck"]>("POST", `/profiles/${profile}/check-name`, { name, ...more })).body;
    expect((await check(PROFILE.default, "ads.example.net")).decision).toEqual({ kind: "block", bundle: BUNDLE.block });
    expect((await check(PROFILE.default, "cdn.shop.example")).decision).toEqual({ kind: "allow", bundle: BUNDLE.allow });
    const social = await check(PROFILE.default, "chat.social.example", { answers: [{ value: "tracker.example.com", value_type: "name", qtype: "CNAME" }] });
    expect(social.decision.kind).toBe("none");
    expect(social.steps.find((s) => s.step === "trial_bundle")).toMatchObject({ id: BUNDLE.trial, result: "would_block" });
    expect(social.answers).toMatchObject([{ decision: { kind: "block" } }]);
    expect((await check(PROFILE.kids, "weather.example")).steps.at(-1)).toMatchObject({ step: "lookup", result: "asked" });
    expect((await check(PROFILE.default, "app.localhost")).decision).toMatchObject({ kind: "local", addresses: ["127.0.0.1"] });
    expect((await ask("POST", `/profiles/${PROFILE.default}/check-name`, { name: "two..dots" })).status).toBe(400);
  });
});
