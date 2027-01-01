import { X509Certificate } from "node:crypto";
import { describe, expect, test } from "vitest";
import openapi from "@/api/openapi.json";
import { EDGE_HOME } from "../ids";
import type { Schemas } from "../routes";
import { SAMPLES, type Sample } from "../samples";
import { testCore } from "../testing";
import { DAY, HOUR, plainIso, SECOND } from "../time";
import { BUNDLE, FEED, PLUGIN, PROXY, QUEUE, SECRET, STORE } from "../world";
import { readCertificates } from "./system/certificates";
import { CLIENT_CERTIFICATE_PEM, EXPIRED_CA_PEM, HOME_CA_PEM, LAN_ROOTS } from "./system/sample-certificates";
import { DEFAULTS } from "./system/settings";

type Page<T> = { items: T[]; next_cursor: string | null };
type Refused = { error: { code: string; message: string; issues?: Schemas["Issue"][] } };
type Settings = Schemas["SettingsView"];

describe.each(Object.keys(SAMPLES) as Sample[])("the sample %s", (sample) => {
  test("answers each list of the area in Core's form", async () => {
    const { get } = testCore(sample);
    for (const path of ["/proxies", "/sqs-queues", "/sqs-queue-status", "/trust-stores", "/secrets"]) {
      const first = await get<Page<unknown>>(`${path}?limit=50`);
      expect(first.status, path).toBe(200);
      expect(first.body.next_cursor !== null, path).toBe(sample === "full");
      if (sample === "new") expect(first.body.items, path).toEqual([]);
      if (first.body.next_cursor) expect((await get<Page<unknown>>(`${path}?limit=50&cursor=${first.body.next_cursor}`)).body.items[0]).not.toEqual(first.body.items[0]);
    }
    for (const path of ["/session", "/account", "/identity", "/settings", "/plugins", "/instance/recovery", "/instance/backup", "/config/issues"]) expect((await get(path)).status, path).toBe(200);
  });
});

test("the settings' defaults are Core's", () => {
  const { properties } = openapi.components.schemas.Settings as unknown as { properties: Record<string, { default: unknown }> };
  expect(DEFAULTS).toEqual(Object.fromEntries(Object.entries(properties).map(([key, { default: value }]) => [key, value])));
});

test("certificates are read as OpenSSL reads them, and the LAN CA's fingerprints are theirs", () => {
  for (const pem of [HOME_CA_PEM, EXPIRED_CA_PEM, CLIENT_CERTIFICATE_PEM, ...LAN_ROOTS.map((r) => r.pem)]) {
    const cert = new X509Certificate(pem);
    expect(readCertificates(pem, false)[0]).toEqual({
      subject: cert.subject.replaceAll("\n", ", "), issuer: cert.issuer.replaceAll("\n", ", "),
      not_before: plainIso(cert.validFromDate.getTime()), not_after: plainIso(cert.validToDate.getTime()), ca: cert.ca,
    });
  }
  for (const { pem, fingerprint } of LAN_ROOTS) expect(`SHA256:${new X509Certificate(pem).fingerprint256.replaceAll(":", "").toLowerCase()}`).toBe(fingerprint);
});

test("signing out closes every other route until the next sign-in", async () => {
  const { ask, get } = testCore();
  const before = await get<Schemas["SessionView"]>("/session");
  expect((await ask<Refused>("DELETE", "/session?session=another")).body.error.code).toBe("session_mismatch");
  expect((await ask("DELETE", `/session?session=${before.body.id}`)).status).toBe(204);
  for (const path of ["/session", "/settings", "/proxies"]) expect(await get<Refused>(path)).toMatchObject({ status: 401, body: { error: { code: "unauthenticated" } } });
  expect((await ask<Refused>("POST", "/session", { user: "admin", password: "wrong" })).body.error.code).toBe("invalid_credentials");
  const after = await ask<Schemas["SessionView"]>("POST", "/session", { user: "admin", password: "anything" });
  expect(after.body.id).not.toBe(before.body.id);
  expect((await get("/settings")).status).toBe(200);
});

test("the account keeps its preferences and takes a new password", async () => {
  const { ask, get } = testCore();
  await ask("PUT", "/account/preferences", { compact_rows: true });
  expect((await ask("POST", "/account/password", { current: "wrong", new: "x" })).status).toBe(403);
  expect((await ask("POST", "/account/password", { current: "old", new: "" })).status).toBe(422);
  const [account, session] = [await get<Schemas["AccountView"]>("/account"), await get<Schemas["SessionView"]>("/session")];
  expect(account.body.compact_rows).toBe(true);
  expect((await ask("POST", "/account/password", { current: "old", new: "new" })).status).toBe(204);
  expect((await get<Schemas["AccountView"]>("/account")).body.password_changed_at).not.toBe(account.body.password_changed_at);
  expect((await get<Schemas["SessionView"]>("/session")).body.id).not.toBe(session.body.id);
});

describe("settings", () => {
  test("are kept, follow their defaults again with null, and refuse a stale base", async () => {
    const { core, ask, get } = testCore();
    const { version } = (await get<Settings>("/settings")).body;
    expect(core.areas.system.shortTermMs()).toBe(3 * DAY);
    const saved = (await ask<Settings>("PUT", `/settings?base_version=${version}`, { retention: { short_term: "5d" }, dnssec: { audit: { enabled: false } } })).body;
    expect(saved.stored).toEqual(expect.arrayContaining(["dnssec.audit.enabled", "retention.short_term"]));
    expect(saved.settings.retention).toEqual({ ...DEFAULTS.retention, short_term: "5d" });
    expect(core.areas.system.shortTermMs()).toBe(5 * DAY);
    expect(await ask<Refused>("PUT", `/settings?base_version=${version}`, { retention: { short_term: "1d" } })).toMatchObject({ status: 409, body: { error: { code: "settings_changed" } } });
    const reset = (await ask<Settings>("PUT", "/settings", { retention: { short_term: null } })).body;
    expect(reset.settings.retention).toEqual(DEFAULTS.retention);
    expect(reset.stored).not.toContain("retention.short_term");
  });

  test("name the setting that Core refuses, and change nothing", async () => {
    const { ask, get } = testCore();
    const before = (await get<Settings>("/settings")).body;
    for (const [patch, id] of [
      [{ web: { port: 0 } }, "web.port"],
      [{ retention: { short_term: "10m" } }, "retention.short_term"],
      [{ dnssec: { group: "nowhere" } }, "dnssec.group"],
      [{ metrics: { enabled: true, port: 0 } }, "metrics.port"],
    ] as const) {
      const { status, body } = await ask<Refused>("PUT", "/settings", patch);
      expect([status, body.error.issues?.[0]?.id]).toEqual([422, id]);
    }
    expect((await get<Settings>("/settings")).body).toEqual(before);
  });

  test("keep logs for 12 hours in the sample with expired logs", () => {
    const { core } = testCore("outage");
    expect(core.areas.system.shortTermMs()).toBe(12 * HOUR);
  });

  test("conflict when someone else saves first", async () => {
    const { ask, get } = testCore("basic", ["conflicts"]);
    const { version } = (await get<Settings>("/settings")).body;
    expect((await ask("PUT", `/settings?base_version=${version}`, { feeds: { max_per_provider: 5 } })).status).toBe(409);
  });
});

test("a rotation brings a new root, which the gateways that are online serve soon", async () => {
  const { core, clock, ask, get } = testCore();
  const events: string[] = [];
  core.listen((event) => events.push(event.type));
  const root = (await get<Settings>("/settings")).body.lanca.fingerprint;
  expect((await ask<Refused>("POST", "/lanca/rotate", { rotate_from: "SHA256:other" })).body.error.code).toBe("lanca_root_changed");
  // Refused, a save with a rotation changes neither.
  const both = (port: number) => ({ web: { port }, lanca: { rotate_from: root, zones: ["lan.example", "home.arpa"] } });
  const before = (await get<Settings>("/settings")).body;
  expect((await ask("PUT", "/settings", both(0))).status).toBe(422);
  expect((await ask("PUT", "/settings", { ...both(9443), lanca: { rotate_from: "SHA256:other", zones: ["lan.example"] } })).status).toBe(409);
  expect((await get<Settings>("/settings")).body).toEqual(before);
  const { body } = await ask<Settings>("PUT", "/settings", both(9443));
  expect(body.settings).toMatchObject({ web: { port: 9443 }, edge_dns: { name: "dns.lan.example" } });
  expect(body.lanca.fingerprint).not.toBe(root);
  expect(body.settings.lanca?.zones).toEqual(["lan.example", "home.arpa"]);
  expect(new Set(body.lanca.listeners.map((l) => l.state))).toEqual(new Set(["other_root", "offline"]));
  clock.advance(5 * SECOND);
  expect(new Set((await get<Settings>("/settings")).body.lanca.listeners.map((l) => l.state))).toEqual(new Set(["current", "offline"]));
  expect(events).toEqual(expect.arrayContaining(["lanca", "lanca_served"]));
  expect((await get<Schemas["IdentityInfo"]>("/identity")).body.lanca_fingerprint).toBe(body.lanca.fingerprint);
});

describe("secrets", () => {
  const list = async (get: ReturnType<typeof testCore>["get"]) => (await get<Page<Schemas["SecretView"]>>("/secrets")).body.items;

  test("are added, changed on what was read, and deleted once nothing uses them", async () => {
    const { ask, get } = testCore();
    expect((await ask("PUT", "/secrets/new-key?create_only=true", { value: "one", display_name: "New key" })).status).toBe(200);
    expect((await ask<Refused>("PUT", "/secrets/new-key?create_only=true", { value: "two" })).body.error.code).toBe("secret_exists");
    const first = (await list(get)).find((s) => s.name === "new-key");
    expect(first).toMatchObject({ display_name: "New key", has_value: true, edges: [] });
    await ask("PUT", `/secrets/new-key?revision=${first?.revision}`, { value: "two" });
    expect((await ask<Refused>("PUT", `/secrets/new-key?revision=${first?.revision}`, { value: "three" })).body.error.code).toBe("secret_changed");
    expect((await ask("DELETE", "/secrets/new-key")).status).toBe(204);
    expect((await ask("DELETE", `/secrets/${SECRET.partner}`)).status).toBe(422);
    expect((await list(get)).map((s) => s.name)).toContain(SECRET.partner);
  });

  test("reach the gateways that are online a moment after a change", async () => {
    const { clock, ask, get } = testCore();
    const states = async () => (await list(get)).find((s) => s.name === SECRET.proxy)?.edges.map((e) => `${e.online} ${e.state}`).sort();
    expect(await states()).toEqual(["false applied", "true applied", "true applied"]);
    await ask("PUT", `/secrets/${SECRET.proxy}`, { value: "other" });
    expect(await states()).toEqual(["false pending", "true pending", "true pending"]);
    clock.advance(5 * SECOND);
    expect(await states()).toEqual(["false pending", "true applied", "true applied"]);
  });

  test("show also what nothing provides, and another source's", async () => {
    const { get } = testCore("full");
    const all = (await get<Page<Schemas["SecretView"]>>("/secrets?limit=500")).body.items;
    const of = (name: string) => all.find((s) => s.name === name);
    expect(of("retired-key")).toMatchObject({ has_value: false, source_unavailable: false });
    expect(of("archive-key")).toMatchObject({ has_value: false, source_unavailable: true });
    expect(of("scanner-key")).toMatchObject({ source: "vault", writable: false });
  });
});

describe("connections", () => {
  test("a trust store takes certificates only, and shows what they say", async () => {
    const { ask, get } = testCore();
    expect((await get<Schemas["TrustStoreDef"]>(`/trust-stores/${STORE.home}`)).body.certificates?.map((c) => c.subject)).toEqual([
      "O=Example household, CN=Home CA", "O=Example household, CN=Home CA 2027",
    ]);
    const refused = await ask<Refused>("POST", "/trust-stores", { id: "x", name: "X", pem: "not a certificate" });
    expect(refused.body.error.issues?.[0]).toMatchObject({ field: "pem", code: "bad_trust_store" });
    const garbled = HOME_CA_PEM.replace("MIIB", "AAAA");
    expect((await ask("POST", "/trust-stores", { id: "x", name: "X", pem: garbled })).status).toBe(422);
    const old = (await ask<Schemas["Outcome"]>("POST", "/trust-stores", { id: "old", name: "Old", pem: EXPIRED_CA_PEM })).body;
    expect(old.warnings.map((w) => w.code)).toEqual(["certificate_expired"]);
    expect((await get<Page<Schemas["Issue"]>>("/config/issues")).body.items.map((i) => i.id)).toContain("old");
  });

  test("a proxy's test says of Core and each gateway whether it gets there", async () => {
    const { ask } = testCore();
    const states = async (id: string) => (await ask<Schemas["ProxyTestResult"]>("POST", `/proxies/${id}/test`)).body.senders.map((s) => s.state);
    expect(await states(PROXY.outbound)).toEqual(["reachable", "reachable", "reachable", "offline"]);
    expect(await states(PROXY.lab)).toEqual(["unreachable", "unreachable", "disabled", "disabled"]);
    expect((await ask<Refused>("POST", "/proxies", { id: "p", name: "P", address: "proxy.example:1" })).body.error.issues?.[0]?.field).toBe("address");
    expect((await ask("POST", "/proxies", { id: "p", name: "P", address: "192.0.2.9:3128", protocol: "http" })).status).toBe(201);
    expect(await states("p")).toEqual(["reachable", "disabled", "disabled", "disabled"]);
  });

  test("a queue is asked only while a provider that is on subscribes to it", async () => {
    const { core, get } = testCore();
    const status = async (id: string) => (await get<Schemas["QueueStatus"]>(`/sqs-queues/${id}/status`)).body;
    expect(await status(QUEUE.staging)).toMatchObject({ subscribers: [], polled: false, last_receive_at: null });
    core.config["feed-providers"].save({ id: "p", name: "P", module: "http", trigger: { kind: "sqs", queue: QUEUE.staging } });
    expect(await status(QUEUE.staging)).toMatchObject({ subscribers: ["p"], polled: true });
  });
});

describe("plugins", () => {
  type Plugin = Schemas["PluginView"];
  const plugin = async (get: ReturnType<typeof testCore>["get"], module: string) =>
    (await get<Schemas["PluginList"]>("/plugins")).body.items.find((p) => p.module === module);
  const upload = async (ask: ReturnType<typeof testCore>["ask"], file: string) => {
    const { body } = await ask<Schemas["UploadPermit"]>("POST", "/plugin-uploads", { size: 1000 });
    return { id: body.id, ...(await ask<Schemas["Summary"] & Refused>("PUT", `/plugin-uploads/${body.id}?file_name=${file}`, "the file")) };
  };

  test("one runs, one misses its file and one is switched off", async () => {
    const { get } = testCore();
    const states = (p: Plugin | undefined) => [p?.off, p?.waiting === null];
    expect(states(await plugin(get, PLUGIN.example))).toEqual([false, true]);
    expect(states(await plugin(get, PLUGIN.office))).toEqual([false, false]);
    expect(states(await plugin(get, PLUGIN.team))).toEqual([true, false]);
  });

  test("the list says which providers are disabled, and no other answer does", async () => {
    const { core, ask, get } = testCore();
    core.config["feed-providers"].save({ id: "off", name: "Off", module: PLUGIN.example, enabled: false });
    expect((await plugin(get, PLUGIN.example))?.providers).toContainEqual({ id: "off", name: "Off", enabled: false });
    expect((await plugin(get, PLUGIN.reputation))?.providers.every((p) => p.enabled)).toBe(true);
    const { body } = await ask<Schemas["SwitchOn"]>("POST", `/plugins/${PLUGIN.example}/on/look`);
    expect(body.providers).toContainEqual({ id: "off", name: "Off" });
  });

  test("an uploaded file adds one, updates one, or is refused", async () => {
    const { ask, get } = testCore();
    const added = await upload(ask, "phone-lists-1.2.0");
    expect(added.body).toMatchObject({ module: "phone_lists", version: "1.2.0", replaces: null, size: 1000 });
    expect((await ask("POST", `/plugin-uploads/${added.id}/install`)).status).toBe(204);
    expect(await plugin(get, "phone_lists")).toMatchObject({ version: "1.2.0", waiting: null });
    const update = await upload(ask, `${PLUGIN.office}-1.0.0`);
    expect(update.body).toMatchObject({ replaces: "0.9.2", older: false });
    await ask("POST", `/plugin-uploads/${update.id}/install`);
    expect(await plugin(get, PLUGIN.office)).toMatchObject({ version: "1.0.0", waiting: null });
    expect((await upload(ask, "broken-1.0.0")).body.error.code).toBe("plugin_unusable");
    expect((await ask("POST", `/plugin-uploads/${added.id}/install`)).status).toBe(404);
  });

  test("one in use is switched off only with its providers named, and on again", async () => {
    const { clock, ask, get } = testCore();
    const url = `/plugins/${PLUGIN.reputation}`;
    expect((await ask<Refused>("POST", `${url}/off`, { providers: [] })).body.error.code).toBe("in_use");
    const providers = (await plugin(get, PLUGIN.reputation))?.providers.map((p) => p.id);
    expect((await ask("POST", `${url}/off`, { providers })).status).toBe(204);
    expect((await get<Schemas["LookupModuleInfoList"]>("/lookup-modules")).body.find((m) => m.id === PLUGIN.reputation)).toMatchObject({ off: true });
    const { body } = await ask<Schemas["SwitchOn"]>("POST", `${url}/on/look`);
    expect((await ask("POST", `${url}/on`, { build: body.build })).status).toBe(204);
    clock.advance(3 * SECOND);
    expect(await plugin(get, PLUGIN.reputation)).toMatchObject({ off: false, waiting: null, process: { running: true } });
  });
});

test("references name what uses an object", async () => {
  const { get } = testCore();
  const { body } = await get<Schemas["References"]>(`/references?kind=secret&id=${SECRET.proxy}`);
  expect(body.used_by).toMatchObject([{ kind: "proxy", id: PROXY.outbound, exists: true }]);
});

test("a plugin that is switched off while it starts stays off", async () => {
  const { clock, ask, get } = testCore();
  const path = `/plugins/${PLUGIN.reputation}`;
  const plugin = async () => (await get<Schemas["PluginList"]>("/plugins")).body.items.find((p) => p.module === PLUGIN.reputation);
  const providers = ((await plugin())?.providers ?? []).map((p) => p.id);
  const off = () => ask("POST", `${path}/off`, { providers, secrets_to: {} });
  await off();
  const { body: look } = await ask<{ build: string }>("POST", `${path}/on/look`);
  expect((await ask("POST", `${path}/on`, { build: look.build, secrets_to: {} })).status).toBe(204);
  await off();
  clock.advance(5 * SECOND);
  expect(await plugin()).toMatchObject({ off: true });
  expect((await plugin())?.process?.running ?? false).toBe(false);
});

test("a gateway gets the newest configuration, also when a build of an older change ends later", async () => {
  const { core, clock, ask } = testCore();
  await ask("PUT", `/bundles/${BUNDLE.kids}`, { ...core.config.bundles.intent(BUNDLE.kids), feeds: [{ feed: FEED.video }] });
  clock.advance(SECOND);
  await ask("PUT", "/settings", { retention: { short_term: "2d" } });
  const newest = core.rollout.offered.get(EDGE_HOME);
  clock.advance(20 * SECOND);
  expect(core.rollout.offered.get(EDGE_HOME)).toBe(newest);
  expect(core.rollout.applied.get(EDGE_HOME)?.config).toBe(newest);
});

test("a built-in module is read before a plugin takes its place", async () => {
  const { get } = testCore();
  expect((await get("/plugins/github/built-in")).status).toBe(200);
  expect((await get(`/plugins/${PLUGIN.example}/built-in`)).status).toBe(404);
});
