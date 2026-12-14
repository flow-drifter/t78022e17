// The demo's profiles and edges with live defaults (#71): what a save sets is kept as core keeps
// it, a refused save changes nothing, a read answers what each runs with, and the settings a
// save changes reach what depends on them.
import { describe, expect, it } from "vitest";
import core from "../src/test/fixtures/core.json";
import wave5 from "../src/test/fixtures/w5.json";
import { handle } from "./api";
import { seed } from "./seed";

type Rec = Record<string, unknown>;
type View = { stored: Rec; effective: Rec; provenance: Record<string, { source: string }> };

function demo() {
  const state = seed({ ...wave5, ...core });
  return { state, request: (method: string, path: string, body?: unknown) => handle(state, method, path, new URLSearchParams(), body) };
}

describe("the demo's profiles and edges (#71)", () => {
  it("keep a value set equal to its default, answer reads with what they run with, and change nothing on a refused save", () => {
    const { state, request } = demo();
    const p = state.profiles[0]!;
    const id = p.id ?? "";
    const put = request("PUT", `/profiles/${id}`, { id, name: p.name, block: p.block ?? [], allow: p.allow ?? [], trial_bundles: p.trial_bundles ?? [], query_log: "all", ttl: { max: 60 }, firewall: {} });
    expect(put.status).toBe(200);
    const view = request("GET", `/profiles/${id}/resolved`).body as View;
    expect(view.provenance.query_log?.source).toBe("override");
    // A partial leaf is kept whole; an empty object sets nothing.
    expect(view.stored.ttl).toEqual({ min: 0, max: 60 });
    expect(view.stored).not.toHaveProperty("firewall");
    // A read answers what it runs with, `system` included, and the view says the same.
    const read = request("GET", `/profiles/${id}`).body as Rec;
    expect(read).toHaveProperty("system");
    expect(read.firewall).toMatchObject({ add_entries: true, grace_s: 120 });
    expect(view.effective).toEqual(read);
    // Refused (a bundle both on trial and blocking): nothing changes, the view included.
    const refused = request("PUT", `/profiles/${id}`, { id, name: p.name, block: ["x"], trial_bundles: ["x"], query_log: "none" });
    expect(refused.status).toBe(422);
    expect((request("GET", `/profiles/${id}/resolved`).body as View).stored.query_log).toBe("all");
  });

  it("merge an edge's nested settings, keep its log retention core's after a settings save, and refuse a section reset but the cross-check's", () => {
    const { state, request } = demo();
    const e = state.edges[0]!.def;
    const id = e.id ?? "";
    const put = request("PUT", `/edges/${id}`, { name: e.name, key: e.key, platform: e.platform, cache: { size_mib: 8 }, firewall: { interfaces: [] } });
    expect(put.status).toBe(200);
    const view = request("GET", `/edges/${id}/resolved`).body as View;
    expect(view.provenance["cache.size_mib"]?.source).toBe("override");
    // Its other cache settings stay, from the defaults.
    expect(view.effective.cache).toMatchObject({ size_mib: 8, stale_ttl_s: 30, stale_max_s: 86_400, prefetch_min_hits: 3 });
    expect(request("PUT", "/settings", { retention: { query_logs: "2d" } }).status).toBe(200);
    expect(((request("GET", `/edges/${id}`).body as Rec).logging as Rec).retention_h).toBe(48);
    expect(((request("GET", `/edges/${id}/resolved`).body as View).effective.logging as Rec).retention_h).toBe(48);
    expect(request("PUT", "/settings", { web: null }).status).toBe(422);
    expect(request("PUT", "/settings", { crosscheck: { max_per_minute: 30 } }).status).toBe(200);
    const cc = request("GET", "/settings").body as { settings: { crosscheck: Rec } };
    // The cross-check's other fields stay as they were.
    expect(cc.settings.crosscheck).toMatchObject({ max_per_minute: 30, negative: true, sinkhole: true });
    expect(request("PUT", "/settings", { crosscheck: null }).status).toBe(200);
  });

  it("give an edge draft and an edge's save the installation's log retention, and answer a save without runtime status", () => {
    const { state, request } = demo();
    const e = state.edges[0]!.def;
    const id = e.id ?? "";
    expect(request("PUT", "/settings", { retention: { query_logs: "2d" } }).status).toBe(200);
    const draft = request("POST", "/edge-drafts/resolve", { platform: "debian", logging: { retention_h: 5 } }).body as View;
    expect((draft.effective.logging as Rec).retention_h).toBe(48);
    const put = request("PUT", `/edges/${id}`, { name: e.name, key: e.key, platform: e.platform, limits: { client_qps: 50 } });
    expect(put.status).toBe(200);
    const entity = (put.body as { entity: Rec }).entity;
    expect((entity.logging as Rec).retention_h).toBe(48);
    expect(entity).not.toHaveProperty("status");
    // A read of it still says how it is.
    expect(request("GET", `/edges/${id}`).body as Rec).toHaveProperty("status");
  });

  it("follow core's durations for the log retention, approve a Debian edge with its own budget and no interfaces, and answer a save without listeners", () => {
    const { state, request } = demo();
    for (const [retention, hours] of [["1w", 168], ["1d12h", 36]] as const) {
      expect(request("PUT", "/settings", { retention: { query_logs: retention } }).status).toBe(200);
      expect(((request("POST", "/edge-drafts/resolve", { platform: "unifi" }).body as View).effective.logging as Rec).retention_h).toBe(hours);
      const e = state.edges[0]!.def;
      expect(((request("GET", `/edges/${e.id ?? ""}`).body as Rec).logging as Rec).retention_h).toBe(hours);
    }
    const pending = (request("GET", "/edges/pending").body as { items: { key_path?: string }[] }).items[0];
    expect(pending?.key_path).toBeTruthy();
    {
      const approved = request("POST", `/edges/pending/${pending?.key_path ?? ""}/approve`, { name: "deb", platform: "debian" });
      expect(approved.status).toBe(201);
      const id = (approved.body as { id: string }).id;
      const read = request("GET", `/edges/${id}`).body as Rec;
      expect(read.overlay_budget_mib).toBe(4);
      expect((read.firewall as Rec).interfaces).toEqual([]);
      expect((read.unifi as Rec).redirect).toBeNull();
      const view = request("GET", `/edges/${id}/resolved`).body as View;
      expect(view.provenance.overlay_budget_mib?.source).toBe("preset");
    }
    const e = state.edges[0]!.def;
    const put = request("PUT", `/edges/${e.id ?? ""}`, { name: e.name, key: e.key, platform: e.platform });
    const entity = (put.body as { entity: Rec }).entity;
    expect(entity).not.toHaveProperty("listeners");
    expect(entity).not.toHaveProperty("status");
  });

  it("refuse a save composed from a read another save has since changed, as core does", () => {
    const { state } = demo();
    const e = state.edges[0]!.def;
    const id = e.id ?? "";
    const at = (rev: string) => new URLSearchParams({ base_revision: rev });
    const read = () => (handle(state, "GET", `/edges/${id}/resolved`, new URLSearchParams(), undefined).body as View & { revision: string }).revision;
    // Two tabs read the edge; the first saves an override on its read.
    const [first, second] = [read(), read()];
    expect(first).toBe(second);
    expect(handle(state, "PUT", `/edges/${id}`, at(first), { name: e.name, key: e.key, platform: e.platform, cache: { size_mib: 8 } }).status).toBe(200);
    // The second, on the older read, would drop it: refused, nothing changed.
    const stale = handle(state, "PUT", `/edges/${id}`, at(second), { name: e.name, key: e.key, platform: e.platform, limits: { client_qps: 50 } });
    expect(stale.status).toBe(409);
    expect((stale.body as { error: { code: string } }).error.code).toBe("intent_changed");
    expect(((handle(state, "GET", `/edges/${id}/resolved`, new URLSearchParams(), undefined).body as View).stored.cache as Rec).size_mib).toBe(8);
    // Read again, it goes through.
    expect(handle(state, "PUT", `/edges/${id}`, at(read()), { name: e.name, key: e.key, platform: e.platform, cache: { size_mib: 8 }, limits: { client_qps: 50 } }).status).toBe(200);
    const p = state.profiles[0]!;
    const pid = p.id ?? "";
    const pread = () => (handle(state, "GET", `/profiles/${pid}/resolved`, new URLSearchParams(), undefined).body as { revision: string }).revision;
    const old = pread();
    expect(handle(state, "PUT", `/profiles/${pid}`, at(old), { id: pid, name: p.name, block: p.block ?? [], allow: p.allow ?? [], trial_bundles: p.trial_bundles ?? [], query_log: "none" }).status).toBe(200);
    expect(handle(state, "PUT", `/profiles/${pid}`, at(old), { id: pid, name: p.name, block: p.block ?? [], allow: p.allow ?? [], trial_bundles: p.trial_bundles ?? [] }).status).toBe(409);
  });

  it("refuse a client save sent on an older read of the entry, as core does (#459)", () => {
    const { state } = demo();
    const name = state.clients[0]!.name ?? "";
    const read = () => handle(state, "GET", `/clients/${name}`, new URLSearchParams(), undefined).body as Rec & { revision: string };
    const at = (rev: string) => new URLSearchParams({ base_revision: rev });
    const old = read();
    expect((handle(state, "GET", "/clients", new URLSearchParams(), undefined).body as { items: Rec[] }).items[0]!.revision).toBe(old.revision);
    // The entry as read, sent back with its revision, goes through and moves the revision on.
    expect(handle(state, "PUT", `/clients/${name}`, at(old.revision), { ...old, tags: ["one"] }).status).toBe(200);
    expect(read().revision).not.toBe(old.revision);
    // A second save on the older read is refused, nothing changed; without base_revision it is not.
    const stale = handle(state, "PUT", `/clients/${name}`, at(old.revision), { ...old, tags: ["two"] });
    expect(stale.status).toBe(409);
    expect((stale.body as { error: { code: string } }).error.code).toBe("intent_changed");
    expect(read().tags).toEqual(["one"]);
    expect(handle(state, "PUT", `/clients/${name}`, new URLSearchParams(), { ...old, tags: ["two"] }).status).toBe(200);
  });

  it("track the stored settings by the keys core declares", () => {
    const { request } = demo();
    const stored = () => (request("GET", "/settings").body as { stored: string[] }).stored;
    // What `picket-core init` stores, and the demo's own name for this page.
    expect(stored()).toEqual(["default_profile", "edge_api.port", "lanca.zones", "web.addresses", "web.names", "web.port"]);
    expect(request("PUT", "/settings", { crosscheck: { max_per_minute: 30 }, dnssec: { audit: { enabled: true } }, alerts: { delays: { edge_offline: "10m" } } }).status).toBe(200);
    // Nested keys whole (`dnssec.audit.enabled`), a key stored whole as one (`alerts.delays`).
    expect(stored()).toEqual(expect.arrayContaining(["alerts.delays", "crosscheck.max_per_minute", "dnssec.audit.enabled", "web.port"]));
    expect(stored()).toHaveLength(9);
    expect(request("PUT", "/settings", { crosscheck: null }).status).toBe(200);
    // The reset takes every stored field of the cross-check with it.
    expect(stored().filter((k) => k.startsWith("crosscheck"))).toEqual([]);
    // The default profile, written by the profiles' part of the demo, is stored too once it is taken.
    expect(request("PUT", "/settings", { default_profile: "default" }).status).toBe(200);
    expect(stored()).toContain("default_profile");
    expect(request("PUT", "/settings", { default_profile: null }).status).toBe(200);
    expect(stored()).not.toContain("default_profile");
    expect(request("PUT", "/settings", { web: { port: null } }).status).toBe(200);
    expect(stored()).not.toContain("web.port");
    // The capture set the port (18443); its reset brings back core's default, not the capture's.
    expect((request("GET", "/settings").body as { settings: { web: { port: number } } }).settings.web.port).toBe(8443);
  });

  it("give a pin or unpin at the default a new version, and refuse a save from a read made before it (#249)", () => {
    const { state } = demo();
    const read = () => {
      const v = handle(state, "GET", "/settings", new URLSearchParams(), undefined).body as { version: string; stored: string[]; settings: { crosscheck: Rec } };
      expect(v.settings.crosscheck.max_per_minute).toBe(60);
      return { version: v.version, pinned: v.stored.includes("crosscheck.max_per_minute") };
    };
    const put = (base: string, body: unknown) => handle(state, "PUT", "/settings", new URLSearchParams({ base_version: base }), body);
    const inherited = read();
    expect(inherited.pinned).toBe(false);
    const saved = put(inherited.version, { crosscheck: { max_per_minute: 60 } });
    expect(saved.status).toBe(200);
    const pinned = read();
    expect(pinned.pinned).toBe(true);
    expect(pinned.version).not.toBe(inherited.version);
    expect((saved.body as { version: string }).version).toBe(pinned.version);
    // A reset from the first read is refused, and the pin stays; the same pin again keeps the version.
    expect(put(inherited.version, { crosscheck: null }).status).toBe(409);
    expect(read()).toEqual(pinned);
    expect(put(pinned.version, { crosscheck: { max_per_minute: 60 } }).status).toBe(200);
    expect(read()).toEqual(pinned);
    // The reverse: unpinned, a save from the read that had the pin is refused.
    expect(put(pinned.version, { crosscheck: { max_per_minute: null } }).status).toBe(200);
    expect(read()).toEqual(inherited);
    expect(put(pinned.version, { crosscheck: { max_per_minute: 60 } }).status).toBe(409);
    expect(read()).toEqual(inherited);
  });
});

describe("the demo's devices", () => {
  it("read by key as the list gives them, with the profile the configuration gives each", () => {
    const now = Date.now();
    const state = seed({ ...wave5, ...core }, now);
    const get = (path: string) => handle(state, "GET", path, new URLSearchParams(), undefined, now);
    const { items } = get("/devices").body as { items: { key: string; configured: unknown }[] };
    expect(items.find((d) => d.key === "emma-tablet")?.configured).toEqual({ reason: "unifi_assignment" });
    expect(get("/devices/emma-tablet/protection").body).toMatchObject({
      observed: [{ profile: "kids", selected: "group_profile" }],
    });
    expect(items).toContainEqual(expect.objectContaining({ configured: expect.objectContaining({ client: "office-printers" }) }));
    for (const d of items) {
      expect(get(`/devices/${encodeURIComponent(d.key)}`).body).toEqual(d);
      expect((get(`/devices/${encodeURIComponent(d.key)}/protection`).body as { configured: unknown }).configured).toEqual(d.configured);
    }
    expect(get("/devices/nope").status).toBe(404);
  });
});
