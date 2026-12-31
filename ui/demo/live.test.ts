// The demo's profiles, edges and settings with live defaults: what a save sets is kept as core keeps
// it, a refused save changes nothing, a read answers what each runs with, and the settings a
// save changes reach what depends on them.
import { describe, expect, it } from "vitest";
import core from "../src/test/fixtures/core.json";
import wave5 from "../src/test/fixtures/w5.json";
import { handle } from "./api";
import { intents } from "./intents";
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
    const put = request("PUT", `/profiles/${id}`, { id, name: p.name, block: p.block ?? [], allow: p.allow ?? [], trial_bundles: p.trial_bundles ?? [], query_log: "all", ttl: { max: 60 }, temporary_allows: {} });
    expect(put.status).toBe(200);
    const view = request("GET", `/profiles/${id}/resolved`).body as View;
    expect(view.provenance.query_log?.source).toBe("override");
    // A partial leaf is kept whole; an empty object sets nothing.
    expect(view.stored.ttl).toEqual({ min: 0, max: 60 });
    expect(view.stored).not.toHaveProperty("temporary_allows");
    // The view says what it runs with, `system` included.
    expect(view.effective).toEqual(state.profiles[0]);
    expect(view.effective).toHaveProperty("system");
    expect(view.effective.temporary_allows).toMatchObject({ self_service: false, max_duration: "1d" });
    // Refused (a bundle both on trial and blocking): nothing changes, the view included.
    const refused = request("PUT", `/profiles/${id}`, { id, name: p.name, block: ["x"], trial_bundles: ["x"], query_log: "blocked_and_problems" });
    expect(refused.status).toBe(422);
    expect((request("GET", `/profiles/${id}/resolved`).body as View).stored.query_log).toBe("all");
    // DNS name can change separately from id, while invalid or colliding DNS names are refused.
    expect(request("PUT", `/profiles/${id}`, { id, name: p.name, dns_name: "Bad_Label" }).status).toBe(422);
    const other = state.profiles.find((x) => x.id !== id)!;
    expect(request("PUT", `/profiles/${id}`, { id, name: p.name, dns_name: other.dns_name ?? other.id }).status).toBe(422);
    const renamed = request("PUT", `/profiles/${id}`, { id, name: p.name, dns_name: "custom-dns" });
    expect(renamed.status).toBe(200);
    expect(request("GET", `/profiles/${id}/resolved`).body).toMatchObject({ stored: { dns_name: "custom-dns" }, effective: { dns_name: "custom-dns" } });
  });

  it("merge an edge draft's nested settings, keep an edge's log retention core's after a settings save, and refuse a section reset but the cross-check's", () => {
    const { state, request } = demo();
    const id = state.edges[0]!.def.id ?? "";
    const view = request("POST", "/edge-drafts/resolve", { cache: { size_mib: 8 } }).body as View;
    expect(view.provenance["cache.size_mib"]?.source).toBe("override");
    // Its other cache settings stay, from the defaults.
    expect(view.effective.cache).toMatchObject({ size_mib: 8, stale_ttl_s: 30, stale_max_s: 86_400, prefetch_min_hits: 3 });
    expect(request("PUT", "/settings", { retention: { short_term: "2d" } }).status).toBe(200);
    const retention = () => ((request("GET", `/edges/${id}/resolved`).body as View).effective.logging as Rec).retention_h;
    expect(retention()).toBe(48);
    // The console keeps a saved edge's intent, and its view is the intent's.
    intents(state, "edges").set(id, { id, cache: { size_mib: 8 } });
    expect(retention()).toBe(48);
    expect((request("GET", `/edges/${id}/resolved`).body as View).provenance["cache.size_mib"]?.source).toBe("override");
    expect(request("PUT", "/settings", { web: null }).status).toBe(422);
    expect(request("PUT", "/settings", { crosscheck: { max_per_minute: 30 } }).status).toBe(200);
    const cc = request("GET", "/settings").body as { settings: { crosscheck: Rec } };
    // The cross-check's other fields stay as they were.
    expect(cc.settings.crosscheck).toMatchObject({ max_per_minute: 30, negative: true, sinkhole: true });
    expect(request("PUT", "/settings", { crosscheck: null }).status).toBe(200);
  });

  it("give an edge draft the installation's log retention, whatever it sets, by core's durations", () => {
    const { request } = demo();
    for (const [retention, hours] of [["2d", 48], ["1w", 168], ["1d12h", 36]] as const) {
      expect(request("PUT", "/settings", { retention: { short_term: retention } }).status).toBe(200);
      const draft = request("POST", "/edge-drafts/resolve", { logging: { retention_h: 5 } }).body as View;
      expect((draft.effective.logging as Rec).retention_h).toBe(hours);
    }
  });

  it("refuse a save composed from a read another save has since changed, as core does", () => {
    const { state } = demo();
    const p = state.profiles[0]!;
    const id = p.id ?? "";
    const read = () => handle(state, "GET", `/profiles/${id}/resolved`, new URLSearchParams(), undefined).body as View & { revision: string };
    const put = (base: string, query_log: string) => handle(state, "PUT", `/profiles/${id}`, new URLSearchParams({ base_revision: base }), { id, name: p.name, block: p.block ?? [], query_log });
    // Two tabs read the profile; the first saves on its read.
    const first = read().revision;
    expect(put(first, "blocked_and_problems").status).toBe(200);
    // The second, on the older read, would drop it: refused, nothing changed.
    const stale = put(first, "all");
    expect(stale).toMatchObject({ status: 409, body: { error: { code: "intent_changed" } } });
    expect(read().stored.query_log).toBe("blocked_and_problems");
    // Read again, it goes through.
    expect(put(read().revision, "all").status).toBe(200);
  });

  it("track the stored settings by the keys core declares", () => {
    const { request } = demo();
    const stored = () => (request("GET", "/settings").body as { stored: string[] }).stored;
    // What `picket-core init` stores, the demo's own name for this page and its cap of feeds.
    expect(stored()).toEqual(["edge_api.port", "feeds.max_per_provider", "lanca.zones", "web.addresses", "web.names", "web.port"]);
    expect(request("PUT", "/settings", { crosscheck: { max_per_minute: 30 }, dnssec: { audit: { enabled: true } }, alerts: { delays: { edge_offline: "10m" } } }).status).toBe(200);
    // Nested keys whole (`dnssec.audit.enabled`), a key stored whole as one (`alerts.delays`).
    expect(stored()).toEqual(expect.arrayContaining(["alerts.delays", "crosscheck.max_per_minute", "dnssec.audit.enabled", "web.port"]));
    expect(stored()).toHaveLength(9);
    expect(request("PUT", "/settings", { crosscheck: null }).status).toBe(200);
    // The reset takes every stored field of the cross-check with it.
    expect(stored().filter((k) => k.startsWith("crosscheck"))).toEqual([]);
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
