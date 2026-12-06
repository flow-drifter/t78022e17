// The demo's live defaults (#12): a draft's view applies what the draft sets, as core does, for a
// `dns` lookup provider, an upstream and an upstream group; what the demo cannot build it refuses.
import { describe, expect, it } from "vitest";
import core from "../src/test/fixtures/core.json";
import wave5 from "../src/test/fixtures/w5.json";
import { handle } from "./api";
import { seed } from "./seed";

function demo() {
  const state = seed({ ...wave5, ...core });
  return (method: string, path: string, body?: unknown) => handle(state, method, path, new URLSearchParams(), body);
}

type View = { stored: Record<string, unknown>; effective: Record<string, unknown>; provenance: Record<string, unknown> };

describe("the demo's draft views", () => {
  it("apply a dns draft's overrides over its preset (CodeRabbit), and refuse a preset the demo cannot build", () => {
    const request = demo();
    const plain = request("POST", "/lookup-modules/dns/resolve", { preset: null, before_answer_timeout_ms: 999 });
    expect(plain.status).toBe(200);
    const v = plain.body as View;
    expect(v.stored.before_answer_timeout_ms).toBe(999);
    expect(v.effective.before_answer_timeout_ms).toBe(999);
    expect(v.provenance.before_answer_timeout_ms).toEqual({ source: "override", inherited: 150, inherited_from: "default" });
    const quad9 = request("POST", "/lookup-modules/dns/resolve", { preset: { id: "quad9", params: {} }, config: { qtype: "AAAA" } }).body as View;
    expect((quad9.effective.config as Record<string, unknown>).qtype).toBe("AAAA");
    expect(quad9.provenance["config.qtype"]).toEqual({ source: "override", preset: "quad9", inherited: "A", inherited_from: "preset" });
    expect(quad9.provenance["config.rules"]).toEqual({ source: "preset", preset: "quad9" });
    expect(request("POST", "/lookup-modules/dns/resolve", { preset: { id: "quad9", params: { transport: "doh" } } }).status).toBe(405);
  });

  it("apply an upstream's and a group's overrides over their presets", () => {
    const request = demo();
    const u = request("POST", "/upstream-drafts/resolve", { id: "x", name: "X", preset: { id: "quad9", params: { address: "v4b" } }, port: 8853 }).body as View;
    expect(u.effective).toMatchObject({ ip: "149.112.112.112", port: 8853, tls_host: "dns.quad9.net" });
    expect(u.provenance.port).toEqual({ source: "override", preset: "quad9", inherited: 853, inherited_from: "preset" });
    const g = request("POST", "/upstream-group-drafts/resolve", { id: "g", name: "G", preset: { id: "cloudflare", params: {} }, exclude: ["dot-v6a"], strategy: "failover" }).body as View;
    expect(g.effective.members).toEqual(["g--dot-v4a", "g--dot-v4b", "g--dot-v6b", "g--doh-v4a"]);
    expect(g.provenance.strategy).toEqual({ source: "override", preset: "cloudflare", inherited: "fastest", inherited_from: "preset" });
  });

  it("serves the system Cloudflare group with its members built from its preset, and the q9 provider's group", () => {
    const request = demo();
    const ups = (request("GET", "/upstreams").body as { items: Record<string, unknown>[] }).items;
    expect(ups.find((u) => u.id === "cloudflare--dot-v4a")).toMatchObject({ owner: "cloudflare", ip: "1.1.1.1", tls_host: "one.one.one.one" });
    expect(ups.some((u) => String(u.id).startsWith("cf-"))).toBe(false);
    const view = request("GET", "/upstreams/cloudflare--dot-v4a/resolved").body as View;
    expect(view.effective.owner).toBe("cloudflare");
    expect((request("GET", "/upstream-groups/quad9").body as Record<string, unknown>).upstreams).toEqual(["quad9--v4a", "quad9--v4b", "quad9-ecs"]);
  });
});

describe("the demo's refusals and seeds (CodeRabbit)", () => {
  it("takes IPv6 ranges only as addresses with a prefix of 0 to 128", () => {
    const request = demo();
    const create = (id: string, entry: string) => request("POST", "/networks", { id, name: id, entries: [entry] }).status;
    expect(create("a", "2001:db8::/64")).toBe(201);
    expect(create("v4-pad", "10.0.0.0/08")).toBe(201);
    expect(create("v6-pad", "2001:db8::/064")).toBe(201);
    expect(create("v6-zeros", "2001:db8::/000")).toBe(201);
    expect(create("mapped", "::ffff:192.168.1.0/120")).toBe(201);
    expect(create("b", "2001:db8::/129")).toBe(422);
    expect(create("c", ":")).toBe(422);
    expect(create("wide-v4-a", "192.168.1.0/024")).toBe(422);
    expect(create("wide-v4-b", "192.168.1.0/000")).toBe(422);
    expect(create("wide-v6-a", "2001:db8::/0064")).toBe(422);
    expect(create("wide-v6-b", "2001:db8::/0000")).toBe(422);
    expect(create("empty-prefix", "192.168.1.0/")).toBe(422);
    expect(create("octal-v4", "192.168.01.0/24")).toBe(422);
  });

  it("matches demo device configured answers to core precedence, admission fallthrough and null client on default", () => {
    const state = seed({ ...wave5, ...core });
    // Put a broader subnet before a narrower one, a names-only MAC entry, and a profile with network admission (`guests` only admits `guest-wifi` = 192.168.50.0/24).
    state.clients = [
      { name: "broad", macs: [], source_ips: ["192.168.0.0/16"], profile: "guests", tags: [], position: 0 },
      { name: "narrow", macs: [], source_ips: ["192.168.50.0/24"], profile: "kids", tags: [], position: 1 },
      { name: "lan-kids", macs: [], source_ips: ["192.168.1.0/24"], profile: "kids", tags: [], position: 2 },
      { name: "named-only", macs: ["3c:22:fb:10:20:30"], source_ips: [], profile: null, tags: [], position: 3 },
      { name: "printers", macs: [], source_ips: ["10.0.20.0/28"], profile: null, tags: [], position: 4 },
    ];
    const request = (method: string, path: string, body?: unknown) => handle(state, method, path, new URLSearchParams(), body);
    const devices = (request("GET", "/devices").body as { items: { key: string; name?: string | null; client?: string | null; configured: { profile?: string | null; reason: string; client?: string | null } }[] }).items;
    // 192.168.50.23: display name/client follows core `logs::query::devices` (first mentioning entry: `broad`),
    // separate from `configured` (most specific range: `narrow` /24 over earlier `broad` /16).
    expect(devices.find((d) => d.key === "192.168.50.23")).toMatchObject({
      name: "broad",
      client: "broad",
      configured: { profile: "kids", reason: "client_range", client: "narrow" },
    });
    // emma-tablet (MAC in named-only, IP 192.168.1.140) falls through to more specific lan-kids (/24) over broad (/16),
    // while display name/client follows first mentioning entry (`broad`).
    expect(devices.find((d) => d.key === "emma-tablet")).toMatchObject({
      name: "broad",
      client: "broad",
      configured: { profile: "kids", reason: "client_range", client: "lan-kids" },
    });
    // 192.168.7.12 matches broad (guests), but guests only admits guest-wifi (192.168.50.0/24), so it falls through to default with client: null.
    expect(devices.find((d) => d.key === "192.168.7.12")).toMatchObject({
      name: "broad",
      client: "broad",
      configured: { profile: state.defaultProfile, reason: "default", client: null },
    });
    // 10.0.20.5 is mentioned by names-only printers with no broader range -> display name/client is printers, configured is default with client: null.
    expect(devices.find((d) => d.key === "10.0.20.5")).toMatchObject({
      name: "printers",
      client: "printers",
      configured: { profile: state.defaultProfile, reason: "default", client: null },
    });
    // Device protection endpoint mirrors core's `identity`: an address-only key like `10.0.20.5` has top-level `client: null`,
    // and historical `observed` comes from `s.logs` (edge `e-office`, listener `doh-lan`, logged profile `default`).
    const prot = request("GET", "/devices/10.0.20.5/protection").body as {
      client: string | null;
      configured: { profile?: string | null; reason: string; client?: string | null };
      observed: { profile: string | null; edge: string; listener: string; queries: number }[];
    };
    expect(prot.client).toBeNull();
    expect(prot.configured).toEqual({ profile: state.defaultProfile, reason: "default", client: null });
    expect(prot.observed.length).toBeGreaterThan(0);
    expect(prot.observed[0]).toMatchObject({ profile: "default", edge: "e-office", listener: "doh-lan" });
  });

  it("compiles demo clients once per /devices read, updates named-device MAC identity after edit, keeps historical observed independent of configured edits, honors first-owner ties, matches core missing-address configured, and refuses invalid renames and referenced deletes", () => {
    // 1) Compiles client ranges once per GET /devices response (not once per device).
    const s1 = seed({ ...wave5, ...core });
    let rangeReads = 0;
    s1.clients = [
      {
        name: "lan",
        macs: [],
        get source_ips() {
          rangeReads += 1;
          return ["10.0.0.0/8"];
        },
        tags: [],
        profile: "default",
      },
    ];
    const listRes = handle(s1, "GET", "/devices", new URLSearchParams(), undefined);
    expect(listRes.status).toBe(200);
    expect(s1.devices.length).toBeGreaterThan(1);
    expect(rangeReads).toBe(1);

    // 2) Editing emma-tablet's only MAC and profile updates live configured selection while keeping historical observed
    //    records from `s.logs` (profile `kids`, edge `e-home`, listener `doh-lan`) unchanged.
    const s2 = seed({ ...wave5, ...core });
    const newMac = "02:aa:bb:cc:dd:01";
    const tablet = s2.clients.find((c) => c.name === "emma-tablet")!;
    expect(handle(s2, "PUT", "/clients/emma-tablet", new URLSearchParams(), { ...tablet, macs: [newMac] }).status).toBe(200);
    const devsAfterEdit = (handle(s2, "GET", "/devices", new URLSearchParams(), undefined).body as { items: { key: string; mac: string | null; macs: string[]; configured: { profile?: string | null; reason: string; client?: string | null } }[] }).items;
    const emma = devsAfterEdit.find((d) => d.key === "emma-tablet");
    expect(emma?.mac).toBe(newMac);
    expect(emma?.macs).toEqual([newMac]);
    expect(emma?.configured).toEqual({ profile: "kids", reason: "client_mac", client: "emma-tablet" });

    expect(handle(s2, "PUT", "/clients/emma-tablet", new URLSearchParams(), { ...tablet, macs: [newMac], profile: "default" }).status).toBe(200);
    const emmaProt = handle(s2, "GET", "/devices/emma-tablet/protection", new URLSearchParams(), undefined).body as {
      client: string | null;
      configured: { profile?: string | null; reason: string; client?: string | null };
      observed: { profile: string | null; edge: string; listener: string; queries: number }[];
    };
    expect(emmaProt.client).toBe("emma-tablet");
    expect(emmaProt.configured).toEqual({ profile: "default", reason: "client_mac", client: "emma-tablet" });
    expect(emmaProt.observed.length).toBeGreaterThan(0);
    expect(emmaProt.observed[0]).toMatchObject({ profile: "kids", edge: "e-home", listener: "doh-lan" });

    // Historical profile reach comes from `s.logs`, not current config: after moving emma-tablet from `kids`
    // to `default`, `kids/reach` still lists emma-tablet in `devices` (while `clients` updates) and `default/reach`
    // does not add emma-tablet to historical `devices` (while `clients` updates).
    const kidsReach = handle(s2, "GET", "/profiles/kids/reach", new URLSearchParams(), undefined);
    expect(kidsReach.status).toBe(200);
    expect(kidsReach.body).toMatchObject({
      profile: "kids",
      clients: ["kids-console"],
      is_default: false,
    });
    const kidsReachBody = kidsReach.body as { devices: { device: string; queries: number }[]; devices_total: number; by_reason: Record<string, number> };
    expect(kidsReachBody.devices.some((d) => d.device === "emma-tablet" && d.queries > 0)).toBe(true);
    expect(kidsReachBody.devices_total).toBe(kidsReachBody.devices.length);
    const defaultReach = handle(s2, "GET", "/profiles/default/reach", new URLSearchParams(), undefined);
    expect(defaultReach.status).toBe(200);
    const defaultReachBody = defaultReach.body as { clients: string[]; devices: { device: string }[] };
    expect(defaultReachBody.clients).toContain("emma-tablet");
    expect(defaultReachBody.devices.some((d) => d.device === "emma-tablet")).toBe(false);
    expect(handle(s2, "GET", "/profiles/does-not-exist/reach", new URLSearchParams(), undefined).status).toBe(404);

    // Unseen named client with wildcard (`everyone`) profile and no logs/IP matches core's configured: none.
    expect(handle(s2, "POST", "/clients", new URLSearchParams(), { name: "unseen-box", macs: ["02:11:22:33:44:99"], source_ips: [], profile: "kids", tags: [] }).status).toBe(200);
    const unseenProt = handle(s2, "GET", "/devices/unseen-box/protection", new URLSearchParams(), undefined).body as {
      client: string | null;
      configured: { profile?: string | null; reason: string; client?: string | null };
      observed: unknown[];
    };
    expect(unseenProt.client).toBe("unseen-box");
    expect(unseenProt.configured).toEqual({ profile: null, reason: "none", client: null });
    expect(unseenProt.observed).toEqual([]);

    // 3) First-owner MAC tie: adding an earlier client with the same MAC wins `configured` selection,
    //    while `GET /devices` display name/client keeps exact key match `emma-tablet` (matching core `logs::query::devices`).
    s2.clients.unshift({ name: "earlier-owner", macs: [newMac], source_ips: [], profile: "default", tags: [], position: 0 });
    const devsTied = (handle(s2, "GET", "/devices", new URLSearchParams(), undefined).body as { items: { key: string; name?: string | null; client?: string | null; configured: { profile?: string | null; reason: string; client?: string | null } }[] }).items;
    const emmaTied = devsTied.find((d) => d.key === "emma-tablet");
    expect(emmaTied?.name).toBe("emma-tablet");
    expect(emmaTied?.client).toBe("emma-tablet");
    expect(emmaTied?.configured).toEqual({ profile: "default", reason: "client_mac", client: "earlier-owner" });

    // 4) PUT renaming ANY client (unreferenced OR referenced) is rejected with 422 invalid (`take_id`),
    //    while deleting a referenced client is rejected with 422 validation `unknown_client`.
    const printers = s2.clients.find((c) => c.name === "office-printers")!;
    const unrefRename = handle(s2, "PUT", "/clients/office-printers", new URLSearchParams(), { ...printers, name: "renamed-printers" });
    expect(unrefRename.status).toBe(422);
    expect(unrefRename.body).toMatchObject({ error: { code: "invalid" } });

    s2.profiles.push({ ...s2.profiles[0]!, id: "vip", name: "VIP", admitted_sources: [{ client: "emma-tablet" }] });
    const delRefused = handle(s2, "DELETE", "/clients/emma-tablet", new URLSearchParams(), undefined);
    expect(delRefused.status).toBe(422);
    expect(delRefused.body).toMatchObject({ error: { issues: [{ code: "unknown_client", id: "vip" }] } });
    const refRename = handle(s2, "PUT", "/clients/emma-tablet", new URLSearchParams(), { ...tablet, name: "renamed-tablet", macs: [newMac] });
    expect(refRename.status).toBe(422);
    expect(refRename.body).toMatchObject({ error: { code: "invalid" } });
  });

  it("matches core raw IPv4-vs-mapped-IPv6 display matching independently from normalized configured selection", () => {
    const state = seed({ ...wave5, ...core });
    state.clients = [
      { name: "mapped-lan", macs: [], source_ips: ["::ffff:192.168.1.0/120"], profile: "kids", tags: [], position: 0 },
      { name: "v4-lan", macs: [], source_ips: ["192.168.2.0/24"], profile: "kids", tags: [], position: 1 },
    ];
    state.devices = [
      {
        key: "192.168.1.5",
        mac: null,
        macs: [],
        addresses: ["192.168.1.5"],
        edge: "e-home",
        queries: 1,
        blocked: 0,
        last_seen: "2026-11-25T00:00:00Z",
        configured: { profile: null, reason: "none", client: null },
      },
      {
        key: "::ffff:192.168.2.5",
        mac: null,
        macs: [],
        addresses: ["::ffff:192.168.2.5"],
        edge: "e-home",
        queries: 1,
        blocked: 0,
        last_seen: "2026-11-25T00:00:00Z",
        configured: { profile: null, reason: "none", client: null },
      },
      {
        key: "::ffff:192.168.1.9",
        mac: null,
        macs: [],
        addresses: ["::ffff:192.168.1.9"],
        edge: "e-home",
        queries: 1,
        blocked: 0,
        last_seen: "2026-11-25T00:00:00Z",
        configured: { profile: null, reason: "none", client: null },
      },
    ];
    const items = (
      handle(state, "GET", "/devices", new URLSearchParams(), undefined).body as {
        items: { key: string; name?: string | null; client?: string | null; configured: { profile?: string | null; reason: string; client?: string | null } }[];
      }
    ).items;
    // IPv4 device vs mapped IPv6 client range: raw display does not fold (null), while normalized `configured` does.
    expect(items.find((d) => d.key === "192.168.1.5")).toMatchObject({
      name: null,
      client: null,
      configured: { profile: "kids", reason: "client_range", client: "mapped-lan" },
    });
    // Mapped IPv6 device vs IPv4 client range: raw display does not fold (null), while normalized `configured` does.
    expect(items.find((d) => d.key === "::ffff:192.168.2.5")).toMatchObject({
      name: null,
      client: null,
      configured: { profile: "kids", reason: "client_range", client: "v4-lan" },
    });
    // Matching raw IPv6 family matches both display `name`/`client` and normalized `configured`.
    expect(items.find((d) => d.key === "::ffff:192.168.1.9")).toMatchObject({
      name: "mapped-lan",
      client: "mapped-lan",
      configured: { profile: "kids", reason: "client_range", client: "mapped-lan" },
    });
  });

  it("renames the seeded trust store with its own certificates", () => {
    const request = demo();
    const store = request("GET", "/trust-stores/home-ca").body as { id: string; pem: string; certificates: unknown[] };
    expect(store.certificates).toHaveLength(2);
    expect(request("PUT", "/trust-stores/home-ca", { id: store.id, name: "Renamed", pem: store.pem }).status).toBe(200);
  });
});
