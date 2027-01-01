// The demo's records have ids of the form that the console, Core and an edge give them, and name
// only records that are there.
import { afterEach, describe, expect, it, vi } from "vitest";
import { session } from "./model";
import { isSlug } from "../src/lib/ids";
import { EDGE_HOME, PARTNER_THREATS, providerFeedId } from "../demo/ids";

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
/** Records that Core has from the start (config/system.rs), or from a preset of its own. */
const SYSTEM = ["picket--allow", "picket--block", "picket--lookup-exclude", "lookup-exclude", "manual-allow", "manual-block", "manual-warn", "manual-ignore", "allow-common", "block-common", "warn-common", "ids-common", "ignore-common"];
const PRESET_PROVIDERS = ["hagezi", "oisd-big", "emerging-threats", "alphamountain"];
/** Modules whose providers have one file, which gives the feed the provider's id. */
const ONE_FILE = ["HTTP", "alphaMountain"];

describe.each(["basic", "full"] as const)("the ids of the %s demo data", (set) => {
  const data = session(set).read();
  const wrong = (rows: readonly { id: string }[], form: RegExp, but: readonly string[] = []) => rows.filter((r) => !form.test(r.id) && !but.includes(r.id)).map((r) => r.id);

  it("are random where a person creates the record in the console", () => {
    const named = data.providers.filter((p) => p.values.preset || PRESET_PROVIDERS.includes(p.id)).map((p) => p.id);
    expect(wrong(data.providers, UUID, named)).toEqual([]);
    expect(wrong(data.feeds.filter((f) => !f.provider), UUID, SYSTEM)).toEqual([]);
    expect(wrong(data.bundles, UUID, SYSTEM)).toEqual([]);
    expect(wrong(data.edges, /^gw-[0-9a-f]{8}$/)).toEqual([]);
  });

  it("are made from the name for connections and profiles", () => {
    for (const list of ["profiles", "upstreams", "groups", "zones", "stores", "proxies", "secrets", "queues"] as const)
      expect(data[list].filter((r) => UUID.test(r.id) || !isSlug(r.id)).map((r) => r.id), list).toEqual([]);
  });

  it("are Core's for a provider's feeds", () => {
    for (const f of data.feeds) {
      const provider = data.providers.find((p) => p.id === f.provider);
      if (!f.provider || !f.file) continue;
      expect(f.id, f.file).toBe(ONE_FILE.includes(String(provider?.values.source)) ? f.provider : providerFeedId(f.provider, f.file));
    }
  });

  it("are in no text without their value", () => {
    const texts = [...data.alerts.map((a) => a.title + JSON.stringify(a.details)), ...data.queries.map((q) => JSON.stringify(q))];
    expect(texts.filter((text) => /undefined|\$\{(?!secret:)|NaN/.test(text))).toEqual([]);
  });

  it("follow Core's rule for a file (feeds/select.rs `feed_ids`)", () => {
    expect([["hagezi", "adblock/tif.txt"], ["p", "list.txt"], ["p", "Weird Name!!.TXT"], ["am", "community-threat-1000"], ["p", "a.b/c"], ["p", "list.txt?x=1"]].map(([p = "", f = ""]) => providerFeedId(p, f)))
      .toEqual(["hagezi-adblock-tif", "p-list", "p-weird-name", "am-community-threat-1000", "p-a-b-c", "p-list"]);
    expect(providerFeedId("p", "x".repeat(200)).length).toBeLessThanOrEqual(64);
  });

  it("name records that are there", () => {
    const ids = (rows: readonly { id?: string }[]) => new Set(rows.map((r) => r.id));
    const known = { feeds: ids(data.feeds), bundles: ids(data.bundles), profiles: ids(data.profiles), providers: ids(data.providers), edges: ids(data.edges), zones: ids(data.zones), lookups: ids(data.lookups), groups: ids(data.groups), upstreams: ids(data.upstreams), queues: ids(data.queues), secrets: ids(data.secrets) };
    const missing: string[] = [];
    const check = (from: string, kind: keyof typeof known, id: unknown) => {
      if (typeof id === "string" && id && !known[kind].has(id)) missing.push(`${from}: ${kind} ${id}`);
    };
    for (const f of data.feeds) check(`feed ${f.id}`, "providers", f.provider);
    for (const b of data.bundles) for (const m of b.feeds ?? []) check(`bundle ${b.id}`, "feeds", m.feed);
    for (const p of data.profiles) {
      for (const id of [...(p.allow ?? []), ...(p.block ?? []), ...(p.trial_bundles ?? [])]) check(`profile ${p.id}`, "bundles", id);
      for (const id of p.forward_zones ?? []) check(`profile ${p.id}`, "zones", id);
      for (const l of p.lookup_providers ?? []) check(`profile ${p.id}`, "lookups", l.provider);
    }
    for (const p of data.providers) check(`provider ${p.id}`, "queues", p.values.queue);
    for (const q of data.queues) check(`queue ${q.id}`, "secrets", q.values.secret);
    for (const g of data.groups) for (const m of (g.values.members ?? []) as string[]) check(`group ${g.id}`, "upstreams", m);
    for (const z of data.zones) check(`zone ${z.id}`, "groups", z.values.group);
    for (const a of data.alerts) {
      check(a.dedupe_key, "feeds", a.feed);
      check(a.dedupe_key, "bundles", a.bundle);
      check(a.dedupe_key, "providers", a.feed_provider);
      check(a.dedupe_key, "edges", a.edge);
    }
    for (const q of data.queries) {
      check(`query ${q.id}`, "edges", q.edge);
      check(`query ${q.id}`, "profiles", q.profile);
      check(`query ${q.id}`, "bundles", (q.reason as { bundle?: string } | null)?.bundle);
      for (const span of q.async_waterfall?.spans ?? []) check(`query ${q.id}`, "lookups", span.provider);
    }
    expect([...new Set(missing)]).toEqual([]);
  });
});

it("the demo has a query that a filtering upstream blocked", () => {
  const blocked = session().read().queries.filter((q) => q.answer?.blocked);
  expect(blocked).toMatchObject([{ decision: "allow", answers: ["0.0.0.0"], answer: { errors: [{ code: 16, name: "Censored" }] } }]);
});

describe("the demo as it is changed", () => {
  afterEach(() => vi.useRealTimers());
  const live = (demo: ReturnType<typeof session>) => {
    for (let i = 0; i < 600; i++) demo.followQuery();
    return demo.read().queries.filter((q) => q.seq > 40_000);
  };
  const byAllow = (q: { reason?: unknown }) => (q.reason as { kind?: string } | null)?.kind === "temp_allow";

  it("answers live queries as the gateway and its allows are now", () => {
    const demo = session();
    expect(live(demo).some(byAllow)).toBe(true);
    const ended = session();
    const allow = ended.read().queries.find(byAllow)!;
    ended.revoke(allow.edge, (allow.reason as { allow_id: string }).allow_id);
    // The gateway has confirmed it by then.
    vi.useFakeTimers({ now: Date.parse(ended.read().queries[0]!.ts) + 10 * 60_000 });
    ended.read();
    expect(live(ended).filter(byAllow)).toEqual([]);
    ended.removeEdge(EDGE_HOME);
    const newest = ended.read().queries[0]!.id;
    ended.followQuery();
    expect(ended.read().queries[0]!.id).toBe(newest);
  });

  it("answers by the tablet's allow only since it was made", () => {
    const { queries } = session().read();
    const oldest = Date.parse(queries[0]!.ts) - 26 * 60_000;
    expect(queries.filter((q) => byAllow(q) && Date.parse(q.ts) < oldest)).toEqual([]);
  });

  it("gives a file added again the id and the entries it had", () => {
    const demo = session();
    const feed = demo.read().feeds.find((f) => f.id === "alphamountain")!;
    demo.remove("feeds", feed.id);
    demo.updateFiles("alphamountain", [feed.file!], "add", new Map());
    const again = demo.read().feeds.find((f) => f.provider === "alphamountain")!;
    expect([again.id, again.status.totals.dns]).toEqual(["alphamountain", 1_000]);
  });

  it("reports a feed as good again with its provider", () => {
    const demo = session();
    const partner = () => demo.read().feeds.find((f) => f.id === PARTNER_THREATS)!.status;
    expect(partner().failures).toBeGreaterThan(1);
    demo.checkProvider(PARTNER_THREATS);
    vi.useFakeTimers({ now: Date.parse(demo.read().queries[0]!.ts) + 60 * 60_000 });
    expect(partner()).toMatchObject({ failures: 0, failing_since: null, last_ok: partner().last_check });
  });

  it("keeps the id of a second record with a long name within the limit", () => {
    const demo = session();
    const [first, second] = ["", "b"].map((end) => {
      const id = demo.entryId("queues", "a".repeat(64) + end, {}, "drawn");
      demo.saveEntry("queues", { id, name: "a".repeat(64) + end, values: {} }, true);
      return id;
    });
    expect([first!.length, second!.length]).toEqual([64, 64]);
    expect(second).not.toBe(first);
  });

  it("has checks that agree with the alerts about a feed", () => {
    const { alerts, feeds } = session("full").read();
    const about = (kind: string) => feeds.find((f) => f.id === alerts.find((a) => a.kind === kind && a.state === "open")!.feed)!.status;
    expect(about("feed_down").failures).toBeGreaterThan(1);
    expect(about("feed_stale").changes_7d).toBe(0);
    const { last_change: changed, last_check: checked } = about("feed_stale");
    expect(Date.parse(checked!) - Date.parse(changed!)).toBeGreaterThan(20 * 86_400_000);
  });
});
