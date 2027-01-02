import { describe, expect, test } from "vitest";
import type { SubdomainsReview } from "@/api/subdomains-review";
import { bodyOf } from "../http";
import type { Schemas } from "../routes";
import { SAMPLES, type Sample } from "../samples";
import { testCore } from "../testing";
import { HOUR, MINUTE } from "../time";
import { BUNDLE, FEED, LISTED, PROFILE, PROVIDER } from "../world";
import { isRangeException, parseText, rulesOfLine } from "./lists/rules";

type Page<T> = { items: T[]; next_cursor?: string | null };
type Status = Schemas["FeedStatus"];
const WAIT = 20_000;
const refused = (body: unknown) => (body as { error: { code: string; message: string; details?: unknown } }).error;

const LISTS = [
  "/feeds", "/feed-status", "/feed-providers", "/feed-provider-status", "/bundles", "/bundle-status", "/feed-presets", "/feed-formats", "/download-modules", "/browser-lists", "/browser-extension", "/safety-findings",
];

describe.each(Object.keys(SAMPLES) as Sample[])("the sample %s", (sample) => {
  test("answers every list, and the pages of its feeds, bundles and providers", async () => {
    const { core, get } = testCore(sample);
    for (const path of LISTS) expect((await get(path)).status, path).toBe(200);
    const { config } = core;
    const some = (ids: string[]) => ids.filter((_, i) => i < 50 || i % 40 === 0);
    for (const id of some(config.feeds.ids())) {
      for (const part of ["", "/resolved", "/status", "/uses", "/runs", "/summaries", "/entries", "/export-size"]) expect((await get(`/feeds/${id}${part}`)).status, id + part).toBe(200);
    }
    for (const id of config.bundles.ids().slice(0, 20)) {
      for (const part of ["", "/status", "/versions", "/safety-findings", "/cancellations", "/public-suffixes", "/explain?name=ads.example.net"]) expect((await get(`/bundles/${id}${part}`)).status, id + part).toBe(200);
    }
    for (const id of config["feed-providers"].ids()) {
      for (const part of ["", "/status", "/resolved", "/checks", "/listing", "/skipped", "/discoveries"]) expect((await get(`/feed-providers/${id}${part}`)).status, id + part).toBe(200);
    }
  }, 60_000);
});

test("a new installation has the system's lists only, and nothing has run in an outage", async () => {
  const { core, get } = testCore("new");
  expect(core.config.feeds.list().every((f) => f.system)).toBe(true);
  expect(core.config["feed-providers"].ids()).toEqual([]);
  expect((await get<{ size: number }>(`/feeds/${FEED.manualBlock}/file`)).body.size).toBe(0);
  const down = testCore("outage");
  const { items } = (await down.get<Page<Schemas["ProviderCheckView"]>>(`/feed-providers/${PROVIDER.hagezi}/checks?limit=200`)).body;
  expect(items.length).toBeGreaterThan(10);
  expect(items.some((c) => down.core.wasDown(Date.parse(c.t)))).toBe(false);
  const runs = down.core.config.feeds.ids().flatMap((id) => down.core.areas.lists.state.feed(id).runs);
  expect(runs.some((r) => down.core.wasDown(Date.parse(r.downloaded_at ?? "")))).toBe(false);
});

test("the records of an ignore list say whether they ignore anything", async () => {
  const { ask, clock, get } = testCore();
  const ignores = async (feed: string) => (await get<Page<Schemas["EntryView"]>>(`/feeds/${feed}/entries`)).body.items.map((e) => e.ignores);
  await ask("PUT", `/feeds/${FEED.manualIgnore}/file`, "||cdn.example^\n198.51.100.0/24\n@@||shop.example^\n||ads.example^$client=192.0.2.7\n");
  clock.advance(WAIT);
  expect(await ignores(FEED.manualIgnore)).toEqual([true, true, false, false]);
  expect(new Set(await ignores(FEED.threats))).toEqual(new Set([null]));
});

test("an ignore bundle takes out the rules for the same name, whatever the form of its own", async () => {
  const { core, clock, ask } = testCore();
  const listed = LISTED.find((l) => l.does === "block" && l.bundle === BUNDLE.block && core.config.feeds.get(l.feed)?.provider && l.rule === `||${l.name}^`);
  const ignoring = async (rule: string) => {
    await ask("PUT", `/feeds/${FEED.manualIgnore}/file`, rule + "\n");
    clock.advance(WAIT);
    return core.areas.lists.decide(PROFILE.default, listed?.name ?? "") === undefined;
  };
  expect(listed).toBeDefined();
  expect(await ignoring("||other.example^")).toBe(false);
  expect(await ignoring(`||${listed?.name}^$client=192.0.2.7`)).toBe(false);
  for (const rule of [`||${listed?.name}^`, `||${listed?.name}^$important`, `0.0.0.0 ${listed?.name}`]) expect(await ignoring(rule), rule).toBe(true);
});

test("the rules that the samples name are in their feeds, and decide their names", async () => {
  const { core, get } = testCore();
  for (const { name, does, feed, bundle, rule, line } of LISTED) {
    const profile = bundle === BUNDLE.kids ? PROFILE.kids : PROFILE.default;
    expect(core.areas.lists.decide(profile, name)).toMatchObject({ name, does, feed, bundle, rule, line });
    const { items } = (await get<Page<Schemas["EntryView"]>>(`/feeds/${feed}/entries?q=${encodeURIComponent(rule)}`)).body;
    expect(items).toContainEqual(expect.objectContaining({ raw: rule, line_no: line }));
    const { body } = await get<Schemas["Explanation"]>(`/bundles/${bundle}/explain?name=${name}`);
    expect(body.matches.find((m) => m.role === "decisive")).toMatchObject({ feed, rule, line });
  }
  expect(core.areas.lists.decide(PROFILE.default, "www.example.com")).toBeUndefined();
  expect(core.areas.lists.decide(null, "ads.example.net")).toBeUndefined();
});

test("a list of 600,000 rules is read page by page and searched", async () => {
  const { get } = testCore();
  const first = (await get<Page<Schemas["EntryView"]>>(`/feeds/${FEED.threats}/entries?limit=50`)).body;
  const second = (await get<Page<Schemas["EntryView"]>>(`/feeds/${FEED.threats}/entries?limit=50&cursor=${first.next_cursor}`)).body;
  expect(new Set([...first.items, ...second.items].map((e) => e.id)).size).toBe(100);
  const { totals, active_by_kind } = (await get<Status>(`/feeds/${FEED.threats}/status`)).body;
  expect(totals.dns).toBe(642_310);
  expect(Object.values(active_by_kind).reduce((a, b) => a + b, 0)).toBe(642_310);
  const made = (await get<Page<Schemas["EntryView"]>>(`/feeds/${FEED.threats}/entries?q=-500001.`)).body.items;
  expect(made).toHaveLength(1);
  const name = made[0]?.permanent_allow_name ?? "";
  expect((await get<Schemas["Explanation"]>(`/bundles/${BUNDLE.block}/explain?name=sub.${name}`)).body.outcome).toBe("block");
  expect((await get<Page<unknown>>(`/feeds/${FEED.threats}/entries?q=nothing-like-it`)).body.items).toEqual([]);
  expect((await get(`/feeds/${FEED.threats}/entries?cursor=x`)).status).toBe(400);
});

describe("a manual feed's file", () => {
  const path = `/feeds/${FEED.manualBlock}/file`;
  const read = async (core: ReturnType<typeof testCore>) => (await core.get<Schemas["FeedFile"]>(path)).body;

  test("is saved against the version that was read, then read into the feed and its bundles", async () => {
    const t = testCore();
    const events: string[] = [];
    t.core.listen((e) => void events.push(e.type));
    const file = await read(t);
    expect(file.disabled_lines).toEqual([2]);
    const head = (await t.get<Schemas["BundleDetail"]>(`/bundles/${BUNDLE.block}/status`)).body.head;
    const saved = await t.ask<Schemas["SaveResult"]>("PUT", `${path}?base_version=${file.version}`, file.content + "||fresh.example^\n");
    expect(saved.body.changed).toBe(true);
    expect((await t.get<Status>(`/feeds/${FEED.manualBlock}/status`)).body.busy).toBe(true);
    expect(refused((await t.ask("PUT", `${path}?base_version=${file.version}`, "||late.example^\n")).body).code).toBe("conflict");
    t.clock.advance(WAIT);
    expect(t.core.areas.lists.decide(PROFILE.default, "www.fresh.example")).toMatchObject({ does: "block", feed: FEED.manualBlock });
    const status = (await t.get<Status>(`/feeds/${FEED.manualBlock}/status`)).body;
    expect(status.latest_run).toMatchObject({ version: saved.body.version, updated_at: saved.body.saved_at, status: "accepted", added: { dns: 1 } });
    expect((await t.get<Schemas["BundleDetail"]>(`/bundles/${BUNDLE.block}/status`)).body.head).not.toBe(head);
    expect(events).toEqual(expect.arrayContaining(["feed_run", "bundle_version"]));
  });

  test("is refused when it blocks whole suffixes that nobody reviewed, or can't be read", async () => {
    const t = testCore();
    const { version, content } = await read(t);
    const broad = await t.ask("PUT", `${path}?base_version=${version}&review_broad=true`, content + "||test^\n");
    expect(refused(broad.body)).toMatchObject({ code: "broad_blocks_review", details: { total: 1, rules: [{ rule: "||test^", breadth: "public_suffix" }] } });
    await t.ask("PUT", `${path}?base_version=${version}`, "||good.example^\nnot a rule at all\n");
    t.clock.advance(WAIT);
    expect((await t.get<Status>(`/feeds/${FEED.manualBlock}/status`)).body.pending_update).toMatchObject({ status: "rejected", gate: "parse_errors", actions: ["discard"] });
    expect(t.core.areas.lists.decide(PROFILE.default, "telemetry.vendor.example")).toBeDefined();
  });

  test("takes a line for those it was reviewed for", async () => {
    const t = testCore();
    const lines = { lines: ["||new.tracker.example^  # From a query"] };
    expect(refused((await t.ask("POST", `${path}/lines?expect_action=block&expect_bundles=another`, lines)).body).code).toBe("conflict");
    expect((await t.ask("POST", `${path}/lines?expect_action=allow`, lines)).status).toBe(422);
    expect((await t.ask("POST", `${path}/lines?expect_action=block&expect_bundles=${BUNDLE.block}`, lines)).status).toBe(200);
    expect((await t.ask<Schemas["SaveResult"]>("POST", `${path}/lines`, lines)).body.changed).toBe(false);
    t.clock.advance(WAIT);
    expect(t.core.areas.lists.decide(PROFILE.default, "new.tracker.example")?.does).toBe("block");
  });

  test("reads notes and exceptions of ranges as Core does", async () => {
    const t = testCore();
    const { version, content } = await read(t);
    await t.ask("PUT", `${path}?base_version=${version}`, content + "noted.example ; why\n! off.example  # Breaks it\n@@192.0.2.0/24\n");
    t.clock.advance(WAIT);
    expect((await t.get<Status>(`/feeds/${FEED.manualBlock}/status`)).body.pending_update ?? null).toBeNull();
    const { items } = (await t.get<Page<Schemas["EntryView"]>>(`/feeds/${FEED.manualBlock}/entries?limit=200`)).body;
    expect(items.find((e) => e.raw === "noted.example ; why")).toMatchObject({ rule: "noted.example", rule_type: "dns", effect: "block" });
    expect(items.find((e) => e.raw === "@@192.0.2.0/24")).toMatchObject({ range_exception: true, rule_type: "browser", effect: "allow" });
    expect((await read(t)).disabled_lines).toContain(content.split("\n").length + 1);
    expect((await t.ask<Schemas["SaveResult"]>("POST", `${path}/lines`, { lines: ["noted.example"] })).body.changed).toBe(false);
    for (const [options, why] of [["dnstype=A", "exempts no addresses"], ["dnsrewrite", "exempts no addresses"], ["IMPORTANT", "is not a rule"]] as const) {
      const range = await t.ask("POST", `${path}/lines?expect_action=allow`, { lines: [`@@198.51.100.0/24$${options}`] });
      expect(refused(range.body).message).toContain(why);
    }
    expect(isRangeException("@@::ffff:192.0.2.0/120")).toBe(true);
    // A name made of hexadecimal digits is no address, and with a path it is for browsers.
    expect(isRangeException("@@||ad.de/24")).toBe(false);
    const reads = { format: "adblock" } as const;
    expect(rulesOfLine(1, "@@||ad.de/24", reads)).toMatchObject([{ type: "browser", kind: "browser_network", effect: "allow" }]);
    expect(rulesOfLine(1, "||ad.de/x$important", reads)).toMatchObject([{ type: "browser", effect: "block" }]);
    for (const option of ["network", "dnstype=INVALID"]) expect(rulesOfLine(1, `||ad.de/x$${option}`, reads)).toEqual([]);
    expect((await t.ask("POST", `${path}/lines?expect_action=block&expect_rule_type=ip`, { lines: ["192.0.2.1$network"] })).status).toBe(200);
    for (const [q, line] of [["expect_action=allow", "@@||ad.de/24"], ["expect_action=block&expect_rule_type=dns", "||ad.de/x"]] as const) {
      expect(refused((await t.ask("POST", `${path}/lines?${q}`, { lines: [line] })).body).message).toContain("is not a rule");
    }
    expect(parseText("! Added/changed names\n! Feed/list of ads\n! 192.0.2.0/24\n! 192.0.2.0/24$badfilter\n", reads).disabled).toEqual([3, 4]);
  });

  test("isn't there for a downloaded feed, and Picket's own lists are changed by rule", async () => {
    const t = testCore();
    expect((await t.get(`/feeds/${FEED.pro}/file`)).status).toBe(422);
    expect((await t.ask("PUT", `/feeds/${FEED.picketBlock}/file`, "||x.example^\n")).status).toBe(422);
    const rules = (await t.ask<Schemas["PicketRule"][]>("PUT", `/feeds/${FEED.picketBlock}/picket-rules/icloud-private-relay`, { on: false })).body;
    expect(rules.find((r) => r.id === "icloud-private-relay")).toMatchObject({ on: false, why: "admin" });
    t.clock.advance(WAIT);
    expect(t.core.areas.lists.decide(PROFILE.default, "mask.icloud.com")).toBeUndefined();
    expect(t.core.areas.lists.decide(PROFILE.default, "mask-h2.icloud.com")).toMatchObject({ does: "rewrite", answer: "NXDOMAIN" });
  });
});

describe("an update that waits", () => {
  const held = async (t: ReturnType<typeof testCore>) => {
    const update = (await t.get<Status>(`/feeds/${FEED.pro}/status`)).body.pending_update;
    if (!update) throw new Error("no update waits");
    return update;
  };

  test("is applied as it was reviewed", async () => {
    const t = testCore();
    const { run, blob, status } = await held(t);
    expect(status).toBe("held");
    expect(refused((await t.ask("POST", `/feeds/${FEED.pro}/runs/${run}/accept`, { blob: "other" })).body).code).toBe("superseded");
    expect((await t.ask<Schemas["AcceptOutcome"]>("POST", `/feeds/${FEED.pro}/runs/${run}/accept`, { blob })).body.state).toBe("accepted");
    const now = (await t.get<Status>(`/feeds/${FEED.pro}/status`)).body;
    expect(now).toMatchObject({ pending_update: null, totals: { dns: 73_990 } });
    expect((await t.get<Schemas["BundleDetail"]>(`/bundles/${BUNDLE.block}/status`)).body.behind_feeds).toEqual([FEED.pro]);
    t.clock.advance(WAIT);
    expect((await t.get<Schemas["BundleDetail"]>(`/bundles/${BUNDLE.block}/status`)).body.behind_feeds).toEqual([]);
  });

  test("is discarded, and a rejected one can't be accepted", async () => {
    const t = testCore();
    const { run } = await held(t);
    await t.ask("POST", `/feeds/${FEED.pro}/runs/${run}/discard`);
    expect((await t.get<Status>(`/feeds/${FEED.pro}/status`)).body).toMatchObject({ pending_update: null, totals: { dns: 184_000 } });
    expect((await t.get<Schemas["RunDetail"]>(`/feeds/${FEED.pro}/runs/${run}`)).body.run.resolution?.how).toBe("discarded");
    const bad = (await t.get<Status>(`/feeds/${FEED.oisd}/status`)).body.pending_update;
    expect(bad).toMatchObject({ status: "rejected", gate: "parse_errors" });
    expect(refused((await t.ask("POST", `/feeds/${FEED.oisd}/runs/${bad?.run}/accept`, { blob: bad?.blob })).body).code).toBe("not_overridable");
  });
});

describe("a feed provider", () => {
  const status = async (t: ReturnType<typeof testCore>, id: string) => (await t.get<Schemas["ProviderStatus"]>(`/feed-providers/${id}/status`)).body;

  test("is checked by the clock and on request, and says why it fails or waits", async () => {
    const t = testCore();
    const before = await status(t, PROVIDER.hagezi);
    t.clock.advance(HOUR);
    const after = await status(t, PROVIDER.hagezi);
    expect(Date.parse(after.last_check ?? "")).toBeGreaterThan(Date.parse(before.last_check ?? ""));
    t.clock.advance(5 * MINUTE);
    expect((await t.ask<Schemas["CheckNow"]>("POST", `/feed-providers/${PROVIDER.hagezi}/check`)).body.result).toBe("started");
    expect((await status(t, PROVIDER.hagezi)).checking).toBe(true);
    t.clock.advance(WAIT);
    expect((await t.get<Page<Schemas["ProviderCheckView"]>>(`/feed-providers/${PROVIDER.hagezi}/checks`)).body.items[0]?.cause).toBe("check_now");
    expect((await t.ask<Schemas["CheckNow"]>("POST", `/feed-providers/${PROVIDER.hagezi}/check`)).body.result).toBe("scheduled");
    const partner = await status(t, PROVIDER.partner);
    expect(partner).toMatchObject({ trigger: "sqs", sqs: { queue_status: { polled: true } } });
    expect(Date.parse(partner.failing_since ?? "")).toBeGreaterThan(Date.parse(partner.last_ok ?? ""));
    expect((await status(t, PROVIDER.office)).waiting).toContain("office_lists");
    expect(refused((await t.ask("POST", `/feed-providers/${PROVIDER.office}/check`)).body).code).toBe("module_waiting");
  });

  test("is checked when its cron schedule says", async () => {
    const { core, ask, get } = testCore();
    const next = async () => (await get<Schemas["ProviderStatus"]>(`/feed-providers/${PROVIDER.oisd}/status`)).body.next_check;
    const save = (cron: string) => ask("PUT", `/feed-providers/${PROVIDER.oisd}`, { ...core.config["feed-providers"].intent(PROVIDER.oisd), trigger: { kind: "cron", cron } });
    expect((await save("0 3 * * *")).status).toBe(200);
    expect(await next()).toBe("2027-01-02T03:00:00.000000Z");
    await save("*/30 * * * *");
    expect(await next()).toBe("2027-01-01T12:30:00.000000Z");
  });

  test("lists folders and searches, and its files become feeds", async () => {
    const t = testCore();
    const folder = (await t.get<Schemas["ListingPage"]>(`/feed-providers/${PROVIDER.hagezi}/listing?delimiter=/`)).body;
    expect(folder.prefixes.map((p) => p.prefix)).toEqual(["adblock/", "docs/", "hosts/", "wildcard/"]);
    expect(folder.prefixes[0]).toMatchObject({ files: 11, feeds: 6 });
    const file = "hosts/light.txt";
    const probes = await t.ask<Schemas["FileFormatProbe"][]>("POST", `/feed-providers/${PROVIDER.hagezi}/files/probe`, { files: [file, "README.md"], source_version: folder.source_version });
    expect(probes.body.map((p) => p.outcome)).toEqual(["detected", "unrecognized"]);
    expect(refused((await t.ask("POST", `/feed-providers/${PROVIDER.hagezi}/files/apply`, { add: [{ file }], source_version: "old" })).body).code).toBe("source_changed");
    expect((await t.ask("POST", `/feed-providers/${PROVIDER.hagezi}/files/apply`, { add: [{ file: "README.md" }] })).status).toBe(422);
    const applied = (await t.ask<Schemas["ApplyFilesResult"]>("POST", `/feed-providers/${PROVIDER.hagezi}/files/apply`, { add: [{ file, bundles: [BUNDLE.block] }], ignore: ["adblock/fake.txt"] })).body;
    expect(applied).toMatchObject({ added: ["hagezi-hosts-light"], bundles_updated: [BUNDLE.block] });
    const found = (await t.get<Schemas["ListingPage"]>(`/feed-providers/${PROVIDER.hagezi}/listing?q=hosts/light`)).body.items[0];
    expect(found).toMatchObject({ file, feed: "hagezi-hosts-light", selected: true, detected_format: "hosts" });
  });

  test("lists the files of one status, as many as its counts say", async () => {
    const t = testCore();
    const path = `/feed-providers/${PROVIDER.hagezi}`;
    const status = (await t.get<Schemas["ProviderStatus"]>(`${path}/status`)).body;
    const total = async (of: string) => (await t.get<Schemas["ListingPage"]>(`${path}/listing?status=${of}&limit=1`)).body.total;
    expect(await total("feed")).toBe(status.feeds.length);
    expect(await total("pending_review")).toBe(status.pending_review);
    expect(await total("skipped")).toBe(status.skipped.provider_cap + status.skipped.install_limit + status.skipped.pending);
    expect((await t.get(`${path}/listing?status=new&q=nothing`)).status).toBe(400);

    // The last file of a page can leave the status before the next page is asked for.
    const pending = async (cursor = "") => (await t.get<Schemas["ListingPage"]>(`${path}/listing?status=pending_review&limit=1${cursor}`)).body;
    const first = await pending();
    await t.ask("POST", `${path}/discoveries/review`, { feeds: [first.items[0]?.feed], action: "keep" });
    const next = await pending(`&cursor=${first.next_cursor}`);
    expect(next.items.map((f) => f.feed)).toEqual(["hagezi-adblock-popupads"]);
  });

  test("has its new feeds reviewed, each on its own", async () => {
    const t = testCore();
    const waiting = async () => (await t.get<Schemas["Discoveries"]>(`/feed-providers/${PROVIDER.hagezi}/discoveries`)).body.pending.map((p) => p.feed);
    expect((await waiting()).sort()).toEqual(["hagezi-adblock-fake", "hagezi-adblock-popupads"]);
    const review = (feeds: string[], action: Schemas["ReviewAction"]) => t.ask<Schemas["Reviewed"]>("POST", `/feed-providers/${PROVIDER.hagezi}/discoveries/review`, { feeds, action });
    expect((await review(["hagezi-adblock-fake", "no-such-feed"], { add_to_bundle: BUNDLE.block })).body.results).toMatchObject([{ ok: true }, { ok: false, code: "not_found" }]);
    expect((await t.get<Schemas["FeedUses"]>("/feeds/hagezi-adblock-fake/uses")).body.blocks.map((u) => u.profile)).toContain(PROFILE.default);
    await review(["hagezi-adblock-popupads"], "delete");
    expect(await waiting()).toEqual([]);
    expect(t.core.config["feed-providers"].get(PROVIDER.hagezi)?.exclude).toContain("adblock/popupads.txt");
    t.clock.advance(HOUR);
    await t.ask("POST", `/feed-providers/${PROVIDER.hagezi}/check`);
    t.clock.advance(WAIT);
    expect(t.core.config.feeds.has("hagezi-adblock-popupads")).toBe(false);
  });

  test("comes from a preset, whose feeds join its bundle once the source is listed", async () => {
    const t = testCore("new");
    const installed = (await t.ask<Schemas["Installed"]>("POST", "/feed-presets/hagezi")).body;
    expect(installed).toMatchObject({ created: true, feeds: [], pending: { state: "waiting", bundle: BUNDLE.block } });
    t.clock.advance(WAIT);
    expect(t.core.config.bundles.get(BUNDLE.block)?.feeds?.map((f) => f.feed)).toEqual([FEED.manualBlock, FEED.picketBlock, FEED.threats, "hagezi-adblock-ultimate"]);
    const presets = (await t.get<Schemas["PresetView"][]>("/feed-presets")).body;
    expect(presets.find((p) => p.id === "hagezi")).toMatchObject({ installed: true });
    expect((await t.ask<Schemas["Installed"]>("POST", "/feed-presets/firehol-level1")).body).toMatchObject({ created: true, feeds: ["firehol"], bundle_added: true });
    expect((await t.ask<Schemas["Installed"]>("POST", "/feed-presets/private-ipv4")).body).toMatchObject({ provider: null, feeds: ["private-ipv4"], file_restored: true });
    t.clock.advance(WAIT);
    expect((await t.get<Status>("/feeds/private-ipv4/status")).body.totals.ip).toBe(7);
  });

  test("is refused without its settings, and stays while it has feeds", async () => {
    const t = testCore();
    const def = { id: "mine", name: "Mine", module: "github", config: { owner: "me" }, files: [{ match: "lists/*.txt" }] };
    expect((await t.ask("POST", "/feed-providers", def)).status).toBe(422);
    await t.ask("POST", "/feed-providers", { ...def, config: { owner: "me", repo: "lists" } });
    t.clock.advance(WAIT);
    expect((await status(t, "mine")).feeds).toHaveLength(4);
    expect(refused((await t.ask("DELETE", "/feed-providers/mine")).body).code).toBe("conflict");
    for (const feed of (await status(t, "mine")).feeds) expect((await t.ask("DELETE", `/feeds/${feed}`)).status).toBe(200);
    expect((await t.ask("DELETE", "/feed-providers/mine")).status).toBe(200);
  });
});

test("a deleted feed leaves its bundles, which are built again without it", async () => {
  const t = testCore();
  const done = (await t.ask<Schemas["Outcome"]>("DELETE", `/feeds/${FEED.social}`)).body;
  expect(done.effects?.builds.sort()).toEqual([BUNDLE.kids, BUNDLE.trial].sort());
  expect(t.core.config.bundles.get(BUNDLE.kids)?.feeds).toEqual([{ feed: FEED.video }]);
  expect(t.core.areas.lists.decide(PROFILE.kids, "chat.social.example")).toBeUndefined();
  expect((await t.ask("DELETE", `/feeds/${FEED.manualBlock}`)).status).toBe(409);
});

describe("a bundle", () => {
  test("keeps Picket's entries until they are switched off", async () => {
    const t = testCore();
    const now = (await t.get<Schemas["BundleDef"]>(`/bundles/${BUNDLE.allow}`)).body;
    const save = (change: Partial<Schemas["BundleDef"]>) => t.ask<Schemas["Outcome"]>("PUT", `/bundles/${BUNDLE.allow}`, { ...now, ...change });
    await save({ feeds: [{ feed: FEED.manualAllow }] });
    expect(t.core.config.bundles.get(BUNDLE.allow)?.feeds).toHaveLength(2);
    await save({ feeds: [{ feed: FEED.manualAllow }], picket_off: [FEED.picketAllow] });
    expect(t.core.config.bundles.get(BUNDLE.allow)).toMatchObject({ feeds: [{ feed: FEED.manualAllow }], picket: [FEED.manualAllow], picket_off: [FEED.picketAllow] });
    expect(refused((await t.ask("PUT", `/bundles/${BUNDLE.allow}?base_revision=${now.revision}`, now)).body).code).toBe("intent_changed");
    expect((await save({ feeds: [{ feed: "no-such-feed" }] })).status).toBe(422);
  });

  test("asks before a feed lets the subdomains of its names through", async () => {
    const t = testCore();
    await t.ask("POST", "/feeds", { id: "wide", name: "Wide", format: "plain", category: "mixed", format_options: { domains_as: "subdomains" } });
    const bundle = (await t.get<Schemas["BundleDef"]>(`/bundles/${BUNDLE.allow}`)).body;
    const body = { ...bundle, feeds: [...(bundle.feeds ?? []), { feed: "wide" }] };
    const { code, details } = refused((await t.ask("PUT", `/bundles/${BUNDLE.allow}`, body)).body);
    expect(code).toBe("subdomains_review");
    const review = details as SubdomainsReview;
    expect(review.feeds).toMatchObject([{ feed: "wide", options: ["domains_as"] }]);
    expect(review.feeds[0]?.places).toContainEqual({ role: "allow", bundle: BUNDLE.allow });
    expect((await t.ask("PUT", `/bundles/${BUNDLE.allow}?accept_subdomains=${review.accept}`, body)).status).toBe(200);
  });

  test("is built on request, and a failed build is mended by the next", async () => {
    const t = testCore("full");
    const failed = (await t.get<Schemas["BundleStatus"][]>("/bundle-status")).body.find((b) => b.status === "failed");
    const { attempt } = (await t.ask<Schemas["BuildQueued"]>("POST", `/bundles/${failed?.bundle}/build`)).body;
    expect((await t.get<Schemas["BundleDetail"]>(`/bundles/${failed?.bundle}/status`)).body.building).toBe(true);
    t.clock.advance(WAIT);
    expect((await t.get<Schemas["BundleDetail"]>(`/bundles/${failed?.bundle}/status`)).body).toMatchObject({ status: "ok", building: false, attempt: attempt + 1 });
    const versions = (await t.get<Page<Schemas["VersionView"]>>(`/bundles/${BUNDLE.block}/versions?limit=30`)).body;
    expect(versions.next_cursor).toBeTruthy();
    expect(versions.items.filter((v) => v.current)).toHaveLength(1);
  });

  test("doesn't say what a version decided that is no longer kept", async () => {
    const t = testCore();
    const head = t.core.areas.lists.state.builds.get(BUNDLE.block)?.head;
    const explain = () => t.get<Schemas["Explanation"]>(`/bundles/${BUNDLE.block}/explain?name=telemetry.vendor.example&head=${head}`);
    expect((await explain()).body.outcome).toBe("block");
    t.core.areas.lists.addLine(FEED.manualBlock, "||another.example^");
    t.clock.advance(WAIT);
    expect((await explain()).status).toBe(410);
  });

  test("leaves out what its ignore bundle holds", async () => {
    const t = testCore();
    const ask = (feed: string, rule: string) => t.get<Schemas["IgnorePreview"]>(`/ignore-preview?feed=${feed}&bundle=${BUNDLE.block}&rule=${encodeURIComponent(rule)}`);
    expect((await ask(FEED.light, "||tracker.example.com^")).body).toMatchObject({ target: "tracker.example.com", save_to: FEED.manualIgnore, exists: false, feeds: 2, blocked_by: null });
    expect((await ask(FEED.manualBlock, "||telemetry.vendor.example^")).body.reason).toBe("manual_rule");
    expect((await ask(FEED.light, "||ads*.news.example^")).body.reason).toBe("pattern");
    expect(t.core.areas.lists.decide(PROFILE.default, "downloads.example.org")).toBeUndefined();
    t.core.areas.lists.addLine(FEED.manualIgnore, "tracker.example.com");
    t.clock.advance(WAIT);
    expect(t.core.areas.lists.decide(PROFILE.default, "tracker.example.com")).toBeUndefined();
  });

  test("shows what its safety checks and builds found, page by page", async () => {
    const { core, get } = testCore("full");
    const many = core.config.bundles.list().find((b) => b.name === "Branch blocklist 001")?.id;
    const safety = (await get<Schemas["BundleSafetyFindings"]>(`/bundles/${many}/safety-findings?kind=warn&limit=50`)).body;
    expect(safety.counts.warn).toBeGreaterThan(100);
    expect(safety.findings.next_cursor).toBeTruthy();
    expect((await get<Schemas["Cancellations"]>(`/bundles/${many}/cancellations?warning=cross_feed_cancellation&limit=50`)).body).toMatchObject({ total: 56, scanned: true });
    const unsupported = (await get<Schemas["Cancellations"]>(`/bundles/${many}/cancellations?warning=unsupported_exception`)).body;
    expect(unsupported.items[0]).toMatchObject({ cause: "conditional", own_name: true });
    const [suffix] = (await get<Schemas["PublicSuffixes"]>(`/bundles/${many}/public-suffixes?section=private`)).body.items;
    expect(suffix).toMatchObject({ suffix: "blogs.example", rule_count: 65 });
    const rest = (await get<Schemas["PublicSuffixRulePage"]>(`/bundles/${many}/public-suffixes/rules?feed=${suffix?.feed}&suffix=blogs.example&limit=50&cursor=${suffix?.rules_cursor}`)).body;
    expect(rest.items).toHaveLength(50);
    expect(core.areas.lists.alerts().map((a) => a.kind)).toEqual(expect.arrayContaining(["safety_finding", "allow_override", "bundle_guardrail"]));
  });
});

describe("import and export", () => {
  test("a list comes back as it was exported", async () => {
    const t = testCore();
    const exported = await t.get<Schemas["FeedExport"]>(`/feeds/${FEED.video}/export?as=json`);
    expect((await t.ask("POST", "/feeds/import", exported.body)).status).toBe(409);
    const made = (await t.ask<Schemas["Imported"]>("POST", "/feeds/import?id=copy&name=Copy", exported.body)).body;
    expect(made).toMatchObject({ feed: "copy", created: true, entries: 41 });
    t.clock.advance(WAIT);
    expect((await t.get<Status>("/feeds/copy/status")).body).toMatchObject({ name: "Copy", totals: { dns: 41 }, latest_run: { kind: "import" } });
    expect((await t.get<string>(`/feeds/${FEED.video}/export?as=file`)).body).toContain("||videos.tv.example^");
  });

  test("an uploaded list arrives as text", async () => {
    const upload = new Request("http://demo.example/api/ui/v1/feeds/import", { method: "POST", headers: { "Content-Type": "application/octet-stream" }, body: "||one.tv.example^\n" });
    expect(await bodyOf(upload)).toBe("||one.tv.example^\n");
  });

  test("an import adds what is missing or takes the place of the file", async () => {
    const t = testCore();
    await t.ask("POST", `/feeds/${FEED.video}/import?mode=merge`, "||videos.tv.example^\n||more.tv.example^\n");
    t.clock.advance(WAIT);
    expect((await t.get<Status>(`/feeds/${FEED.video}/status`)).body.totals.dns).toBe(42);
    expect((await t.ask("POST", `/feeds/${FEED.video}/import?mode=replace&base_version=old`, "||one.tv.example^\n")).status).toBe(409);
    await t.ask("POST", `/feeds/${FEED.video}/import?mode=replace`, "||one.tv.example^\n");
    t.clock.advance(WAIT);
    expect((await t.get<Status>(`/feeds/${FEED.video}/status`)).body.totals.dns).toBe(1);
    expect((await t.ask("POST", `/feeds/${FEED.pro}/import`, "||one.tv.example^\n")).status).toBe(422);
  });
});
