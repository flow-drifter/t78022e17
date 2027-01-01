// The lists of the sample installation.
import type { BundleDef, FeedDef, FeedProviderDef } from "../../../src/api/types";
import { seedOf, uuid } from "../../ids";
import { DAY, HOUR, MINUTE } from "../../time";
import { BUNDLE, FEED, LISTED, PLUGIN, PROFILE, PROVIDER, QUEUE } from "../../world";
import { build } from "./bundles";
import { Content, type LongList } from "./content";
import { PICKET_LISTS, picketText } from "./picket";
import { addFeeds, feedsOf } from "./select";
import { listingOf, PRESETS } from "./sources";
import { versionOf, type ListsState, type ProviderState } from "./state";

export const MISP = uuid("provider:misp-events");

const PICKET_BUNDLES = {
  [BUNDLE.lookupExclude]: { name: "Lookup exclusions", purpose: "lookup_scope", feeds: [FEED.lookupExclude, FEED.picketLookupExclude], description: "Names to keep from lookup providers: exclude it in a provider's scope and these names are never sent to that provider. It never blocks or allows. Starts with the Lookup exclusions feed, for your own names, and Picket's list of local names (local, lan, arpa, home.arpa)." },
  [BUNDLE.allow]: { name: "Common allows", purpose: "allow", feeds: [FEED.manualAllow, FEED.picketAllow], description: "Names answered even when a block bundle lists them, for the profiles that allow with it. Starts with the Manual allow feed, for your own names, and the names Picket allows." },
  [BUNDLE.block]: { name: "Common blocks", purpose: "block", feeds: [FEED.manualBlock, FEED.picketBlock], description: "Names blocked for the profiles that block with it. Starts with the Manual block feed, for your own names, and the names Picket blocks, which ask browsers not to turn on their own encrypted DNS by themselves, and Apple devices not to use iCloud Private Relay." },
  [BUNDLE.reference]: { name: "Common warninglist", purpose: "reference", feeds: [FEED.manualWarn], description: "Well-known names that block lists must not catch: by default, security feeds are checked against it in list safety checks. Reference data on core only: it never blocks, allows or raises alerts itself, and edges never get it. Starts with the Manual warn feed." },
  [BUNDLE.ignore]: { name: "Common ignores", purpose: "ignore", feeds: [FEED.manualIgnore], description: "Names, addresses and ranges whose block rules are left out of the lists that come from a provider, in each block bundle that uses it. A rule for another name, above or below, still blocks, and so do your own rules. It never allows or blocks, and edges never get it. Starts with the Manual ignore feed." },
  [BUNDLE.ids]: { name: "Common IDS rules", purpose: "ids", feeds: [], description: "A Suricata rules file for a firewall's IDS, built from its Suricata feeds and served at /lists/ids-common.rules. It never blocks or allows, and edges never get it." },
} satisfies Record<string, { name: string; purpose: BundleDef["purpose"]; feeds: string[]; description: string }>;

const SYSTEM_FEEDS: [id: string, name: string][] = [
  [FEED.manualAllow, "Manual allow"], [FEED.manualBlock, "Manual block"], [FEED.manualWarn, "Manual warn"], [FEED.manualIgnore, "Manual ignore"], [FEED.lookupExclude, "Lookup exclusions"],
];

/** A manual feed with its file, as it was saved at a moment. An earlier save is in its history. */
export function manualFeed(s: ListsState, def: FeedDef & { id: string }, text: string, savedAt: number, before?: number) {
  s.core.config.feeds.save({ category: "mixed", format: "adblock", enabled: true, ...def });
  const saved = s.def(def.id) ?? def;
  const content = new Content(saved, { text });
  const total = s.totals(saved, content);
  const none = { dns: 0, ip: 0, browser: 0 };
  const first = before === undefined ? [] : [s.run(def.id, { kind: "save", at: before, total: none })];
  const row = s.run(def.id, { kind: "save", at: savedAt, total, added: total, content });
  const version = versionOf(text);
  row.version = version;
  s.feeds.set(def.id, { content, file: { text, savedAt, version }, changedAt: savedAt, runs: [row, ...first] });
}

/** The feeds and bundles that every installation has. `texts` are the lines that somebody put into them. */
export function installed(s: ListsState, at: number, texts: Readonly<Record<string, string>>, savedAt: number) {
  for (const [id, name] of SYSTEM_FEEDS) {
    const text = texts[id] ?? "";
    manualFeed(s, { id, name, system: true }, text, text ? savedAt : at, text ? at : undefined);
  }
  for (const [id, { name }] of Object.entries(PICKET_LISTS)) manualFeed(s, { id, name, system: true, picket: true }, picketText(s, id), at);
  for (const [id, { feeds, ...more }] of Object.entries(PICKET_BUNDLES)) {
    s.core.config.bundles.save({ id, ...more, system: true, max_shard_keys: 1_000_000, hot_max_mib: null, feeds: feeds.map((feed) => ({ feed })), picket: feeds });
  }
}

/** When something happened, an age before the start. Nothing did while Core was down. */
export const before = (s: ListsState, age: number) => {
  const at = s.core.startedAt - age;
  const outage = s.core.outages.find((o) => at >= o.from && at < o.to);
  return outage ? outage.to + 3 * MINUTE : at;
};

/** Gives a feed the downloads it had at these ages, newest first. Each changed a little of it. */
export function downloads(s: ListsState, id: string, ages: readonly number[]) {
  const def = s.def(id);
  const state = s.feeds.get(id);
  if (!def || !state) return;
  const total = s.totals(def);
  const type = total.dns > 0 || total.ip === 0 ? "dns" : "ip";
  const times = [...new Set(ages.map((age) => before(s, age)))].sort((a, b) => b - a);
  const change = (n: number) => ({ added: Math.ceil((total[type] * (1 + (n % 4))) / 600), removed: Math.ceil((total[type] * (1 + (n % 3))) / 1_500) });
  const sizes = [total[type]];
  for (let n = 0; n < times.length - 1; n++) sizes.push((sizes[n] ?? 0) - change(n).added + change(n).removed);
  const none = { dns: 0, ip: 0, browser: 0 };
  state.runs = times.map((at, n) => ({ at, n })).reverse().map(({ at, n }) => {
    const size = { ...total, [type]: sizes[n] ?? 0 };
    const { added, removed } = change(n);
    const first = n === times.length - 1;
    return s.run(id, { kind: "download", at, content: n === 0 ? state.content : undefined, total: size, added: first ? size : { ...none, [type]: added }, removed: first ? none : { ...none, [type]: removed } });
  }).reverse();
  state.changedAt = times[0] ?? state.changedAt;
  state.foundAt = times.at(-1);
}

/** A provider whose files are feeds since a moment. */
export function provider(s: ListsState, def: FeedProviderDef & { id: string }, since: number, written: Record<string, Record<number, string>> = {}, more: Partial<ProviderState> = {}): string[] {
  const saved = s.core.config["feed-providers"].save({ enabled: true, exclude: [], ...def });
  const state: ProviderState = { files: listingOf(saved), whole: true, source: 1, since, extra: [], checking: false, outages: [], probes: new Map(), ...more };
  s.providers.set(def.id, state);
  return addFeeds(s, saved, since, written);
}

/** A provider made from a preset, with the files it selects. */
function fromPreset(preset: string, more: Partial<FeedProviderDef> = {}): FeedProviderDef & { id: string } {
  const p = PRESETS.find((x) => x.id === preset)?.provider;
  return { id: p?.id ?? preset, name: p?.name, module: p?.module, preset: { id: preset }, ...more, files: [...(p?.files ?? []), ...(more.files ?? [])] };
}

/** Builds a bundle at several ages, oldest first, so that it has a history. */
export function versions(s: ListsState, id: string, ages: readonly number[]) {
  for (const age of ages.toSorted((a, b) => b - a)) {
    s.changes += 1;
    const { stats, attempt } = build(s, id, before(s, age), attempt0(s, id) ? "definition change" : `feed ${s.core.config.bundles.get(id)?.feeds?.[0]?.feed ?? ""}`);
    if (attempt > 1) Object.assign(stats, { keys_added: seedOf(`${id}:added:${age}`) % 400, keys_deleted: seedOf(`${id}:deleted:${age}`) % 150 });
  }
}
const attempt0 = (s: ListsState, id: string) => !s.builds.has(id);

const listed = (feed: string): Record<number, string> => Object.fromEntries(LISTED.filter((l) => l.feed === feed).map((l) => [l.line, l.rule]));
const text = (...lines: string[]) => lines.map((l) => l + "\n").join("");
/** A text of `count` lines, with the lines that the other areas name in their places. */
function numbered(feed: string, title: string, word: string, count: number): string {
  const own = listed(feed);
  return text(...Array.from({ length: count }, (_, i) => own[i + 1] ?? (i === 0 ? `! ${title}` : `||${word}-${String(i + 1).padStart(2, "0")}.example^`)));
}

const signature = (sid: number, name: string, what: string) =>
  `alert dns $HOME_NET any -> any any (msg:"LOCAL ${what}"; dns.query; content:"${name}"; nocase; endswith; sid:${sid}; rev:1;)`;

const TEXTS: Record<string, string> = {
  [FEED.manualAllow]: text(
    "! Names that have to work, whatever the lists say",
    "@@||cdn.shop.example^",
    "@@||updates.printer.example^  # Printer updates",
    "! @@||old-shop.example^",
    "@@||learn.videos.tv.example^  # Lessons on the blocked video site",
  ),
  [FEED.manualBlock]: text(
    "! Blocked for everyone",
    "! ||paused-tracker.example^",
    "||telemetry.vendor.example^",
    "||telemetry.smart-tv.example^  # Living room TV",
    "||search.example^$dnsrewrite=safe.search.example",
    "|exact.host.example^",
    "||ads*.gadget.example^",
    String.raw`/^banner\d+\.gadget\.example$/`,
    "203.0.113.66",
    "198.51.100.0/28  # Sinkhole of a known scam",
    "news.example##.sponsored",
  ),
  [FEED.manualWarn]: text("! Names that no security list should block", "||login.bank.example^", "||cdn.payments.example^", "||updates.os.example^", "||status.cloud.example^"),
  [FEED.manualIgnore]: text("downloads.example.org  # Breaks app updates", "203.0.113.0/24  # Partner network"),
  [FEED.lookupExclude]: text("! Names that no lookup provider should see", "||bank.example.com^", "||intranet.example^", "||health.example.org^  # Private"),
};

/** Written lines of the long lists, for what the pages and alerts tell of them. */
const WRITTEN: Record<string, Record<number, string>> = {
  [FEED.light]: {
    ...listed(FEED.light),
    640: "||video.portal.example^$dnsrewrite=video.safe.example",
    700: "||cdn.portal.example^", 701: "@@||cdn.portal.example^$dnstype=AAAA",
    702: "||img1.portal.example^", 703: "||img2.portal.example^", 704: String.raw`@@/^img\d+\.portal\.example$/`,
    900: "||ads*.news.example^", 901: "|pixel.news.example^", 1500: "||downloads.example.org^",
  },
  [FEED.pro]: { ...listed(FEED.pro), 41: "||cdn.example.net^", 50_232: "||cdn.shop.example^", 50_240: "||downloads.example.org^" },
  [FEED.threats]: { ...listed(FEED.threats), 120_011: "||cdn.payments.example^" },
  [FEED.oisd]: { 120: "||test^", 121: "||pages.example^", 122: "|pages.example^", 640: "@@||video.portal.example^$dnsrewrite", 2_001: "||tracker.example.com^" },
  "hagezi-adblock-fake": { 88: "||login.bank.example^" },
};

const WEEK = [26 * HOUR, 51 * HOUR, 74 * HOUR, 99 * HOUR, 6 * DAY, 38 * DAY];

/** When a feed last gained a rule that the sample tells of. */
const GAINED = Math.min(...LISTED.map((l) => l.addedAgo ?? Infinity));

/** The rules that came with a feed's newest update. */
function gainedRules(s: ListsState) {
  for (const { feed, line, addedAgo } of LISTED) {
    if (addedAgo === undefined) continue;
    downloads(s, feed, [addedAgo, ...WEEK]);
    s.feed(feed).gained = [line];
  }
}

/** HaGeZi Pro has an update that changes more than its limit allows, and OISD's last download was a web page. */
function waitingUpdates(s: ListsState) {
  const at = before(s, 2 * HOUR + 42 * MINUTE);
  const pro = s.feed(FEED.pro);
  const held = pro.content.source as LongList;
  const [added, removed, previous] = [390, 110_400, held.count];
  const source = { ...held, count: previous + added - removed };
  const none = { dns: 0, ip: 0, browser: 0 };
  const row = s.run(FEED.pro, {
    kind: "download", at, status: "held", total: { ...none, dns: source.count }, added: { ...none, dns: added }, removed: { ...none, dns: removed },
    more: { gate: "change_ratio", gate_kind: "gate", error: `${added + removed} dns changes (+${added} −${removed}) against ${previous} entries, over the limit of ${previous / 2}` },
  });
  pro.pending = { row, source };
  pro.runs.unshift(row);
  const page = before(s, 30 * HOUR);
  const oisd = s.feed(FEED.oisd);
  const bad = s.run(FEED.oisd, { kind: "download", at: page, status: "rejected", total: { ...none, dns: 3 }, more: { gate: "parse_errors", gate_kind: "gate", error: "412 of 415 rule lines can't be read (99.28 % > 1.00 %)" } });
  bad.parse = { ...bad.parse, lines: 431, rule_lines: 415, kept: 3, errors: 412, error_samples: [{ line_no: 1, reason: "Unreadable", text: "<!doctype html>" }, { line_no: 4, reason: "Unreadable", text: "<title>Maintenance</title>" }] };
  oisd.pending = { row: bad, source: oisd.content.source };
  oisd.runs.unshift(bad);
}

function providers(s: ListsState, since: number) {
  const alertsOnly = PRESETS.find((p) => p.id === "emerging-threats-open-alerts")?.provider?.files.slice(0, 2) ?? [];
  const named = (match: string, name: string, feed: Partial<FeedDef> = {}) => ({ match, feed: { format: "adblock" as const, name, category: "privacy" as const, ...feed } });
  provider(s, fromPreset("hagezi", {
    name: "HaGeZi",
    files: [
      // Its rewrite of a video site is wanted.
      named("adblock/light.txt", "HaGeZi Light", { rule_policy: { redirects: "keep", client_rules: "drop", browser_changes: "keep" } }),
      // Somebody wants a day to look at a large change.
      named("adblock/pro.txt", "HaGeZi Pro", { update_gates: { confirm_after: "1d" } }),
      named("adblock/fake.txt", "HaGeZi Fake shops", { category: "security" }),
      { match: "adblock/*.txt", feed: { format: "adblock" } },
    ],
    exclude: ["adblock/legacy-*.txt", "adblock/native.*.txt", "adblock/doh.txt", "adblock/gambling.txt"],
  }), since, WRITTEN, { outages: [{ from: before(s, 5 * HOUR), to: before(s, 4 * HOUR), error: "git ls-refs answered HTTP 503" }] });
  provider(s, fromPreset("oisd-big", { trigger: { kind: "cron", cron: "17 */6 * * *", min_interval: "2m", jitter: "0s" } }), since, WRITTEN);
  provider(s, fromPreset("emerging-threats-open", { files: alertsOnly }), since);
  provider(s, fromPreset("alphamountain-threat-1000"), since);
  provider(s, {
    id: PROVIDER.partner, name: "Partner threat list", module: "http", config: { url: "https://lists.partner.example/threats.txt" }, files: [{ match: "response", feed: { category: "security", format: "adblock" } }],
    trigger: { kind: "sqs", queue: QUEUE.partner, match: [{ path: "$.list", is: '== "threats"' }], min_interval: "2m", backstop: "1h" },
  }, since, {}, { failing: { since: before(s, 86 * MINUTE), error: "timed out waiting for the response" } });
  provider(s, {
    id: MISP, name: "MISP threat events", module: "misp", config: { url: "https://misp.example.org", to_ids_only: true, published_only: true },
    files: [{ match: "Phishing campaign *", feed: { category: "security", format: "plain" } }],
  }, since);
  provider(s, { id: PROVIDER.example, name: "Example threats", module: PLUGIN.example, config: { url: "https://lists.example/threats", region: "europe" }, files: [{ match: "domains.txt", feed: { name: "Example threats", category: "security", format: "plain" } }] }, before(s, 4 * DAY));
  // Its plugin's file is missing, so nothing asks it since yesterday.
  provider(s, { id: PROVIDER.office, name: "Office list", module: PLUGIN.office, config: { url: "https://office.example/list" }, files: [{ match: "domains.txt", feed: { name: "Office list", format: "plain" } }] }, since, {}, { stoppedAt: before(s, DAY) });
}

/** Found yesterday, and not decided on yet. */
const FRESH = new Set(["hagezi-adblock-fake", "hagezi-adblock-popupads"]);

/** How long ago a feed had its updates. */
function agesOf({ id = "", format, provider: of }: FeedDef): number[] {
  if (FRESH.has(id)) return [30 * HOUR];
  if (of === PROVIDER.office) return [DAY + HOUR, 19 * DAY];
  if (format === "suricata") return WEEK.slice(3);
  const today = (2 + (seedOf(id) % 20)) * HOUR;
  return [today, ...WEEK].map((age) => age + (seedOf(id) % 50) * MINUTE);
}

/** The feeds, providers and bundles of a household with an office. */
export function basicLists(s: ListsState, since: number) {
  installed(s, since, TEXTS, before(s, 50 * HOUR));
  manualFeed(s, { id: FEED.video, name: "Video sites" }, numbered(FEED.video, "Sites with videos for grown-ups", "video-site", 42), before(s, 36 * HOUR), before(s, 9 * DAY));
  manualFeed(s, { id: FEED.social, name: "Social networks" }, numbered(FEED.social, "Social networks", "network", 31), before(s, 36 * HOUR), before(s, 9 * DAY));
  manualFeed(s, { id: FEED.localIds, name: "Local IDS rules", format: "suricata", category: "security" }, text(
    "# Signatures for the sensor in the office",
    signature(1_000_001, "c2.lab.example", "Query for a test server"),
    signature(1_000_002, "drop.lab.example", "Query for a file drop"),
    'alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"LOCAL Old client"; http.user_agent; content:"OldClient/1.0"; sid:1000003; rev:2;)',
    "# " + signature(1_000_004, "noisy.lab.example", "Too noisy"),
  ), before(s, 12 * DAY));
  providers(s, since);
  for (const f of s.core.config.feeds.list()) if (f.provider) downloads(s, f.id ?? "", agesOf(f));
  gainedRules(s);
  waitingUpdates(s);
  const alpha = s.feed("alphamountain");
  alpha.dropped = Array.from({ length: 24 }, (_, i) => ({ raw: `left-${i + 1}.threat.example`, at: before(s, (i + 3) * 5 * HOUR) }));
  const ids = feedsOf(s, PROVIDER.emergingThreats).filter((f) => f.modes?.dns?.mode === "drop").map((f) => f.id ?? "");
  const waiting = new Set([...ids, ...FRESH]);
  const { bundles, feeds } = s.core.config;
  const block = bundles.get(BUNDLE.block);
  const inBlock = feeds.list().filter((f) => f.provider && !waiting.has(f.id ?? "")).map((f) => ({ feed: f.id ?? "", ...(f.id === FEED.threats ? { tier: "auto" as const } : {}) }));
  bundles.save({ ...block, feeds: [...(block?.feeds ?? []), ...inBlock] });
  bundles.save({ ...bundles.get(BUNDLE.ids), feeds: [{ feed: FEED.localIds }, ...ids.map((feed) => ({ feed }))] });
  bundles.save({ id: BUNDLE.kids, name: "Kids: video and social", purpose: "block", ignore: { bundle: null }, feeds: [{ feed: FEED.video }, { feed: FEED.social }] });
  bundles.save({ id: BUNDLE.trial, name: "Social networks (trial)", purpose: "block", feeds: [{ feed: FEED.social }], trial_profile: PROFILE.default });
  versions(s, BUNDLE.block, [GAINED - MINUTE, 5 * HOUR, 26 * HOUR, 50 * HOUR, 74 * HOUR, 99 * HOUR, 6 * DAY, 38 * DAY]);
  for (const id of [BUNDLE.allow, BUNDLE.lookupExclude, BUNDLE.reference, BUNDLE.ids]) versions(s, id, [50 * HOUR, 38 * DAY]);
  versions(s, BUNDLE.kids, [35 * HOUR, 9 * DAY]);
  versions(s, BUNDLE.trial, [22 * HOUR]);
}

/** Core as it was installed, before anybody added anything. */
export function newLists(s: ListsState, since: number) {
  installed(s, since, {}, since);
  for (const id of s.core.config.bundles.ids()) if (id !== BUNDLE.ignore) build(s, id, since + 10_000);
}

