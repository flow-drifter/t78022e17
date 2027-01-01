// More lists than a page holds, long names, and every rare state of a feed, provider and bundle.
import { uuid } from "../../ids";
import type { Schemas } from "../../routes";
import { DAY, HOUR, iso, MINUTE } from "../../time";
import { BUNDLE, FEED, PLUGIN } from "../../world";
import { build } from "./bundles";
import { addToBundle } from "./select";
import { before, downloads, manualFeed, provider, versions } from "./sample";
import type { ListedFile, ListsState } from "./state";

const pad = (n: number) => String(n).padStart(3, "0");
const LONG = " with a long descriptive name for the upstairs annex";
const long = (n: number) => (n % 7 ? "" : LONG);
const many = <T>(count: number, make: (n: number) => T) => Array.from({ length: count }, (_, i) => make(i + 1));
const text = (lines: readonly string[]) => lines.map((l) => l + "\n").join("");

const FEEDS = 250;
const BUNDLES = 80;
const fullFeed = (n: number) => uuid(`feed:full:${n}`);
const fullBundle = (n: number) => uuid(`bundle:full:${n}`);
const COMMUNITY = uuid("provider:community");
const ARCHIVE = uuid("provider:archive");
const MIRROR = uuid("provider:mirror");
const SWITCHED_OFF = uuid("provider:team");
const RETIRED = uuid("provider:retired");

/** What the second manual feed holds: names that the warninglist has, exceptions that can't be applied, and whole suffixes. */
const RARE_LINES = [
  ...many(110, (n) => `||warned-${pad(n)}.example^`),
  ...many(60, (n) => `||part-${pad(n)}.portal.example^`),
  ...many(60, (n) => `@@||part-${pad(n)}.portal.example^$dnstype=AAAA`),
  "||blogs.example^", "||shops.example^", "||test^", "||invalid^",
  ...many(64, (n) => `||blogs.example^$client=192.0.2.${n}`),
  ...many(56, (n) => `||rewritten-${pad(n)}.portal.example^$dnsrewrite=192.0.2.${n}`),
];
/** What the third holds: exceptions that undo the rewrites of the second. */
const UNDOING = many(56, (n) => `@@||rewritten-${pad(n)}.portal.example^$dnsrewrite`);

/** What two of the many manual lists hold. */
const SPECIAL: Record<number, string[]> = { 2: RARE_LINES, 3: UNDOING };

function manualFeeds(s: ListsState) {
  for (const n of many(FEEDS, (i) => i)) {
    const own = SPECIAL[n] ?? many(10 + ((FEEDS - n) * 7) % 160, (i) => `||host-${pad(i)}.list-${pad(n)}.example^`);
    const at = before(s, n * HOUR + 20 * MINUTE);
    manualFeed(s, {
      id: fullFeed(n), name: `Supplementary list ${pad(n)}${long(n)}`, category: n === 2 ? "security" : (["mixed", "privacy", "security"] as const)[n % 3], enabled: n % 25 !== 0,
    }, n === 40 ? "" : text([`! Supplementary list ${pad(n)}`, ...own]), at, at - DAY);
  }
  const warn = s.feed(FEED.manualWarn);
  const def = s.def(FEED.manualWarn) ?? {};
  manualFeed(s, { ...def, id: FEED.manualWarn }, (warn.file?.text ?? "") + text(many(110, (n) => `||warned-${pad(n)}.example^`)), warn.changedAt ?? before(s, DAY), before(s, 30 * DAY));
}

const replayOf = (s: ListsState, feed: string, status: "held" | "rejected", at: number): Schemas["RunRow"] => {
  const held = status === "held";
  const bundles = s.bundlesOf(feed).map((b) => b.id ?? "");
  const change = { line: "@@||cdn.portal.example^", matches: "name_and_subdomains", rule_type: "dns", value: "cdn.portal.example" };
  const row = s.run(feed, {
    kind: "replay", at, status, total: s.totals(s.def(feed) ?? {}),
    more: {
      gate: held ? "parser_scope" : "source_unreadable", gate_kind: held ? "gate" : "failure", replayed_at: iso(at), added: { dns: 1, ip: 0, browser: 0 }, removed: { dns: 2, ip: 0, browser: 0 },
      error: held ? "Picket reads this feed's lines differently since it was last applied, and 1 of the changes would let more through" : "the stored file is damaged: its content doesn't match its hash",
    },
  });
  if (held) row.parse = { ...row.parse, replay: { added: [change], removed: [{ ...change, line: "||cdn.portal.example^" }], widened: 1, widened_samples: [change], scope: { allows: [], blocks: ["dns"], excludes: [], bundles } } };
  return row;
};

/** One feed in each of the rare states. They are manual feeds or feeds of the basic sample. */
function rareFeeds(s: ListsState) {
  const at = before(s, 3 * HOUR);
  const held = replayOf(s, fullFeed(8), "held", at);
  s.feed(fullFeed(8)).runs.unshift(held);
  s.feed(fullFeed(8)).parser = { state: "held", settings: false, replay: held };
  const refused = replayOf(s, fullFeed(9), "rejected", at);
  s.feed(fullFeed(9)).runs.unshift(refused);
  s.feed(fullFeed(9)).parser = { state: "rejected", settings: true, replay: refused };
  s.feed(fullFeed(10)).parser = { state: "running", settings: true, replay: null };
  s.feed("alphamountain").parser = { state: "current", settings: false, replay: null, unreprocessed: { count: { dns: 18, ip: 0, browser: 0 }, never_expire: false, samples: ["old-1.threat.example", "old-2.threat.example"] } };
  s.feed(fullFeed(11)).retryAt = s.core.startedAt + 12 * MINUTE;
  s.feed(fullFeed(12)).busy = true;
  s.feed(fullFeed(13)).includes = ["extra/ads.txt", "extra/tracking.txt"];
  manualFeed(s, { id: fullFeed(14), name: `Supplementary list ${pad(14)}${long(14)}` }, text(["! Rules for browsers only", "shop.example##.banner", "||images.example^$image", "news.example#@#.advert"]), before(s, 14 * HOUR));
  s.feed("emerging-threats-rules-dshield").fault = { since: before(s, 26 * HOUR), error: "the archive has no file rules/dshield.rules" };
  s.feed("emerging-threats-rules-compromised").pausedUntil = s.core.startedAt + 40 * MINUTE;
  // A long history with every kind of run.
  const light = s.feed(FEED.light);
  downloads(s, FEED.light, many(45, (n) => n * 19 * HOUR));
  const kinds: [Schemas["RunKind"], Partial<Schemas["RunRow"]>][] = [
    ["reingest", { policy_dropped: { redirects: 12, client_rules: 4 } }], ["import", {}], ["expire", {}],
    ["rebuild", {}], ["download", { parse: { lines: 92_480, rule_lines: 92_430, kept: 92_418, errors: 12, error_samples: [{ line_no: 88, reason: "Unreadable", text: "||example..org^" }], warnings: { BareIp: 3 }, warning_samples: [{ line_no: 412, reason: "BareIp", text: "192.0.2.77" }], bare_names: { names: 4, samples: ["bare.example"], suffixes: 1, suffix_samples: ["test"] }, notices: { Punycode: 2 } } }],
  ];
  for (const [i, [kind, more]] of kinds.entries()) {
    const row = light.runs[i + 1];
    if (row) Object.assign(row, { kind }, more);
  }
  const rebuilt = light.runs.find((r) => r.kind === "rebuild");
  if (rebuilt) rebuilt.parse = { ...rebuilt.parse, rebuild: { why: "its stored entries were damaged", entries_read: 92_400, entries_before: 92_418, records_read: 92_430, records_expected: 92_430, downloads: 1, downloads_skipped: 0 } };
}

const region = (n: number): ListedFile => ({ file: `examples/region-${pad(n)}.txt`, holds: "adblock" });

function providers(s: ListsState) {
  const since = before(s, 35 * DAY);
  const files: ListedFile[] = [
    ...many(112, region), { file: "examples/community.rules", holds: "suricata" }, { file: "examples/domains.txt", holds: "ambiguous" }, { file: "examples/broken.txt", holds: "error" },
    { file: "examples/warninglist.json", holds: "misp-warninglist" }, { file: "README.md", holds: null },
  ];
  const made = provider(s, {
    id: COMMUNITY, name: `Community lists${LONG}`, module: "github", config: { owner: "community", repo: "lists", branch: "main" },
    files: [{ match: "examples/region-*.txt", feed: { format: "adblock", category: "privacy" } }],
  }, since, {}, { files, outages: many(6, (n) => ({ from: before(s, n * 9 * HOUR), to: before(s, n * 9 * HOUR - 70 * MINUTE), error: "git ls-refs answered HTTP 502" })) });
  for (const [i, id] of made.entries()) {
    downloads(s, id, [(20 + i) * HOUR, (70 + i) * HOUR, 34 * DAY]);
    const state = s.feed(id);
    if (i < 70) state.kept = true;
    else if (i % 9 === 0) state.reopened = true;
  }
  provider(s, { id: ARCHIVE, name: "Archive of lists", module: "http", config: { url: "https://archive.example/lists.tar.gz" }, files: [{ match: "response", feed: { format: "adblock", category: "mixed" } }] }, since, {}, {
    failing: { since: before(s, 30 * HOUR), error: "the archive is larger than 268435456 bytes", refusal: "compressed_too_large" },
  });
  provider(s, { id: MIRROR, name: "Mirrored lists", module: "gitlab", config: { project: "example/lists", folder: "lists" }, files: [{ match: "lists/ads.txt", feed: { format: "adblock" } }] }, since, {}, {
    whole: false, incomplete: true, pausedUntil: s.core.startedAt + 25 * MINUTE,
    backup: { module: "github", location: "github.com/example/lists", since: iso(before(s, 7 * HOUR)), first_tried: iso(before(s, 20 * MINUTE)), first_error: "GitLab answered HTTP 429" },
  });
  provider(s, { id: SWITCHED_OFF, name: "Team list", module: PLUGIN.team, config: { url: "https://team.example/list" }, files: [{ match: "domains.txt", feed: { format: "plain" } }] }, since, {}, { stoppedAt: before(s, 12 * DAY) });
  provider(s, { id: RETIRED, name: "Retired lists", module: "github", enabled: false, config: { owner: "retired", repo: "lists" }, files: [{ match: "lists/tracking.txt", feed: { format: "adblock" } }] }, since, {}, { stoppedAt: before(s, 20 * DAY) });
  for (const id of [ARCHIVE, `${MIRROR}-lists-ads`, `${RETIRED}-lists-tracking`]) downloads(s, id, [45 * HOUR, 30 * DAY]);
}

function bundles(s: ListsState) {
  const { config } = s.core;
  for (const n of many(BUNDLES, (i) => i)) {
    const members = many(1 + (n % 9), (i) => fullFeed(((n * 3 + i - 1) % FEEDS) + 1));
    const id = fullBundle(n);
    const feeds = [...new Set(n === 1 ? [fullFeed(2), fullFeed(3), ...members] : members)];
    config.bundles.save({ id, name: `Branch blocklist ${pad(n)}${long(n)}`, purpose: "block", feeds: feeds.map((feed) => ({ feed, ...(n % 13 === 0 ? { tier: "cold" as const } : {}), ...(n % 17 === 0 ? { rule_types: ["dns" as const] } : {}) })) });
  }
  addToBundle(s, BUNDLE.block, many(120, (n) => fullFeed(n + 100)));
  // A list of rules by hand for the sensor, and a second list of names that no list should block.
  config.bundles.save({ id: uuid("bundle:full:reference"), name: `Popular names${LONG}`, purpose: "reference", feeds: [{ feed: fullFeed(20) }] });
  config.bundles.save({ id: uuid("bundle:full:allow"), name: "Branch allowlist", purpose: "allow", feeds: [{ feed: fullFeed(21) }] });
}

function builds(s: ListsState) {
  versions(s, BUNDLE.block, many(45, (n) => (n === 1 ? 9 * MINUTE : n * 13 * HOUR)));
  versions(s, BUNDLE.reference, [50 * HOUR]);
  for (const id of s.core.config.bundles.ids()) if (!s.builds.has(id) && id !== BUNDLE.ignore) versions(s, id, [40 * HOUR, 20 * DAY]);
  const edit = (n: number, change: Partial<ReturnType<typeof build>>) => {
    const b = s.builds.get(fullBundle(n));
    if (b) Object.assign(b, change);
  };
  const at = before(s, 48 * MINUTE);
  edit(3, { failed: { at, error: "no space left on device" }, attempt: 9 });
  edit(4, { failed: { at, error: "feed entries could not be read: database disk image is malformed" }, head: null, versions: [], builtAt: null, attempt: 2 });
  s.builds.delete(fullBundle(5));
  edit(6, { patterns: { budget_mib: 224, dropped: 0, used_percent: 91.4, recommended_mib: 288 } });
  edit(7, { patterns: { budget_mib: 224, dropped: 1_204, used_percent: 100, recommended_mib: 512 } });
  edit(8, { runs: { ...s.builds.get(fullBundle(8))?.runs, [s.core.config.bundles.get(fullBundle(8))?.feeds?.[0]?.feed ?? ""]: 1 } });
  edit(9, { earlierParser: [s.core.config.bundles.get(fullBundle(9))?.feeds?.[0]?.feed ?? ""] });
  const tried = (status: string, more: Partial<Schemas["DryRun"]>): Schemas["DryRun"] => ({ status, started_at: iso(at - 4 * MINUTE), finished_at: iso(at), definition_hash: uuid("dry-run").replaceAll("-", ""), proposed: { feeds: [] }, window_from: iso(at - 3 * DAY), window_to: iso(at), ...more });
  edit(13, { dryRun: tried("done", { blocks: 4_000, cold_blocks: 120 }) });
  edit(26, { dryRun: tried("failed", { error: "the query log of the window is gone" }) });
  edit(39, { dryRun: tried("running", { finished_at: null }) });
  s.tooLarge.add(`${BUNDLE.reference} ${fullBundle(2)}`);
}

export function fullLists(s: ListsState) {
  manualFeeds(s);
  providers(s);
  bundles(s);
  rareFeeds(s);
  builds(s);
  s.changes += 1;
}

