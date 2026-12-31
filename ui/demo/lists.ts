import { MISP_EVENTS, PARTNER_THREATS } from "./ids";
// The demo's stand-in for what the Lists pages read and write beyond bundles: six
// feed providers covering all bundled download modules (GitLab, GitHub, HTTP, Emerging
// Threats Open, alphaMountain, and MISP) with their checks and file listing, new feeds waiting for a review,
// a held update with its history, and the changes to a feed (saved, turned off or deleted),
// answered the way core answers them.
import { feedIntentView, feedView, providerIntentView } from "../src/test/feed-core";
import type { Alert, FeedDef, FeedProviderDef } from "../src/api/types";
import { queueStatus } from "./connections";
import { initInvestigate, type Rule } from "./investigate";
import type { FeedStatus, MatchKindCounts, RunRow, TypeCounts } from "../src/api/schema";
import { baseProviderTotals, capturedStatus, feedTotals, HELD_CHANGE, HELD_ENTRIES, HELD_REASON, LISTED, latestProviderAccepted, nextProviderRunId, hex, iso, pageByKey, startBuild, type DemoRequest, type DemoState } from "./seed";

interface Answer {
  status: number;
  body: unknown;
}

const ok = (body: unknown): Answer => ({ status: 200, body });
const page = <T>(items: T[]) => ({ items, next_cursor: null });
const notFound = (what: string): Answer => ({ status: 404, body: { error: { code: "not_found", message: `no such ${what}` } } });
const MIN = 60_000;
const HOUR = 60 * MIN;

interface Lists {
  providers: FeedProviderDef[];
  /** Every file each provider's source holds. */
  listing: Record<string, string[]>;
  /**
   * What a save stored, by feed: a value set here equal to what is inherited stays set here,
   * beside the definition it runs with.
   */
  intents: Record<string, Record<string, unknown>>;
}

const state = new WeakMap<DemoState, Lists>();

const ET_OPEN_LISTING = [
  "rules/emerging-malware.rules",
  "rules/emerging-exploit_kit.rules",
  "rules/emerging-phishing.rules",
  "rules/emerging-mobile_malware.rules",
  "rules/emerging-coinminer.rules",
  "rules/emerging-current_events.rules",
  "rules/botcc.rules",
  "rules/compromised.rules",
  "rules/compromised-ips.txt",
  "rules/drop.rules",
  "rules/dshield.rules",
  "rules/threatview_CS_c2.rules",
  "rules/ciarmy.rules",
  "rules/emerging-info.rules",
  "rules/emerging-dyn_dns.rules",
  "rules/emerging-file_sharing.rules",
  "rules/emerging-remote_access.rules",
  "rules/emerging-ta_abused_services.rules",
  "rules/emerging-hunting.rules",
  "rules/emerging-scan.rules",
  "rules/tor.rules",
  "rules/emerging-web_client.rules",
  "rules/emerging-user_agents.rules",
  "rules/emerging-attack_response.rules",
  "rules/emerging-chat.rules",
  "rules/emerging-exploit.rules",
  "rules/emerging-web_specific_apps.rules",
  "rules/emerging-dns.rules",
  "rules/emerging-adware_pup.rules",
  "rules/emerging-worm.rules",
  "rules/emerging-p2p.rules",
];

const MISP_LISTING = [
  "Phishing campaign 2026-12",
  "Ransomware C2 infrastructure",
  "Credential harvesting domains",
];

function listsOf(s: DemoState): Lists {
  let l = state.get(s);
  if (l) return l;
  const template = (s.fixtures["/feed-providers/hagezi"] ?? {}) as FeedProviderDef;
  const mine = s.feeds.filter((f) => f.provider === "hagezi");
  l = {
    providers: [
      { ...template, id: "hagezi", name: "HaGeZi", module: "gitlab", preset: { id: "hagezi" }, enabled: true, config: { base_url: "https://gitlab.com", project: "hagezi/mirror", folder: "dns-blocklists" }, files: [{ match: "adblock/*.txt", feed: { format: "adblock" } }], exclude: ["adblock/legacy-*.txt", "adblock/doh.txt", "adblock/gambling.txt"] },
      { ...template, id: "oisd-big", name: "OISD big", module: "github", preset: { id: "oisd-big" }, enabled: true, config: { owner: "sjhgvr", repo: "oisd", branch: "main" }, files: [{ match: "abp_big.txt", feed: { format: "adblock" } }], exclude: [], trigger: { kind: "cron", cron: "17 */6 * * *", min_interval: "2m" } } as FeedProviderDef,
      { ...template, id: PARTNER_THREATS, name: "Partner threat list", module: "http", enabled: true, config: { url: "https://lists.partner.example/threats.txt" }, files: [{ match: "response", feed: { category: "security", format: "adblock" } }], exclude: [], trigger: { kind: "sqs", queue: "lists", match: [{ path: "$.list", is: '== "threats"' }], min_interval: "2m", backstop: "1h" } } as FeedProviderDef,
      {
        ...template,
        id: "emerging-threats",
        name: "Emerging Threats Open",
        module: "emerging_threats",
        preset: { id: "emerging-threats-open" },
        enabled: true,
        config: { suricata_version: "8.0.7" },
        files: [
          { match: "rules/emerging-malware.rules", feed: { category: "security", format: "suricata" } },
          { match: "rules/emerging-exploit_kit.rules", feed: { category: "security", format: "suricata" } },
          { match: "rules/emerging-phishing.rules", feed: { category: "security", format: "suricata" } },
          { match: "rules/emerging-mobile_malware.rules", feed: { category: "security", format: "suricata" } },
          { match: "rules/emerging-coinminer.rules", feed: { category: "security", format: "suricata" } },
          { match: "rules/emerging-current_events.rules", feed: { category: "security", format: "suricata" } },
          { match: "rules/botcc.rules", feed: { category: "security", format: "suricata" } },
          { match: "rules/compromised.rules", feed: { category: "security", format: "suricata" } },
          { match: "rules/compromised-ips.txt", feed: { category: "security", format: "plain" } },
          { match: "rules/drop.rules", feed: { category: "security", format: "suricata" } },
          { match: "rules/dshield.rules", feed: { category: "security", format: "suricata" } },
          { match: "rules/threatview_CS_c2.rules", feed: { category: "security", format: "suricata" } },
        ],
        exclude: [],
        trigger: { kind: "dynamic", min_interval: "1h" },
      } as FeedProviderDef,
      {
        ...template,
        id: "alphamountain",
        name: "alphaMountain community threat 1000",
        module: "alphamountain_threat_1000",
        preset: { id: "alphamountain-threat-1000" },
        enabled: true,
        config: { min_risk_score: 7.0 },
        files: [
          {
            match: "community-threat-1000",
            feed: {
              category: "security",
              format: "plain",
              modes: {
                browser: { mode: "drop" },
                dns: { expire_after: "7d", mode: "aggregate" },
                ip: { mode: "drop" },
              },
            },
          },
        ],
        exclude: [],
        trigger: { kind: "dynamic", min_interval: "2m" },
      } as FeedProviderDef,
      {
        ...template,
        id: MISP_EVENTS,
        name: "MISP threat events",
        module: "misp",
        enabled: true,
        config: { url: "https://misp.example.org", to_ids_only: true, published_only: true },
        files: [{ match: "Phishing campaign *", feed: { category: "security", format: "plain" } }],
        exclude: [],
        trigger: { kind: "dynamic", min_interval: "2m" },
      } as FeedProviderDef,
    ],
    listing: {
      hagezi: [
        "README.md",
        "LICENSE",
        ...mine.map((f) => f.file ?? ""),
        "adblock/doh.txt",
        "adblock/gambling.txt",
        "adblock/legacy-2023.txt",
        "adblock/native.apple.txt",
        "adblock/native.winoffice.txt",
        ...["doh", "gambling", "light", "pro", "tif", "ultimate"].map((n) => `hosts/${n}.txt`),
        ...["light", "pro", "tif"].map((n) => `wildcard/${n}-onlydomains.txt`),
        "docs/sources/overview.md",
      ],
      "emerging-threats": ET_OPEN_LISTING,
      [MISP_EVENTS]: MISP_LISTING,
      "oisd-big": ["abp_big.txt"],
    },
    intents: {},
  };
  state.set(s, l);
  return l;
}

/** The longest pattern core matches (crates/picket-provider-sdk/src/download/glob.rs `MAX_PATTERN`). */
const MAX_PATTERN = 512;

/** A pattern segment: `**`, or its characters with null for each `*`. */
type GlobSeg = "**" | (string | null)[];

/** A pattern's segments, with `\*` and `\\` read as literals (any other `\` is itself). */
function globSegs(pattern: string): GlobSeg[] {
  let cur: (string | null)[] = [];
  const segs = [cur];
  for (let i = 0; i < pattern.length; i++) {
    const c = pattern.charAt(i);
    if (c === "\\" && (pattern[i + 1] === "*" || pattern[i + 1] === "\\")) cur.push(pattern.charAt(++i));
    else if (c === "/") {
      cur = [];
      segs.push(cur);
    } else cur.push(c === "*" ? null : c);
  }
  return segs.map((t) => (t.length === 2 && t[0] === null && t[1] === null ? "**" : t));
}

/** One path segment against a pattern segment, `*` any run: one backtrack point, so never exponential. */
function globSeg(p: (string | null)[], s: string): boolean {
  let pi = 0;
  let si = 0;
  let star = -1;
  let mark = 0;
  while (si < s.length) {
    // Past the pattern's end `p[pi]` is undefined: neither a character nor a `*`.
    if (p[pi] === s[si]) {
      pi++;
      si++;
    } else if (p[pi] === null) {
      star = pi++;
      mark = si;
    } else if (star >= 0) {
      pi = star + 1;
      si = ++mark;
    } else return false;
  }
  while (p[pi] === null) pi++;
  return pi === p.length;
}

/**
 * Whether a pattern of `files` or `exclude` matches the path, as core matches it
 * (crates/picket-provider-sdk/src/download/glob.rs): `*` within a segment, `**` as a whole segment
 * across any number of them. One row of states per pattern segment, so a pattern takes at most
 * path segments × pattern segments steps.
 */
export function globMatches(pattern: string, path: string): boolean {
  if (new TextEncoder().encode(pattern).length > MAX_PATTERN) return false;
  if (!pattern.includes("*")) return pattern === path;
  const s = path.split("/");
  // `next[j]`: the pattern segments after this one match the path segments from `j` on.
  let next = s.map(() => false).concat(true);
  let cur = next.map(() => false);
  for (const seg of globSegs(pattern).reverse()) {
    for (let j = s.length; j >= 0; j--) cur[j] = seg === "**" ? !!(next[j] || (j < s.length && cur[j + 1])) : !!next[j + 1] && globSeg(seg, s[j] ?? "");
    [next, cur] = [cur, next];
  }
  return !!next[0];
}

const compareCodeUnits = (a: string, b: string): number => Number(a > b) - Number(a < b);

/** Exclude only the deleted file, even when its name contains a literal star. */
export function excludeFile(exclude: string[] | undefined, file: string): string[] {
  const pattern = file.includes("*") ? file.replace(/[\\*]/g, String.raw`\$&`) : file;
  return [...new Set([...(exclude ?? []), pattern])];
}

/** Whether the provider's `files` select the file and no `exclude` entry takes it out. */
function selects(p: FeedProviderDef, file: string): boolean {
  const any = (patterns: string[]) => patterns.some((x) => globMatches(x, file));
  return any((p.files ?? []).map((f) => f.match ?? "")) && !any(p.exclude ?? []);
}

const inBundle = (s: DemoState, feed: string) => s.bundles.some((b) => (b.def.feeds ?? []).some((f) => f.feed === feed));
const pending = (s: DemoState) => s.feeds.filter((f) => f.provider && f.enabled !== false && !inBundle(s, f.id ?? ""));

/** Core resolves a new feed's alert once the feed is in a bundle, off or gone (feeds/select.rs `resolve_reviewed`). */
export function resolveReviewed(s: DemoState) {
  const waiting = new Set(pending(s).map((f) => f.id));
  s.alerts = s.alerts.map((a) => (a.kind === "feed_added" && a.feed && a.state === "open" && !waiting.has(a.feed) ? ({ ...a, state: "resolved" } as Alert) : a));
}

/**
 * Forgets what was decided on deleted feeds' updates, and takes the feeds out of the bundles that
 * use them: each is built again without them, and core names the edges the new configuration
 * once those builds are published. True when it started a build.
 */
function dropFeeds(s: DemoState, ids: Set<string | undefined>, now: number): boolean {
  for (const id of ids) Reflect.deleteProperty(s.ended, id ?? "");
  const using = s.bundles.filter((b) => (b.def.feeds ?? []).some((x) => ids.has(x.feed)));
  for (const b of using) {
    b.def = { ...b.def, feeds: (b.def.feeds ?? []).filter((x) => !ids.has(x.feed)) };
    startBuild(s, b, now, true);
  }
  return using.length > 0;
}

/** The provider's source generation: the demo's never change. */
const SOURCE_VERSION = "1";

/** The provider's checks: about one every 35 minutes for three days, two of them failed. */
function checks(now: number) {
  return Array.from({ length: 120 }, (_, i) => {
    const failed = i === 7 || i === 8;
    return { id: 500 - i, t: iso(now - 22 * MIN - i * 35 * MIN), cause: i === 3 ? "check_now" : "trigger", ok: !failed, duration_ms: failed ? 30_000 : 380 + ((i * 37) % 240), error: failed ? "gitlab: 503 Service Unavailable" : null };
  });
}

/** One provider's checks: only HaGeZi's failed, and the others began later. */
const checksOf = (provider: string | null | undefined, now: number) => (provider === "hagezi" ? checks(now) : checks(now).slice(0, 12).map((c) => ({ ...c, ok: true, error: null, duration_ms: 610 })));

/** A provider feed's own checks, one per check of its provider (`checks`): five found the file changed this week. */
function feedChecks(provider: string | null | undefined, now: number) {
  return checksOf(provider, now).map((c, i) => {
    const changed = c.ok && i % 25 === 4;
    return { id: c.id, t: c.t, ok: c.ok, changed: c.ok ? changed : null, method: changed ? "full" : "probe", bytes: changed ? 4_210_000 : 0, duration_ms: c.duration_ms, error: c.error };
  });
}

/** What the last day's blocks say of a feed: its entries decided them (`feed_hits`). */
function hits(s: DemoState, feed: string, now: number) {
  return { decisive: feedBlocks(s, feed).filter((r) => Date.parse(r.ts) >= now - 24 * HOUR).length, also_matched: 0 };
}

/** The blocks in the query log that a feed's entry decided. */
export const feedBlocks = (s: DemoState, feed: string) => s.logs.filter((r) => r.decision === "block" && LISTED[r.qname]?.feed === feed);

/** core's listing: a folder's folders and files (`delimiter=/`), or a search of every path. */
function listing(s: DemoState, l: Lists, p: FeedProviderDef, q: URLSearchParams) {
  const files = [...(l.listing[p.id ?? ""] ?? [])].sort(compareCodeUnits);
  const feedOf = (file: string) => s.feeds.find((f) => f.provider === p.id && f.file === file)?.id ?? null;
  const row = (file: string) => {
    const excludedBy = (p.exclude ?? []).filter((pat) => globMatches(pat, file));
    return { file, selected: selects(p, file), excluded: excludedBy.length > 0, excluded_by: excludedBy, feed: feedOf(file), detect_candidates: [], previews: [] };
  };
  const summary = files.length ? { files: files.length, whole: true } : null;
  const needle = q.get("q")?.toLowerCase();
  if (needle) {
    const found = files.filter((f) => f.toLowerCase().includes(needle));
    return { prefixes: [], items: found.map(row), next_cursor: null, listing: summary, source_version: SOURCE_VERSION, total: found.length };
  }
  const prefix = q.get("prefix") ?? "";
  const prefixes = new Map<string, { prefix: string; files: number; feeds: number }>();
  const items = [];
  for (const f of files) {
    if (!f.startsWith(prefix)) continue;
    const slash = f.indexOf("/", prefix.length);
    if (slash < 0) {
      items.push(row(f));
      continue;
    }
    const key = f.slice(0, slash + 1);
    const at = prefixes.get(key) ?? { prefix: key, files: 0, feeds: 0 };
    at.files += 1;
    at.feeds += feedOf(f) ? 1 : 0;
    prefixes.set(key, at);
  }
  return { prefixes: [...prefixes.values()], items, next_cursor: null, listing: summary, source_version: SOURCE_VERSION, total: prefixes.size + items.length };
}

/** A seeded feed's status and updates: HaGeZi Pro has an update held by the change limit, until an admin accepts or discards it. */
export function feedStatus(s: DemoState, f: FeedDef, now: number) {
  const template = (s.fixtures["/feeds/manual-block/status"] ?? {}) as Record<string, unknown> & { latest_run?: Record<string, unknown> };
  const held = f.id === "hagezi-adblock-pro";
  const baseTotal = baseProviderTotals(s, f);
  const total = { browser: baseTotal.browser ?? 0, dns: baseTotal.dns ?? 0, ip: baseTotal.ip ?? 0 };
  const day = checksOf(f.provider, now).filter((c) => Date.parse(c.t) >= now - 24 * HOUR);
  const parse = (kept: number) => ({ ...((template.latest_run?.parse ?? {}) as object), lines: kept + 212, rule_lines: kept, kept, errors: 0, entries: { browser: 0, dns: kept, ip: 0 } });
  const applied = { ...template.latest_run, parse: parse(total.dns), id: 11, feed_id: f.id, status: "accepted", gate: null, error: null, source_run: null, total, added: { browser: 0, dns: 310, ip: 0 }, removed: { browser: 0, dns: 120, ip: 0 }, downloaded_at: iso(now - 26 * HOUR), confirmed_at: iso(now - 3 * HOUR), updated_at: iso(now - 26 * HOUR) };
  const { added, removed } = HELD_CHANGE;
  const heldRun = { ...applied, parse: parse(HELD_ENTRIES), id: 12, status: "held", gate: "change_ratio", error: HELD_REASON, added: { browser: 0, dns: added, ip: 0 }, removed: { browser: 0, dns: removed, ip: 0 }, total: { browser: 0, dns: HELD_ENTRIES, ip: 0 }, downloaded_at: iso(now - 2 * HOUR), confirmed_at: null, updated_at: iso(now - 2 * HOUR) };
  const ended = s.ended[f.id ?? ""];
  const resolution = ended ? { how: ended.how, by: "admin", run: ended.run, at: iso(ended.at) } : null;
  const accepted = ended?.how === "accepted" ? [{ ...heldRun, id: ended.run, status: "accepted", gate: null, error: null, source_run: 12, resolution, confirmed_at: iso(ended.at), updated_at: iso(ended.at) }] : [];
  const imports = s.providerRuns.get(f.id ?? "") ?? [];
  const runs = [...imports, ...(held ? [...accepted, { ...heldRun, resolution }, applied] : [applied])].sort((a, b) => (b.id as number) - (a.id as number));
  const current = latestProviderAccepted(s, f);
  const currentTotals = { browser: current.total.browser ?? 0, dns: current.total.dns ?? 0, ip: current.total.ip ?? 0 };
  const inUseRow = runs.find((r) => r.id === current.run) ?? applied;
  const pending =
    held && !ended
      ? {
          run: 12,
          status: "held",
          gate: "change_ratio",
          reason: heldRun.error,
          since: heldRun.downloaded_at,
          downloaded_at: heldRun.downloaded_at,
          blob: hex("hagezi-pro-12"),
          changes: [{ rule_type: "dns", ...HELD_CHANGE }],
          in_use: { run: current.run, at: (inUseRow as { confirmed_at?: string | null }).confirmed_at ?? applied.confirmed_at, total: currentTotals },
          next: { kind: "judged_again", ways: ["same_content", "close_download"], earliest: iso(now - HOUR), explanation: "Judged again once a check finds the same content at the source after the earliest time, or a newer download differs from it by no more than the change limit; only the change limit is skipped, so the other gates can still reject it" },
          actions: ["accept", "discard", "check_now"],
          accept: null,
          regate_queued: false,
          last_judged: null,
          parse: heldRun.parse,
        }
      : null;
  const lastChange = current.at === undefined ? iso(now - 26 * HOUR) : iso(current.at);
  return {
    status: { ...template, feed: f.id, name: f.name, provider: f.provider, file: f.file, manual: !f.provider, enabled: f.enabled !== false, version: null, original_signatures: 0, applicable: applicableTo(f), active_by_kind: matchKinds(f, initInvestigate(s).rules.filter((r) => r.feed === f.id), currentTotals), nothing_for_dns: false, includes: { files: 0, names: [] }, pending_update: pending, latest_run: runs[0], totals: currentTotals, last_change: lastChange, last_download: iso(now - (held ? 2 : 26) * HOUR), last_check: iso(now - 22 * MIN), last_ok: iso(now - 22 * MIN), next_check: iso(now + 13 * MIN), checks_24h: day.length, failures_24h: day.filter((c) => !c.ok).length, changes_7d: 5, hits_24h: hits(s, f.id ?? "", now), k: 2, pattern: "daily, most often around 04:00 UTC; about 5 changes a week", next_ask: iso(now + 13 * MIN), delay: { median_s: 540, p90_s: 1_320, sample: { exact: 5, interval_only: 0 }, window_s: 604_800 } },
    runs,
  };
}

/** The settings Core exposes for the saved format and modes (config/applies.rs). */
function applicableTo(f: FeedDef): FeedStatus["applicable"] {
  const format = f.format ?? "adblock";
  const adblock = format === "adblock";
  const yes = { applies: true, reason: null };
  const no = (what: string) => ({ applies: false, reason: `A ${format} list holds no ${what}` });
  const dns = f.modes?.dns?.mode === "drop" ? { applies: false, reason: "The feed drops its DNS rules" } : yes;
  const browser = (f.modes?.browser?.mode ?? "drop") === "drop" ? { applies: false, reason: "The feed drops its browser rules" } : yes;
  return {
    "modes.dns": yes,
    "modes.ip": format === "hosts" ? no("IP rules") : yes,
    "modes.browser": adblock ? yes : no("browser rules"),
    "modes.suricata": format === "suricata" ? yes : no("Suricata signatures"),
    "rule_policy.redirects": adblock || format === "hosts" ? dns : no("redirects"),
    "rule_policy.client_rules": adblock ? dns : no("client rules"),
    "rule_policy.browser_changes": adblock ? browser : no("browser rules"),
    "format_options.domains_as": adblock || format === "plain" || format === "hosts" ? yes : { applies: false, reason: `Each rule of a ${format} list says which names it matches` },
    "format_options.bare_ips": adblock || format === "plain" ? yes : { applies: false, reason: `A ${format} list reads its addresses as its rules say` },
    "format_options.literal_punycode": adblock || format === "plain" || format === "hosts" ? yes : { applies: false, reason: `A ${format} list skips names that are not valid` },
    "format_options.all_as_dns": adblock ? dns : no("$all rules"),
    "format_options.strict_hostnames": yes,
  };
}

function dnsKind(f: FeedDef, rule: Rule): keyof MatchKindCounts {
  if (rule.does === "allow") return "dns_exception";
  if (rule.does === "rewrite") return "dns_rewrite";
  if (rule.recordKind === "regex") return "dns_regex";
  if (rule.recordKind === "substring") return /[*^|]|^\//.test(rule.text) ? "dns_regex" : "dns_pattern";
  if (f.format === "plain") return f.format_options?.domains_as === "subdomains" ? "dns_subdomains" : "dns_exact";
  return rule.text.startsWith("||") || rule.mispType === "hostname" || f.format === "suricata" ? "dns_subdomains" : "dns_exact";
}

function matchKinds(f: FeedDef, rules: Rule[], totals: TypeCounts): MatchKindCounts {
  // The offline importer accepts IP indicators and cosmetic browser rules.
  const counts = {
    dns_exact: 0, dns_subdomains: 0, dns_pattern: 0, dns_regex: 0, dns_rewrite: 0, dns_exception: 0,
    ip_literal: 0, ip_range: totals.ip ?? 0, browser_network: 0, browser_cosmetic: totals.browser ?? 0, browser_other: 0,
  };
  // Some captured adblock lists have only sample rules for Explain. Count edits first
  // and use the captured total for the remaining domain blocks.
  let remaining = totals.dns ?? 0;
  for (let i = rules.length - 1; i >= 0 && remaining > 0; i--) {
    const rule = rules[i]!;
    if (rule.recordKind === "ip" || rule.recordKind === "browser" || rule.recordKind === "source") continue;
    counts[dnsKind(f, rule)]++;
    remaining--;
  }
  counts.dns_subdomains += remaining;
  return counts;
}

function manualFeed(s: DemoState, f: FeedDef, now: number) {
  const id = f.id ?? "";
  const saved = capturedStatus(s, id);
  const history = s.fixtures[`/feeds/${id}/runs`] as { items: RunRow[] } | undefined;
  const edits = s.manualRuns.get(id) ?? [];
  const runs = [...edits, ...(history?.items ?? (saved?.latest_run ? [saved.latest_run] : []))];
  const latest = runs[0];
  const changed = edits[0]?.confirmed_at ?? saved?.last_change ?? null;
  const totals = feedTotals(s, f);
  const rules = initInvestigate(s).rules.filter((r) => r.feed === id);
  const status: FeedStatus = {
    ...saved, feed: id, name: f.name ?? id, manual: true, enabled: f.enabled !== false,
    // Manual saves finish synchronously and never contribute provider checks or delays.
    busy: false, failures: 0, checks_24h: 0, failures_24h: 0, changes_7d: 0,
    delay: { median_s: null, p90_s: null, sample: { exact: 0, interval_only: 0 }, window_s: 604_800 },
    applicable: applicableTo(f), active_by_kind: matchKinds(f, rules, totals),
    original_signatures: f.format === "suricata" ? rules.length : saved?.original_signatures ?? 0,
    nothing_for_dns: false,
    includes: { files: 0, names: [] },
    latest_run: latest ?? null, version: latest?.version ?? null, last_change: changed,
    saved_at: edits[0]?.updated_at ?? saved?.saved_at ?? null,
    last_download: edits[0]?.downloaded_at ?? saved?.last_download ?? null,
    since_last_change_s: changed ? Math.max(0, Math.floor((now - Date.parse(changed)) / 1000)) : null,
    totals, hits_24h: hits(s, id, now),
  };
  return { status, runs };
}

function listsGetSingleProvider(s: DemoState, l: Lists, req: DemoRequest): Answer | null {
  const { seg, q, now } = req;
  const provider = l.providers.find((p) => p.id === seg[1]);
  if (!provider) return notFound("feed provider");
  if (seg[2] === "checks") return ok(page(checksOf(provider.id, now)));
  if (seg[2] === "listing") return ok(listing(s, l, provider, q));
  return null;
}

function listsGetProvider(s: DemoState, l: Lists, req: DemoRequest): Answer | null {
  const { path, seg } = req;
  if (path === "/feed-providers") return ok(page(l.providers));
  if (seg[0] === "feed-providers" && seg.length >= 2) return listsGetSingleProvider(s, l, req);
  return null;
}

function listsGetFeedResolved(s: DemoState, l: Lists, id: string | undefined): Answer {
  const f = s.feeds.find((x) => x.id === id);
  if (!f) return notFound("feed");
  const intent = l.intents[f.id ?? ""];
  return ok(intent ? feedIntentView(intent) : feedView(f as Record<string, unknown>));
}

function listsGetFeedChecks(s: DemoState, { seg, q, now }: DemoRequest): Answer {
  const checked = s.feeds.find((f) => f.id === seg[1]);
  if (!checked) return notFound("feed");
  return ok(checked.provider ? pageByKey(feedChecks(checked.provider, now), q, (c) => String(c.id).padStart(6, "0")) : page([]));
}

function listsGetFeedRuns(s: DemoState, req: DemoRequest): Answer | null {
  const { seg, now } = req;
  const f = s.feeds.find((x) => x.id === seg[1]);
  if (!f) return null;
  const view = f.provider ? feedStatus(s, f, now) : manualFeed(s, f, now);
  if (seg[2] === "status") return ok(view.status);
  return ok(page<unknown>(view.runs));
}

function listsGetFeed(s: DemoState, l: Lists, req: DemoRequest): Answer | null {
  const { seg } = req;
  if (seg[0] !== "feeds" || seg.length !== 3) return null;
  if (seg[2] === "resolved") return listsGetFeedResolved(s, l, seg[1]);
  if (seg[2] === "checks") return listsGetFeedChecks(s, req);
  return seg[2] === "status" || seg[2] === "runs" ? listsGetFeedRuns(s, req) : null;
}

function listsGet(s: DemoState, l: Lists, req: DemoRequest): Answer | null {
  const { seg, now } = req;
  const provider = listsGetProvider(s, l, req);
  if (provider) return provider;
  if (seg[0] === "sqs-queues" && seg[2] === "status" && seg.length === 3) {
    const status = queueStatus(s, seg[1] ?? "", l.providers, now);
    return status ? ok(status) : notFound("SQS queue");
  }
  return listsGetFeed(s, l, req);
}

function listsPutFeed(s: DemoState, l: Lists, i: number, f: FeedDef, req: DemoRequest): Answer {
  // The body is the feed's intent (#70): what it runs with is resolved as core resolves it;
  // its provider and file are core's to keep.
  const intent = { ...(req.body as Record<string, unknown>), id: f.id, provider: f.provider ?? null, file: f.file ?? null, system: f.system ?? false };
  l.intents[f.id ?? ""] = intent;
  s.feeds[i] = feedIntentView(intent).effective as FeedDef;
  resolveReviewed(s);
  req.publish();
  return ok({ id: f.id, entity: s.feeds[i], warnings: [] });
}

function listsDeleteFeed(s: DemoState, l: Lists, i: number, f: FeedDef, req: DemoRequest): Answer {
  if (f.system) return { status: 403, body: { error: { code: "forbidden", message: `feed "${f.id}" is a system feed` } } };
  s.feeds.splice(i, 1);
  s.manualRuns.delete(f.id ?? "");
  s.providerRuns.delete(f.id ?? "");
  s.providerTotals.delete(f.id ?? "");
  // A feed created again with its id starts from its defaults, not from what this one set.
  Reflect.deleteProperty(l.intents, f.id ?? "");
  const built = dropFeeds(s, new Set([f.id]), req.now);
  const p = l.providers.find((x) => x.id === f.provider);
  if (p && f.file) p.exclude = excludeFile(p.exclude, f.file);
  resolveReviewed(s);
  if (!built) req.publish();
  return ok({ id: f.id, entity: null, warnings: [] });
}

function listsPutOrDeleteFeed(s: DemoState, l: Lists, req: DemoRequest): Answer {
  const i = s.feeds.findIndex((f) => f.id === req.seg[1]);
  const f = s.feeds[i];
  if (!f) return notFound("feed");
  return req.method === "PUT" ? listsPutFeed(s, l, i, f, req) : listsDeleteFeed(s, l, i, f, req);
}

function acceptHeldUpdate(s: DemoState, f: FeedDef, feedId: string, req: DemoRequest): Answer {
  const done = s.ended[feedId];
  if (done?.how === "discarded") return { status: 409, body: { error: { code: "conflict", message: "update 12 no longer waits" } } };
  const accepted = done ?? { how: "accepted" as const, at: req.now, run: nextProviderRunId(s, f) };
  if (!done) {
    s.ended[feedId] = accepted;
    // The bundles that use the feed are built again from the entries it has now.
    for (const b of s.bundles) if ((b.def.feeds ?? []).some((x) => x.feed === feedId)) startBuild(s, b, req.now);
  }
  req.publish();
  return ok({ run: 12, state: "accepted", accepted_as: accepted.run, gate: null, reason: null, resolution: { how: "accepted", by: "admin", run: accepted.run, at: iso(accepted.at) } });
}

function listsResolveHeldUpdate(s: DemoState, req: DemoRequest): Answer {
  const { seg, now, publish } = req;
  const f = s.feeds.find((x) => x.id === seg[1]);
  if (f?.id !== "hagezi-adblock-pro" || seg[3] !== "12") return notFound("update");
  if (seg[4] === "accept") return acceptHeldUpdate(s, f, f.id, req);
  const done = s.ended[f.id];
  if (done?.how === "accepted") return { status: 409, body: { error: { code: "conflict", message: "update 12 no longer waits" } } };
  s.ended[f.id] = done ?? { how: "discarded", at: now, run: 12 };
  publish();
  return ok(feedStatus(s, f, now).runs.find((r) => r.id === 12));
}

function listsWrite(s: DemoState, l: Lists, req: DemoRequest): Answer | null {
  const { method, seg } = req;
  if (seg[0] === "feeds" && seg.length === 2 && (method === "PUT" || method === "DELETE")) {
    return listsPutOrDeleteFeed(s, l, req);
  }
  // An admin ends the held update (API-NEEDS A-7): accept applies exactly the download reviewed.
  if (method === "POST" && seg[0] === "feeds" && seg[2] === "runs" && (seg[4] === "accept" || seg[4] === "discard")) {
    return listsResolveHeldUpdate(s, req);
  }
  return null;
}

export function lists(s: DemoState, req: DemoRequest): Answer | null {
  const { method, seg, body } = req;
  const l = listsOf(s);
  // A bundle save may have taken a new feed in: its alert is resolved by then.
  resolveReviewed(s);
  // A draft's view (#70): what a new provider of the module inherits.
  if (method === "POST" && seg[0] === "download-modules" && seg[2] === "resolve") return ok(providerIntentView({ ...((body ?? {}) as Record<string, unknown>), module: seg[1] }));
  if (method === "GET") return listsGet(s, l, req);
  return listsWrite(s, l, req);
}
