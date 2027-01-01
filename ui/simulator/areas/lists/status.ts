// A feed's status, as the lists of feeds and a feed's page show it.
import type { FeedDef } from "../../../src/api/types";
import { FEED_FORMATS, formatOptionKeys } from "../../../src/lib/feed-formats";
import type { Schemas } from "../../routes";
import { DAY, iso, MINUTE } from "../../time";
import { checksOf, nextCheck, type Check } from "./checks";
import { evaluate } from "./match";
import type { Format, RuleType, Totals } from "./rules";
import { keeps, type FeedState, type ListsState } from "./state";

const PRODUCES: Record<Format, RuleType[]> = {
  adblock: ["dns", "ip", "browser"], hosts: ["dns"], plain: ["dns", "ip"], suricata: ["dns", "ip"], "misp-warninglist": ["dns", "ip"],
};
const POLICIES: Partial<Record<Format, string[]>> = { adblock: ["redirects", "client_rules", "browser_changes"], hosts: ["redirects"] };

export const formats = (): Schemas["FormatInfo"][] => FEED_FORMATS.map((format) => ({
  format,
  produces: PRODUCES[format],
  policy_options: POLICIES[format] ?? [],
  options: [...formatOptionKeys(format), "strict_hostnames"],
  line_format: format !== "misp-warninglist",
  reference_only: format === "misp-warninglist",
  original_signatures: format === "suricata",
}));

const NAMES: Record<RuleType, string> = { dns: "DNS", ip: "IP", browser: "browser" };
const YES: Schemas["Applies"] = { applies: true, reason: null };
const no = (reason: string): Schemas["Applies"] => ({ applies: false, reason });

const OPTIONS = {
  domains_as: (format: string) => `Each rule of a ${format} list says which names it matches`,
  bare_ips: (format: string) => `A ${format} list reads its addresses as its rules say`,
  literal_punycode: (format: string) => `A ${format} list skips names that are not valid`,
  all_as_dns: (format: string) => `A ${format} list holds no $all, $document or $popup rules`,
  important_all_as_dns: (format: string) => `A ${format} list holds no $all, $document or $popup rules`,
};
const GOVERNED = [["redirects", "dns", "redirects"], ["client_rules", "dns", "client rules"], ["browser_changes", "browser", "browser rules"]] as const;
const dropped = (type: RuleType) => no(`The feed drops its ${NAMES[type]} rules`);

function optionApplies(def: FeedDef, format: Format, option: keyof typeof OPTIONS): Schemas["Applies"] {
  if (!formatOptionKeys(format).includes(option)) return no(OPTIONS[option](format));
  if (option === "literal_punycode" && def.format_options?.strict_hostnames) return no("Strict hostnames refuses names that are not valid");
  return option.endsWith("all_as_dns") && !keeps(def, "dns") ? dropped("dns") : YES;
}

function policyApplies(def: FeedDef, format: Format, [option, type, what]: (typeof GOVERNED)[number]): Schemas["Applies"] {
  if (!POLICIES[format]?.includes(option)) return no(`A ${format} list holds no ${what}`);
  return keeps(def, type) ? YES : dropped(type);
}

/** Which settings do something in this feed, and why the others don't. */
function applicable(def: FeedDef): Record<string, Schemas["Applies"]> {
  const format = def.format ?? "adblock";
  const mode = (type: RuleType) => (PRODUCES[format].includes(type) ? YES : no(`A ${format} list holds no ${NAMES[type]} rules`));
  return {
    "modes.dns": mode("dns"), "modes.ip": mode("ip"), "modes.browser": mode("browser"),
    "modes.suricata": format === "suricata" ? YES : no(`A ${format} list holds no Suricata signatures`),
    ...Object.fromEntries(GOVERNED.map((g) => [`rule_policy.${g[0]}`, policyApplies(def, format, g)])),
    ...Object.fromEntries((Object.keys(OPTIONS) as (keyof typeof OPTIONS)[]).map((o) => [`format_options.${o}`, optionApplies(def, format, o)])),
    "format_options.strict_hostnames": YES,
  };
}

const hitsKnown = new WeakMap<ListsState, { at: number; hits: Map<string, Schemas["Hits"]> }>();

/** How often each feed's rules decided a query of the last day, or matched beside the one that did. */
function hitsOf(s: ListsState): Map<string, Schemas["Hits"]> {
  const now = s.core.now();
  const known = hitsKnown.get(s);
  if (known && now - known.at < MINUTE) return known.hits;
  const hits = new Map<string, Schemas["Hits"]>();
  const add = (feed: string, role: "decisive" | "also_matched") => {
    const of = hits.get(feed) ?? { decisive: 0, also_matched: 0 };
    of[role] += 1;
    hits.set(feed, of);
  };
  const beside = new Map<string, string[]>();
  for (const { rule, name, via } of s.core.areas.traffic.log.between(now - DAY, now)) {
    if (!rule) continue;
    add(rule.feed, "decisive");
    const key = `${rule.bundle} ${via ?? name}`;
    let feeds = beside.get(key);
    if (!feeds) {
      const bundle = s.core.config.bundles.get(rule.bundle);
      feeds = bundle ? evaluate(s, bundle, via ?? name).matches.filter((m) => m.role === "also_matched").map((m) => m.feed) : [];
      beside.set(key, feeds);
    }
    for (const feed of feeds) add(feed, "also_matched");
  }
  hitsKnown.set(s, { at: now, hits });
  return hits;
}

/** What an update that waits says: the change that stopped it, and what ends the wait. */
export function pendingOf(s: ListsState, def: FeedDef, state: FeedState): Schemas["PendingUpdate"] | null {
  const row = state.pending?.row;
  if (!row) return null;
  const inUse = s.inUse(def.id ?? "");
  const before = s.totals(def, state.content);
  const held = row.status === "held";
  const ratio = def.update_gates?.max_change_ratio ?? 0.5;
  const since = Date.parse(row.downloaded_at ?? "");
  const wait = def.update_gates?.confirm_after === "1d" ? DAY : DAY / 24;
  const changed = (["dns", "ip"] as const).filter((t) => (row.added[t] ?? 0) + (row.removed[t] ?? 0) > 0);
  return {
    run: row.id, status: held ? "held" : "rejected", gate: row.gate ?? null, reason: row.error ?? null,
    changes: changed.map((t) => ({ rule_type: t, added: row.added[t] ?? 0, removed: row.removed[t] ?? 0, previous: before[t], limit: Math.max(Math.floor(before[t] * ratio), def.update_gates?.min_change_allowance ?? 100) })),
    since: held ? row.downloaded_at : null, downloaded_at: row.downloaded_at, blob: row.blob,
    in_use: inUse ? { run: inUse.id, at: inUse.confirmed_at, total: before } : null,
    next: held
      ? { kind: "judged_again", ways: ["same_content", "close_download"], earliest: iso(since + wait), explanation: "Judged again once a check finds the same content at the source after the earliest time, or a newer download differs from it by no more than the change limit; only the change limit is skipped, so the other gates can still reject it" }
      : { kind: "none", ways: [], earliest: null, explanation: "The entries before it stay in use until other content is read" },
    actions: [...(held ? ["accept"] : []), "discard", ...(def.provider ? ["check_now"] : [])],
    accept: null, regate_queued: false, last_judged: null, parse: row.parse,
  };
}

const NO_DELAY = { median_s: null, p90_s: null, sample: { exact: 0, interval_only: 0 }, window_s: 604_800 };

function checkedFields(def: FeedDef, state: FeedState, { checks, due }: Asked, now: number): Partial<Schemas["FeedStatus"]> {
  const { fault, pausedUntil } = state;
  const ok = (c: Check) => c.ok && !(fault && c.at >= fault.since);
  const day = checks.filter((c) => c.at >= now - DAY);
  const firstOk = checks.findIndex(ok);
  const failures = firstOk < 0 ? checks.length : firstOk;
  const off = def.enabled === false;
  const changes = state.runs.filter((r) => r.kind === "download" && Date.parse(r.downloaded_at ?? "") >= now - 7 * DAY).length;
  const last = checks[0];
  return {
    last_check: last ? iso(last.at) : null,
    last_ok: checks[firstOk] ? iso(checks[firstOk].at) : null,
    last_download: state.pending?.row.downloaded_at ?? state.runs.find((r) => r.kind === "download")?.downloaded_at ?? null,
    last_error: failures > 0 && last ? (fault?.error ?? last.error) : null,
    failures, failing_since: failures > 0 ? iso(checks[failures - 1]?.at ?? now) : null,
    checks_24h: day.length, failures_24h: day.filter((c) => !ok(c)).length, changes_7d: changes,
    k: 2, next_ask: off ? null : due, next_check: off ? null : due,
    pattern: changes > 1 ? `daily at 04:00 UTC; about ${changes} changes a week` : null,
    paused_until: pausedUntil ? iso(pausedUntil) : null,
    delay: changes > 0 ? { median_s: 540, p90_s: 1_320, sample: { exact: changes, interval_only: 0 }, window_s: 604_800 } : NO_DELAY,
  };
}

/** What the feed holds by the kind of rule, without the types it drops. */
function activeCounts(def: FeedDef, counts: Schemas["MatchKindCounts"]): Schemas["MatchKindCounts"] {
  const out = { ...counts };
  for (const kind of Object.keys(out) as (keyof typeof out)[]) {
    const [prefix] = kind.split("_");
    if (!keeps(def, prefix === "ip" || prefix === "dns" ? prefix : "browser")) out[kind] = 0;
  }
  return out;
}

/** A list with rules or unreadable lines, and nothing among them that DNS answers by. */
const isForBrowsers = (def: FeedDef, { content, runs }: FeedState, totals: Totals) =>
  runs.length > 0 && def.format !== "suricata" && totals.dns + totals.ip === 0 && content.parsed.errors.length + totals.browser > 0;

/** When something happened, or null. */
const at = (ms: number | null | undefined) => (ms == null ? null : iso(ms));

/** What only a manual feed has: its file, and no checks. */
const savedFields = ({ file, runs, retryAt }: FeedState): Partial<Schemas["FeedStatus"]> => ({
  version: file?.version ?? null, saved_at: at(file?.savedAt), last_download: runs[0]?.downloaded_at ?? null, manual_retry_at: at(retryAt),
});

/** When its provider was asked, and will be. */
interface Asked {
  checks: readonly Check[];
  due: string | null;
}
const askedOf = (s: ListsState, provider: string): Asked => ({ checks: checksOf(s, provider), due: nextCheck(s, provider) });

export function statusOf(s: ListsState, def: FeedDef, asked = def.provider ? askedOf(s, def.provider) : undefined): Schemas["FeedStatus"] {
  const id = def.id ?? "";
  const state = s.feed(id);
  const now = s.core.now();
  const totals = s.totals(def);
  const { changedAt, includes = [], content } = state;
  return {
    feed: id, name: def.name ?? id, provider: def.provider ?? null, file: def.file ?? null, manual: !def.provider, enabled: def.enabled !== false,
    busy: state.busy === true, totals, active_by_kind: activeCounts(def, content.counts), original_signatures: content.signatures, applicable: applicable(def),
    hits_24h: hitsOf(s).get(id) ?? { decisive: 0, also_matched: 0 }, includes: { files: includes.length, names: includes }, nothing_for_dns: isForBrowsers(def, state, totals),
    latest_run: state.runs[0] ?? null, pending_update: pendingOf(s, def, state), parser: state.parser ?? null,
    last_change: at(changedAt), since_last_change_s: changedAt === null ? null : Math.max(0, Math.floor((now - changedAt) / 1000)),
    checks_24h: 0, failures: 0, failures_24h: 0, changes_7d: 0, k: null, delay: NO_DELAY,
    failing_since: null, last_check: null, last_ok: null, last_error: null, next_ask: null, next_check: null, pattern: null, paused_until: null,
    ...(asked ? checkedFields(def, state, asked, now) : savedFields(state)),
  };
}

/** Every feed's status. The feeds of one provider share its checks. */
export function allStatuses(s: ListsState): (def: FeedDef) => Schemas["FeedStatus"] {
  const known = new Map<string, Asked>();
  return (def) => {
    if (!def.provider) return statusOf(s, def);
    const asked = known.get(def.provider) ?? askedOf(s, def.provider);
    known.set(def.provider, asked);
    return statusOf(s, def, asked);
  };
}
