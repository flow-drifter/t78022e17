// What the query log answers of its records: a page of them, totals, devices, a profile's reach and a trial's results.
import type { Core } from "../../core";
import { pageOf } from "../../paging";
import { Refusal, type Call, type Routes, type Schemas } from "../../routes";
import { iso, rangeOf, rangeUsed, SECOND, type Range } from "../../time";
import type { Decision, Query } from "./queries";
import { checkView, idOf, recordOf, selectedOf } from "./record";

type Filters = Call<"GET /logs">["query"];
type Test = (q: Query) => boolean;

const DECISIONS: readonly Decision[] = ["allow", "block", "refused", "rewrite", "servfail"];
const isDecision = (d: string): d is Decision => (DECISIONS as readonly string[]).includes(d);
const ids = (list: string | undefined) => (list ?? "").split(",").filter(Boolean);
/** The gateway a request names; undefined for all of them. */
const edgeOf = (edge: string | undefined) => (edge === "all" || !edge ? undefined : edge);
const bad = (message: string) => new Refusal(400, "bad_request", message);

/** A device as the log knows it: its MAC, or an address that no controller knows. */
const keyOf = (q: Query) => q.device?.mac ?? q.address;

export function macOf(core: Core, field: string, id: string): string {
  const device = core.world.devices.find((d) => d.id === id);
  if (!device) throw bad(`${field}: no controller lists ${id}`);
  return device.mac;
}

function nameTest(name: string, match: string | undefined): Test {
  const wanted = name.toLowerCase().replace(/\.$/, "");
  if (match === "exact") return (q) => q.name === wanted;
  if (match === "substring") return (q) => q.name.includes(wanted);
  return (q) => q.name === wanted || q.name.endsWith(`.${wanted}`);
}

const blockedBy = (q: Query, providers: readonly string[]) => q.blockedBy !== undefined && providers.includes(q.blockedBy);
const checkedBy = (q: Query, providers: readonly string[]) => q.checks.some((c) => providers.includes(c.provider));

/** What a query must meet: one test for each filter that is set. */
function testsOf(core: Core, f: Filters): Test[] {
  const tests: Test[] = [];
  const any = (list: string | undefined, of: (q: Query) => string | null | undefined) => {
    const wanted = new Set(ids(list));
    if (wanted.size > 0) tests.push((q) => wanted.has(of(q) ?? ""));
  };
  const unknown = ids(f.decision).find((d) => !isDecision(d));
  if (unknown !== undefined) throw bad(`decision: ${unknown} is none`);
  any(f.decision, (q) => q.decision);
  any(edgeOf(f.edge), (q) => q.edge);
  any(f.profile, (q) => q.access.profile);
  any(f.network, (q) => q.device?.network);
  any(f.bundle, (q) => q.rule?.bundle);
  any(f.source_addr, (q) => q.address);
  any(ids(f.device).map((id) => macOf(core, "device", id)).join(","), (q) => q.device?.mac);
  if (f.exclude_device) {
    const mac = macOf(core, "exclude_device", f.exclude_device);
    tests.push((q) => q.device?.mac !== mac);
  }
  if (f.qname) tests.push(nameTest(f.qname, f.match));
  if (f.would_block) tests.push((q) => q.trials.some((t) => t.bundle === f.would_block));
  const providers = ids(f.lookup_provider);
  if (providers.length > 0) tests.push((q) => blockedBy(q, providers) || checkedBy(q, providers));
  return tests;
}

/** Without a range, everything that the log keeps. */
function logRange(core: Core, q: { from?: string; to?: string }, now: number): Range {
  const kept = core.logsFrom();
  return rangeOf({ from: q.from ?? iso(Math.min(kept, now - 1)), to: q.to }, now, kept);
}

function matching(core: Core, filters: Filters, range: Range): Query[] {
  const tests = testsOf(core, filters);
  return core.areas.traffic.log.logged(range.from, range.to).filter((q) => tests.every((test) => test(q)));
}

/** A query as a list shows it: with the results of the providers that the filter names. */
function rowOf(core: Core, query: Filters) {
  const providers = ids(query.lookup_provider);
  return (q: Query) => {
    const asked = q.checks.filter((c) => c.waited && providers.includes(c.provider));
    return { ...recordOf(core, q), ...(asked.length > 0 ? { provider_lookups: asked.map(checkView) } : {}) };
  };
}

export function search(core: Core, { query, now }: Call<"GET /logs">): Schemas["LogPage"] {
  const found = matching(core, query, logRange(core, query, now)).reverse();
  const page = pageOf(found, query, idOf);
  return { ...page, items: page.items.map(rowOf(core, query)) };
}

export function exportLogs(core: Core, call: Call<"GET /logs/export">): Schemas["LogExport"] {
  const { query, now } = call;
  const found = matching(core, query, logRange(core, query, now)).reverse();
  return { exported_at: iso(now), filter: query, totals: totals(core, { ...call, query }), truncated: false, items: found.map(rowOf(core, query)) };
}

const TOP = 10;
const MOST_PROFILES = 100;

/** What occurs most, by how often. */
export function mostOf(queries: readonly Query[], of: (q: Query) => string | null | undefined, most = TOP): { key: string; count: number }[] {
  const counts = new Map<string, number>();
  for (const q of queries) {
    const key = of(q);
    if (key) counts.set(key, (counts.get(key) ?? 0) + 1);
  }
  return [...counts].map(([key, count]) => ({ key, count })).sort((a, b) => b.count - a.count || a.key.localeCompare(b.key)).slice(0, most);
}

const withIds = (core: Core, items: { key: string; count: number }[]): Schemas["TopItem"][] =>
  items.map((item) => ({ ...item, id: core.world.devices.find((d) => d.mac === item.key)?.id ?? null }));

/** A third of the points that a line chart has: each is drawn as a bar. */
const BAR_STEPS_S = [60, 120, 300, 600, 900, 1800, 3600];

export function totals(core: Core, { query, now }: Call<"GET /logs/totals">): Schemas["LogTotals"] {
  const range = logRange(core, query, now);
  const queries = matching(core, query, range);
  const step_s = BAR_STEPS_S.find((s) => s * 100 * SECOND >= range.to - range.from) ?? 3600;
  const step = step_s * SECOND;
  const first = Math.floor(range.from / step);
  const steps = Math.floor(range.to / step) - first + 1;
  const counts = new Map(DECISIONS.map((d) => [d, new Array<number>(steps).fill(0)]));
  for (const q of queries) {
    const line = counts.get(q.decision);
    const i = Math.floor(q.at / step) - first;
    if (line) line[i] = (line[i] ?? 0) + 1;
  }
  const providers = ids(query.lookup_provider);
  const blocked = queries.filter((q) => q.decision === "block");
  return {
    total: queries.length,
    by_decision: Object.fromEntries(DECISIONS.map((d) => [d, queries.filter((q) => q.decision === d).length])),
    complete: true,
    from: iso(range.from),
    to: iso(range.to),
    step_s,
    over_time: [...counts].map(([decision, line]) => ({
      name: "decisions", labels: { decision }, edge: edgeOf(query.edge) ?? null, points: line.map((n, i) => [(first + i) * step_s, n]),
    })),
    most: query.most === "true" ? {
      names: mostOf(queries, (q) => q.name),
      blocked_names: mostOf(blocked, (q) => q.name),
      devices: withIds(core, mostOf(queries, keyOf)),
      profiles: mostOf(queries, (q) => q.access.profile, MOST_PROFILES),
    } : null,
    blocked_by_lookup: providers.length === 1 ? blocked.filter((q) => blockedBy(q, providers)).length : null,
  };
}

/** Puts queries together by a text. */
function grouped(queries: readonly Query[], of: (q: Query) => string): Map<string, Query[]> {
  const groups = new Map<string, Query[]>();
  for (const q of queries) {
    const key = of(q);
    const group = groups.get(key);
    if (group) group.push(q);
    else groups.set(key, [q]);
  }
  return groups;
}

function deviceOf(queries: readonly Query[]): Schemas["Device"] | undefined {
  const last = queries.at(-1);
  if (!last) return undefined;
  const mac = last.device?.mac ?? null;
  return {
    key: keyOf(last), id: last.device?.id ?? null, mac, macs: mac ? [mac] : [], addresses: [...new Set(queries.map((q) => q.address).reverse())],
    ptr: null, dhcp_name: null, edge: last.edge, last_seen: iso(last.at), queries: queries.length, blocked: queries.filter((q) => q.decision === "block").length,
  };
}

const MOST_DEVICES = 1000;
const ACTIVITY_STEPS = [300, 900, 3600, 7200, 10_800, 21_600, 43_200, 86_400];

/** The steps of each device's queries over the range, as Core chooses them, and the counts in them. */
function activitySteps({ from, to }: Range) {
  const [start, last] = [Math.floor(from / 1000), Math.floor((to - 1) / 1000)];
  const step_s = ACTIVITY_STEPS.find((s) => last - start <= s * 24) ?? 86_400 * (Math.floor((last - start) / (86_400 * 24)) + 1);
  const first = Math.floor(start / step_s) * step_s;
  const count = Math.floor((last - first) / step_s) + 1;
  const counted = (queries: readonly Query[]) => {
    const counts = new Array<number>(count).fill(0);
    for (const { at } of queries) {
      const i = Math.min(count - 1, Math.floor((at / 1000 - first) / step_s));
      counts[i] = (counts[i] ?? 0) + 1;
    }
    return counts;
  };
  return {
    steps: { start: first, step_s },
    of: (queries: readonly Query[]) => ({ queries: counted(queries), blocked: counted(queries.filter((q) => q.decision === "block")) }),
  };
}

export function devices(core: Core, { query, now }: Call<"GET /devices">): Schemas["DeviceList"] {
  const range = logRange(core, query, now);
  const clients = query.clients_only === "true";
  const edge = edgeOf(query.edge);
  const queries = core.areas.traffic.log.logged(range.from, range.to).filter((q) => (!edge || q.edge === edge) && !(clients && q.device?.equipment));
  // A MAC is one device on every gateway. An address is one only on its own.
  const groups = grouped(queries, (q) => (q.device && query.per_edge !== "true" ? q.device.mac : `${q.edge} ${keyOf(q)}`));
  const text = query.q?.toLowerCase() ?? "";
  if (query.activity === "true" && !query.from) throw new Refusal(400, "bad_request", "activity: only with from");
  const activity = query.activity === "true" ? activitySteps(range) : undefined;
  const items = [...groups.values()]
    .filter((g) => !query.profile || g.some((q) => q.access.profile === query.profile))
    .flatMap((g) => {
      const device = deviceOf(g);
      return device ? { ...device, ...(activity && { activity: activity.of(g) }) } : [];
    })
    .filter((d) => [d.key, ...d.addresses].some((a) => a.toLowerCase().includes(text)))
    .sort((a, b) => (b.last_seen ?? "").localeCompare(a.last_seen ?? "") || a.key.localeCompare(b.key));
  const page = pageOf(items, query, (d) => `${d.edge} ${d.key}`, MOST_DEVICES, MOST_DEVICES);
  return { ...page, total: items.length, complete: true, inventory_complete: clients ? true : null, range: query.from ? rangeUsed(range) : null, ...(activity && { activity: activity.steps }) };
}

const TEXT_GAP = "\u001f";

export const protection: NonNullable<Routes["GET /devices/{id}/protection"]> = (core, { path, query, now }) => {
  const mac = core.world.devices.find((d) => d.id === path.id)?.mac;
  if (!mac) throw new Refusal(404, "not_found", `no gateway's controller lists ${path.id} now`);
  const range = rangeOf(query, now, core.logsFrom());
  const edge = edgeOf(query.edge);
  const own = core.areas.traffic.log.logged(range.from, range.to).filter((q) => q.device?.mac === mac && (!edge || q.edge === edge));
  const ways = grouped(own, (q) => [q.access.profile, selectedOf(q), q.edge, q.listener].join(TEXT_GAP));
  const observed = [...ways.values()].flatMap((g): Schemas["Observed"][] => {
    const last = g.at(-1);
    if (!last) return [];
    return [{ profile: last.access.profile, selected: selectedOf(last), edge: last.edge, listener: last.listener, queries: g.length, last_seen: iso(last.at) }];
  });
  return { device: mac, observed: observed.toSorted((a, b) => b.last_seen.localeCompare(a.last_seen)), complete: true, range: rangeUsed(range) };
};

export const reach: NonNullable<Routes["GET /profiles/{id}/reach"]> = (core, { path, query, now }) => {
  const range = rangeOf(query, now, core.logsFrom());
  const edge = edgeOf(query.edge);
  const own = core.areas.traffic.log.logged(range.from, range.to).filter((q) => q.access.profile === path.id && (!edge || q.edge === edge));
  const rows = [...grouped(own, (q) => `${keyOf(q)}${TEXT_GAP}${selectedOf(q)}`).values()].flatMap((g): Schemas["Reached"][] => {
    const last = g.at(-1);
    return last ? [{ device: keyOf(last), selected: selectedOf(last), queries: g.length, last_seen: iso(last.at) }] : [];
  });
  const by_reason: Record<string, number> = {};
  for (const r of rows) by_reason[r.selected ?? "not_recorded"] = (by_reason[r.selected ?? "not_recorded"] ?? 0) + 1;
  return {
    profile: path.id,
    devices: rows.toSorted((a, b) => b.queries - a.queries || a.device.localeCompare(b.device)),
    by_reason,
    devices_total: new Set(rows.map((r) => r.device)).size,
    complete: true,
    range: rangeUsed(range),
  };
};

const LOGGED = {
  all: "Query log is All queries: every query is logged, so every query a trial takes is checked.",
  blocked_and_problems: "Query log is Blocked and problem queries: edges still record queries matching active trial bundles once the trial bundle is built and loaded, without logging unrelated allowed queries, and stop extra collection when the trial ends.",
  none: "No such profile: only records already stored are checked.",
};

export const trialResults: NonNullable<Routes["GET /trial-results"]> = (core, { query, now }) => {
  const range = rangeOf(query, now, core.logsFrom());
  const profile = core.config.profiles.get(query.profile);
  const mac = query.device ? macOf(core, "device", query.device) : undefined;
  const edge = edgeOf(query.edge);
  const bundle = query.bundle ?? "";
  const hits = core.areas.traffic.log.logged(range.from, range.to).filter((q) =>
    q.access.profile === query.profile && (!mac || q.device?.mac === mac) && (!edge || q.edge === edge) && q.trials.some((t) => t.bundle === bundle));
  const names = mostOf(hits, (q) => q.name, MOST_PROFILES).map(({ key, count }): Schemas["TrialName"] => {
    const rules = hits.filter((q) => q.name === key).flatMap((q) => q.trials.filter((t) => t.bundle === bundle));
    const matches = [...new Map(rules.map(({ rule }) => [rule.rule, { feed: rule.feed, rule: rule.rule, role: "would_block" as const }])).values()];
    return { name: key, count, stage: "query", matches };
  });
  const since = core.areas.network.trials.all().find((t) => t.profile === query.profile && t.bundle === bundle && t.to === null)?.from;
  return {
    total: hits.length,
    names,
    names_total: names.length,
    devices: withIds(core, mostOf(hits, keyOf, MOST_PROFILES)),
    devices_total: new Set(hits.map(keyOf)).size,
    complete: true,
    partial: [],
    unattributed: 0,
    coverage: { query_log: profile?.query_log ?? null, records_pending: 0, state: core.rollout.building.has(bundle) ? "pending" : "complete" },
    limits: [
      LOGGED[profile?.query_log ?? (profile ? "all" : "none")],
      "Results arrive after ingest and expire under ordinary query-log retention; queries checked before the bundle went on trial aren't checked again, so results cover only the time it has been on trial.",
      "The ladder isn't replayed with the bundle added: a name response checks would still let through counts too, and before-answer lookups are approximated from the logged verdicts.",
    ],
    observing_since: since === undefined ? null : iso(since),
    range: rangeUsed(range),
  };
};
