import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { hashKey, useInfiniteQuery, useQuery, useQueryClient, type QueryClient } from "@tanstack/react-query";
import { Download, Funnel, Globe, X } from "lucide-react";
import { ApiError, errorMessage, isRangeNotRetained, isUnreachable, retainedFromOf } from "@/api/errors";
import { client, saveBlob, unwrap } from "@/api/http";
import { useOpenAlerts } from "@/api/queries/alerts";
import { useEdges } from "@/api/queries/edges";
import { useEntities } from "@/api/queries/entities";
import { useCoverage } from "@/api/queries/metrics";
import { qk } from "@/api/queries/keys";
import { useKnownDevices, useUnifiNetworks } from "@/api/queries/unifi";
import { session, type SessionMark } from "@/api/session";
import type {
  EdgeView,
  BundleDef,
  KnownDevice,
  LogRecord,
  LogTotals,
  LookupProviderDef,
  NetworkView,
  ProfileDef,
} from "@/api/types";
import { displayText, flaggedDomainsOf, unfangDomain } from "@/lib/defang";
import { isIpAddress } from "@/lib/ip";
import { escapeControl } from "@/lib/text";
import { ChartBars, expiredChartPoints, markBeforeLog, type ChartPart, type ChartPoint } from "../../console/charts";
import { ChartFilters, ChartTotal } from "../../console/chart-filters";
import { DECISIONS } from "../../console/decisions";
import { ListSearch, Note, Pop } from "../../console/primitives";
import { cleanLiveFilters, fmt, names, type LinkProps, type LiveFilters } from "../../console/routes";
import { FilterPanel, type FilterGroup, type FilterKind, type Selections } from "../../console/table";
import { relativeTime, timestamp } from "../../console/time";
import {
  DEFAULT_PRESET_HOURS,
  SHORTEST_RANGE_MS,
  parsePresetHours,
  presetRange,
  rangeLabel,
  tickTime,
  type TimeSpan,
} from "../../console/time-span";
import { ListCount, Loading } from "./loading";
import { ChartLoading } from "./chart-loading";
import { toQueryInstant } from "./helpers";
import { QueryResult } from "./query-result";
import { ListRow } from "./list-page";
import { encodeNetworkKey, networkNames } from "./network-model";
import { useLiveSession } from "./provider";
import { PageReadGap, ReadErrorNote, useAlreadyShown } from "./read-note";
import { ProfileLabel, ProfileName } from "./profile-label";

type DecisionValue = (typeof DECISIONS)[number]["id"];
type MatchMode = "suffix" | "exact" | "substring";

const DECISION_IDS: readonly DecisionValue[] = DECISIONS.map((item) => item.id);
const MATCHES: ReadonlySet<string> = new Set<MatchMode>(["suffix", "exact", "substring"]);
const CHART_TICK_SLOTS = [0, 1, 2, 3] as const;
const MAX_EXPORT_PAGES = 10;
const RFC3339_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/;

export const FOLLOW_TICK_MS = 3_000;
/**
 * How long a Follow read may take, body included, before it fails. Follow waits for its reads
 * before it advances, so one that never finishes would freeze the view; a slow read may still
 * span several ticks.
 */
const FOLLOW_READ_LIMIT_MS = 30_000;

interface ResolvedLiveQueryWindow {
  from: string;
  to: string;
  hasExplicitBounds: boolean;
  validBounds: boolean;
  activeSpan: TimeSpan;
  period: TimeSpan;
  /** Valid preset duration from the URL matching the parent/active span duration, even if historical. */
  presetHours?: number;
  zoomed: boolean;
  parentFrom?: string;
  parentTo?: string;
}

interface FollowSnapshot {
  sessionKey: string;
  listScopeKey: string;
  totalsScopeKey: string;
  from: string;
  to: string;
  activeSpan: TimeSpan;
  rows: LogRecord[];
  totals: LogTotals | null;
}

interface FollowFailure {
  sessionKey: string;
  listScopeKey: string;
  totalsScopeKey: string;
  logsError: unknown;
  totalsError: unknown;
  /** A read paused before sending because the browser is offline. */
  offline: boolean;
}

interface PartialExportNotice {
  exportedCount: number;
  nextCursor: string;
}

/** Core reads at most this many values of one filter. */
const MAX_FILTER_VALUES = 32;

/** The values of a filter that takes several, as the address and the API write them. */
function filterValues(raw: string): string[] {
  return [...new Set(raw.split(",").filter(Boolean))];
}

/** Adds or takes out one value. An empty `id` is "All". */
function toggledValues(raw: string, id: string): string | undefined {
  if (!id) return undefined;
  const values = filterValues(raw);
  const next = values.includes(id) ? values.filter((v) => v !== id) : [...values, id];
  return next.join(",") || undefined;
}

interface LiveQueryFilters {
  from: string;
  to: string;
  edge?: string;
  device?: string;
  exclude_device?: string;
  source_addr?: string;
  qname?: string;
  match?: MatchMode;
  decision?: string;
  network?: string;
  profile?: string;
  bundle?: string;
  would_block?: string;
  lookup_provider?: string;
}

export function snapToSecond(ms: number): number {
  return Math.floor(ms / 1000) * 1000;
}

function isRfc3339Instant(value: string): boolean {
  return RFC3339_RE.test(value) && !Number.isNaN(Date.parse(value));
}

function isValidBounds(from: string, to: string): boolean {
  if (!isRfc3339Instant(from) || !isRfc3339Instant(to)) return false;
  return Date.parse(from) < Date.parse(to);
}

export function buildQueryWindowFilters(filters: LiveFilters | undefined, range: TimeSpan): LiveFilters | undefined {
  return cleanLiveFilters({
    ...filters,
    window: range.hours !== undefined ? `${range.hours}h` : undefined,
    from: toQueryInstant(range.from),
    to: toQueryInstant(range.to),
    parentFrom: undefined,
    parentTo: undefined,
  });
}

function isRecentInstant(toMs: number, nowMs: number): boolean {
  return nowMs - toMs <= SHORTEST_RANGE_MS && toMs <= nowMs + SHORTEST_RANGE_MS;
}

function buildValidatedSpan(
  fromMs: number,
  toMs: number,
  rawPresetHours: number | undefined,
  nowMs: number,
): { span: TimeSpan; presetHours?: number } {
  const matchesDuration = rawPresetHours !== undefined && toMs - fromMs === rawPresetHours * 3_600_000;
  const recent = isRecentInstant(toMs, nowMs);
  return {
    span: {
      from: fromMs,
      to: toMs,
      ...(matchesDuration && recent ? { hours: rawPresetHours } : {}),
    },
    ...(matchesDuration ? { presetHours: rawPresetHours } : {}),
  };
}

function resolveZoomedWindow(params: {
  rawFrom: string;
  rawTo: string;
  fromMs: number;
  toMs: number;
  pFrom: string | undefined;
  pTo: string | undefined;
  rawPresetHours: number | undefined;
  nowMs: number;
}): ResolvedLiveQueryWindow | null {
  const { rawFrom, rawTo, fromMs, toMs, pFrom, pTo, rawPresetHours, nowMs } = params;
  if (!pFrom || !pTo || !isValidBounds(pFrom, pTo)) return null;
  const pFromMs = Date.parse(pFrom);
  const pToMs = Date.parse(pTo);
  const containsChild = pFromMs <= fromMs && toMs <= pToMs && (pFromMs < fromMs || pToMs > toMs);
  if (!containsChild) return null;
  const parent = buildValidatedSpan(pFromMs, pToMs, rawPresetHours, nowMs);
  return {
    from: rawFrom,
    to: rawTo,
    hasExplicitBounds: true,
    validBounds: true,
    activeSpan: { from: fromMs, to: toMs },
    period: parent.span,
    ...(parent.presetHours !== undefined ? { presetHours: parent.presetHours } : {}),
    zoomed: true,
    parentFrom: pFrom,
    parentTo: pTo,
  };
}

export function readLiveQueryWindow(
  filters: LiveFilters | undefined,
  fallbackSpan: TimeSpan,
  nowMs = Date.now(),
): ResolvedLiveQueryWindow {
  const rawFrom = filters?.from;
  const rawTo = filters?.to;
  const hasExplicitBounds = rawFrom !== undefined || rawTo !== undefined;
  const rawPresetHours = parsePresetHours(filters?.window ?? null);

  if (!hasExplicitBounds) {
    const span =
      rawPresetHours !== undefined
        ? presetRange(rawPresetHours, snapToSecond(fallbackSpan.to))
        : fallbackSpan;
    return {
      from: toQueryInstant(span.from),
      to: toQueryInstant(span.to),
      hasExplicitBounds: false,
      validBounds: true,
      activeSpan: span,
      period: span,
      presetHours: span.hours,
      zoomed: false,
    };
  }

  if (!rawFrom || !rawTo || !isValidBounds(rawFrom, rawTo)) {
    return {
      from: rawFrom ?? "",
      to: rawTo ?? "",
      hasExplicitBounds: true,
      validBounds: false,
      activeSpan: fallbackSpan,
      period: fallbackSpan,
      zoomed: false,
    };
  }

  const fromMs = Date.parse(rawFrom);
  const toMs = Date.parse(rawTo);
  const zoomed = resolveZoomedWindow({
    rawFrom,
    rawTo,
    fromMs,
    toMs,
    pFrom: filters.parentFrom,
    pTo: filters.parentTo,
    rawPresetHours,
    nowMs,
  });
  if (zoomed) return zoomed;

  const direct = buildValidatedSpan(fromMs, toMs, rawPresetHours, nowMs);
  return {
    from: rawFrom,
    to: rawTo,
    hasExplicitBounds: true,
    validBounds: true,
    activeSpan: direct.span,
    period: direct.span,
    ...(direct.presetHours !== undefined ? { presetHours: direct.presetHours } : {}),
    zoomed: false,
  };
}

function parseDecisionList(raw: string | undefined): DecisionValue[] {
  if (!raw) return [];
  const chosen = new Set<string>();
  for (const part of raw.split(",")) {
    const trimmed = part.trim();
    if (DECISION_IDS.includes(trimmed as DecisionValue)) chosen.add(trimmed);
  }
  const ordered = DECISION_IDS.filter((id) => chosen.has(id));
  return ordered.length === DECISION_IDS.length ? [] : ordered;
}

function serializeDecisionList(selected: readonly string[]): string | undefined {
  const chosen = new Set(selected);
  const ordered = DECISION_IDS.filter((id) => chosen.has(id));
  if (ordered.length === 0 || ordered.length === DECISION_IDS.length) return undefined;
  return ordered.join(",");
}

function parseMatchParam(raw: string | undefined): MatchMode {
  return raw && MATCHES.has(raw) ? (raw as MatchMode) : "suffix";
}

function buildLogApiQuery(f: LiveQueryFilters, cursor?: string) {
  return {
    from: f.from,
    to: f.to,
    ...(f.edge ? { edge: f.edge } : {}),
    ...(f.device ? { device: f.device } : {}),
    ...(!f.device && f.exclude_device ? { exclude_device: f.exclude_device } : {}),
    ...(f.source_addr ? { source_addr: f.source_addr } : {}),
    ...(f.qname ? { qname: f.qname, match: f.match ?? "suffix" } : {}),
    ...(f.decision ? { decision: f.decision } : {}),
    ...(f.network ? { network: f.network } : {}),
    ...(f.profile ? { profile: f.profile } : {}),
    ...(f.bundle ? { bundle: f.bundle } : {}),
    ...(f.would_block ? { would_block: f.would_block } : {}),
    ...(f.lookup_provider ? { lookup_provider: f.lookup_provider } : {}),
    ...(cursor ? { cursor } : {}),
  };
}

function buildScopeFilters(params: {
  from: string;
  to: string;
  edge: string;
  device: string;
  excludeDevice: string;
  sourceAddr: string;
  normalizedQname: string | undefined;
  match: MatchMode;
  network: string;
  profile: string;
  bundle: string;
  wouldBlock: string;
  lookupProvider: string;
}): LiveQueryFilters {
  const out: LiveQueryFilters = { from: params.from, to: params.to };
  if (params.edge) out.edge = params.edge;
  if (params.device) out.device = params.device;
  else if (params.excludeDevice) out.exclude_device = params.excludeDevice;
  const trimmedSource = params.sourceAddr.trim();
  if (trimmedSource) out.source_addr = trimmedSource;
  if (params.normalizedQname) {
    out.qname = params.normalizedQname;
    out.match = params.match;
  }
  if (params.network) out.network = params.network;
  if (params.profile) out.profile = params.profile;
  if (params.bundle) out.bundle = params.bundle;
  if (params.wouldBlock) out.would_block = params.wouldBlock;
  if (params.lookupProvider) out.lookup_provider = params.lookupProvider;
  return out;
}

function addLineToBuckets(
  buckets: Map<number, Record<string, number>>,
  line: LogTotals["over_time"][number],
  rangeTo: number,
): void {
  const dec = line.labels.decision ?? "";
  for (const [tSec, rawCount] of line.points) {
    if (tSec * 1000 >= rangeTo) continue;
    let bucket = buckets.get(tSec);
    if (!bucket) {
      bucket = {};
      buckets.set(tSec, bucket);
    }
    if (typeof rawCount === "number" && Number.isFinite(rawCount) && rawCount > 0) {
      bucket[dec] = (bucket[dec] ?? 0) + rawCount;
    }
  }
}

function buildDecisionParts(
  counts: Record<string, number>,
  active: ReadonlySet<string> | null,
): { parts: ChartPart[]; total: number } {
  const parts: ChartPart[] = [];
  let total = 0;
  for (const item of DECISIONS) {
    if (active && !active.has(item.id)) continue;
    const count = counts[item.id] ?? 0;
    parts.push([item.bar, count, item.label]);
    total += count;
  }
  return { parts, total };
}

function queryChartCoverage(
  totals: LogTotals | undefined,
  range: TimeSpan,
  retainedFrom: string | null | undefined,
): { countedFrom: number; expired: ChartPoint[] } {
  // Core clips complete totals to retention. Incomplete totals can start later
  // because of the partition limit, which is unrelated to expiry.
  const countedFrom = totals ? Date.parse(totals.from) : range.from;
  const floor = retainedFrom ? Date.parse(retainedFrom) : range.from;
  const expiredBefore = totals?.complete && countedFrom > floor ? totals.from : retainedFrom;
  return { countedFrom, expired: expiredChartPoints(range, expiredBefore, totals?.step_s) };
}

function buildQueryChartPoints(
  totals: LogTotals | undefined,
  range: TimeSpan,
  selectedDecisions: readonly DecisionValue[],
  retainedFrom: string | null | undefined,
): ChartPoint[] {
  const { countedFrom, expired } = queryChartCoverage(totals, range, retainedFrom);
  const start = expired.at(-1)?.end ?? range.from;
  if (start === range.to) return expired;
  if (!totals || !Number.isFinite(totals.step_s) || totals.step_s <= 0) return [];
  const stepMs = totals.step_s * 1000;
  const active = selectedDecisions.length > 0 ? new Set<string>(selectedDecisions) : null;
  const buckets = new Map<number, Record<string, number>>();
  for (const line of totals.over_time) {
    addLineToBuckets(buckets, line, range.to);
  }
  const sortedTimes = [...buckets.keys()].sort((a, b) => a - b);
  const points = [...expired];
  if (expired.length && countedFrom > start) {
    points.push({ time: start, end: countedFrom, total: null, parts: [] });
  }
  for (const tSec of sortedTimes) {
    const rawStart = tSec * 1000;
    // Only shorten the first retained bucket. Its counts already cover the retained part.
    const time = Math.max(start, countedFrom, rawStart);
    const end = Math.min(range.to, rawStart + stepMs);
    if (end <= time) continue;
    const { parts, total } = buildDecisionParts(buckets.get(tSec) ?? {}, active);
    points.push({ time, end, total, parts });
  }
  if (expired.length && points.length === expired.length) {
    points.push({ time: start, end: range.to, total: totals.total === 0 ? 0 : null, parts: [] });
  }
  return points;
}

function buildChartSummary(
  totals: LogTotals | undefined,
  range: TimeSpan,
  selectedDecisions: readonly DecisionValue[],
  visibleTotal: number,
): string {
  const time = tickTime(range);
  const period = range.hours ? rangeLabel(range) : `${time(range.from)} – ${time(range.to)}`;
  const active = selectedDecisions.length > 0 ? new Set<string>(selectedDecisions) : null;
  const countOf = (id: DecisionValue) => (!active || active.has(id) ? (totals?.by_decision[id] ?? 0) : 0);
  const noun = visibleTotal === 1 ? "query" : "queries";
  return `${period} · ${fmt(visibleTotal)} ${noun} · ${fmt(countOf("block"))} blocked · ${fmt(countOf("refused"))} refused · ${fmt(countOf("servfail"))} failed · ${fmt(countOf("rewrite"))} rewritten`;
}

const DEVICE_KEY_SEP = "\0";

function encodeDeviceOptionId(edge: string, id: string): string {
  return `${edge}${DEVICE_KEY_SEP}${id}`;
}

function decodeDeviceOptionId(raw: string): { edge?: string; id: string } {
  const sep = raw.indexOf(DEVICE_KEY_SEP);
  if (sep < 0) return { id: raw };
  return { edge: raw.slice(0, sep), id: raw.slice(sep + 1) };
}

function nonTimeFilterSignature(filter: Partial<LiveQueryFilters> | undefined): string {
  if (!filter) return "";
  return JSON.stringify({
    edge: filter.edge ?? "",
    device: filter.device ?? "",
    exclude_device: filter.exclude_device ?? "",
    source_addr: filter.source_addr ?? "",
    qname: filter.qname ?? "",
    match: filter.match ?? "",
    decision: filter.decision ?? "",
    network: filter.network ?? "",
    profile: filter.profile ?? "",
    bundle: filter.bundle ?? "",
    would_block: filter.would_block ?? "",
    lookup_provider: filter.lookup_provider ?? "",
  });
}

function matchesNonTimeQueryKey(queryKey: readonly unknown[] | undefined, targetSig: string): boolean {
  if (!queryKey || queryKey.length < 3) return false;
  const prevFilter = queryKey[2];
  if (!prevFilter || typeof prevFilter !== "object") return false;
  return nonTimeFilterSignature(prevFilter) === targetSig;
}

interface DeviceInventoryIndex {
  deduped: KnownDevice[];
  ambiguousIds: ReadonlySet<string>;
  edgeByUnambiguousId: ReadonlyMap<string, string>;
  labelByEdgeId: ReadonlyMap<string, string>;
  unambiguousLabelById: ReadonlyMap<string, string>;
}

function addToSetMap(map: Map<string, Set<string>>, key: string, value: string) {
  let set = map.get(key);
  if (!set) {
    set = new Set();
    map.set(key, set);
  }
  set.add(value);
}

function classifyDeviceAmbiguity(edgesPerId: ReadonlyMap<string, ReadonlySet<string>>): {
  ambiguousIds: Set<string>;
  edgeByUnambiguousId: Map<string, string>;
} {
  const ambiguousIds = new Set<string>();
  const edgeByUnambiguousId = new Map<string, string>();
  for (const [id, edges] of edgesPerId) {
    if (edges.size > 1) {
      ambiguousIds.add(id);
    } else {
      const [only] = edges;
      if (only) edgeByUnambiguousId.set(id, only);
    }
  }
  return { ambiguousIds, edgeByUnambiguousId };
}

function indexKnownDevices(
  devices: readonly KnownDevice[] | undefined,
  edgeMap: ReadonlyMap<string, string>,
): DeviceInventoryIndex {
  const byEdgeId = new Map<string, KnownDevice>();
  const edgesPerId = new Map<string, Set<string>>();
  for (const d of devices ?? []) {
    const key = encodeDeviceOptionId(d.edge, d.id);
    const existing = byEdgeId.get(key);
    if (!existing || (!existing.name && d.name)) {
      byEdgeId.set(key, d);
    }
    addToSetMap(edgesPerId, d.id, d.edge);
  }

  const deduped = [...byEdgeId.values()];
  const { ambiguousIds, edgeByUnambiguousId } = classifyDeviceAmbiguity(edgesPerId);

  const nameEdges = new Map<string, Set<string>>();
  for (const d of deduped) {
    addToSetMap(nameEdges, escapeControl(d.name || d.mac), d.edge);
  }

  const labelByEdgeId = new Map<string, string>();
  const unambiguousLabelById = new Map<string, string>();
  for (const d of deduped) {
    const base = escapeControl(d.name || d.mac);
    const edgeName = edgeMap.get(d.edge) ?? escapeControl(d.edge);
    const needsGateway = ambiguousIds.has(d.id) || (nameEdges.get(base)?.size ?? 0) > 1;
    const label = needsGateway ? `${base} (${edgeName})` : base;
    labelByEdgeId.set(encodeDeviceOptionId(d.edge, d.id), label);
    if (!ambiguousIds.has(d.id)) {
      unambiguousLabelById.set(d.id, label);
    }
  }

  return {
    deduped,
    ambiguousIds,
    edgeByUnambiguousId,
    labelByEdgeId,
    unambiguousLabelById,
  };
}

function collectActiveTrialIds(
  profiles: readonly ProfileDef[] | undefined,
  bundles: readonly BundleDef[] | undefined,
): Set<string> {
  const ids = new Set<string>();
  for (const p of profiles ?? []) {
    for (const id of p.trial_bundles ?? []) {
      if (id) ids.add(id);
    }
  }
  for (const b of bundles ?? []) {
    if (b.id && b.trial_profile) ids.add(b.id);
  }
  return ids;
}

function namedFilterOption(
  id: string | undefined,
  name: string | undefined,
  extra?: string,
): FilterGroup["options"][number] | null {
  if (!id) return null;
  const text = extra ? `${name ?? ""} ${id} ${extra}` : `${name ?? ""} ${id}`;
  return { id, text, label: escapeControl(name || id) };
}

function collectFilterOptions<T>(
  items: readonly T[] | undefined,
  toOption: (item: T) => FilterGroup["options"][number] | null,
  activeIds: readonly string[],
  /** How a value shows that is chosen but not among the items, such as one from an old link. */
  fallback: (id: string) => FilterGroup["options"][number] = (id) => ({ id, text: id, label: escapeControl(id) }),
): FilterGroup["options"] {
  const options: FilterGroup["options"] = [];
  const seen = new Set<string>();
  for (const item of items ?? []) {
    const option = toOption(item);
    if (!option || seen.has(option.id)) continue;
    seen.add(option.id);
    options.push(option);
  }
  for (const id of activeIds) if (!seen.has(id)) options.push(fallback(id));
  return options;
}

const CLIENTS_ONLY = "clients-only:";

/** What a gateway's page shows as client traffic: everything but what the gateway itself asks. */
function clientsOnlyOption(
  edge: EdgeView,
  severalGateways: boolean,
  edgeMap: ReadonlyMap<string, string>,
): FilterGroup["options"] {
  if (!edge.id || !edge.gateway_id) return [];
  const name = edgeMap.get(edge.id) ?? escapeControl(edge.id);
  return [
    {
      id: CLIENTS_ONLY + edge.gateway_id,
      text: `clients only without gateway ${edge.name ?? ""}`,
      label: severalGateways ? `Clients of ${name} only` : "Clients only, not the gateway itself",
    },
  ];
}

/** The networks by their UniFi ID, which the log records. One ID on two gateways is one choice and finds both. */
function networkFilterOptions(
  networks: readonly NetworkView[] | undefined,
  gateways: ReadonlyMap<string, string> | undefined,
  active: readonly string[],
): FilterGroup["options"] {
  const byId = new Map<string, NetworkView[]>();
  // No query comes from an internet connection.
  for (const n of networks ?? []) if (n.id && n.purpose !== "wan") byId.set(n.id, [...(byId.get(n.id) ?? []), n]);
  return collectFilterOptions(
    [...byId],
    ([id, same]) => {
      const names = [...new Set(same.map((n) => n.name || id))].join(", ");
      const at = gateways ? ` (${same.map((n) => gateways.get(n.edge) ?? escapeControl(n.edge)).join(", ")})` : "";
      return { id, text: `${names} ${id}${at}`, label: escapeControl(names) + at };
    },
    active,
  );
}

function buildFilterGroups(params: {
  deviceIndex: DeviceInventoryIndex;
  edgeMap: ReadonlyMap<string, string>;
  profiles: ProfileDef[] | undefined;
  lookups: LookupProviderDef[] | undefined;
  bundles: BundleDef[] | undefined;
  edges: readonly EdgeView[] | undefined;
  activeDeviceKeys: readonly string[];
  activeEdge: string;
  networks: readonly NetworkView[] | undefined;
  activeNetworks: readonly string[];
  activeProfiles: readonly string[];
  activeLookups: readonly string[];
  activeTrial: string;
}): FilterGroup[] {
  const activeTrialIds = collectActiveTrialIds(params.profiles, params.bundles);
  const trialBundles = (params.bundles ?? []).filter((b) => Boolean(b.id && activeTrialIds.has(b.id)));
  const activeBundle = params.activeTrial
    ? (params.bundles ?? []).find((b) => b.id === params.activeTrial)
    : undefined;
  const endedTrial = (id: string) => ({
    id,
    text: `${activeBundle?.name ?? ""} ${id}`,
    label: `${escapeControl(activeBundle?.name || id)} (ended)`,
  });
  const unlistedDevice = (key: string) => {
    const { edge, id } = decodeDeviceOptionId(key);
    const at = edge ? ` (${params.edgeMap.get(edge) ?? escapeControl(edge)})` : "";
    return { id: key, text: `${id} ${edge ?? ""}`.trim(), label: escapeControl(id) + at };
  };
  const edges = params.edges ?? [];
  const severalGateways = edges.length > 1;

  return [
    {
      kind: "device",
      options: [
        ...edges.flatMap((e) => clientsOnlyOption(e, severalGateways, params.edgeMap)),
        ...collectFilterOptions(
        params.deviceIndex.deduped,
        (d) => {
          const optId = encodeDeviceOptionId(d.edge, d.id);
          const edgeName = params.edgeMap.get(d.edge) ?? escapeControl(d.edge);
          const label = params.deviceIndex.labelByEdgeId.get(optId) ?? escapeControl(d.name || d.mac);
          return {
            id: optId,
            text: `${d.name ?? ""} ${d.mac} ${d.id} ${edgeName} ${d.edge}`,
            label,
          };
        },
        params.activeDeviceKeys,
        unlistedDevice,
        ),
      ],
    },
    // With one gateway there is nothing to choose.
    ...(severalGateways
      ? [
          {
            kind: "gateway" as const,
            mode: "single" as const,
            options: collectFilterOptions(
              params.edges,
              (e) => namedFilterOption(e.id ?? undefined, e.name),
              params.activeEdge ? [params.activeEdge] : [],
            ),
          },
        ]
      : []),
    {
      kind: "network",
      options: networkFilterOptions(params.networks, severalGateways ? params.edgeMap : undefined, params.activeNetworks),
    },
    {
      kind: "profile",
      options: collectFilterOptions(
        params.profiles,
        (p) => {
          const option = namedFilterOption(p.id, p.name);
          return option && { ...option, label: <ProfileLabel profile={p} /> };
        },
        params.activeProfiles,
      ),
    },
    {
      kind: "lookup",
      options: collectFilterOptions(
        params.lookups,
        (p) => namedFilterOption(p.id, p.name, p.module),
        params.activeLookups,
      ),
    },
    {
      kind: "trial",
      mode: "single",
      options: collectFilterOptions(
        trialBundles,
        (b) => namedFilterOption(b.id, b.name),
        params.activeTrial ? [params.activeTrial] : [],
        endedTrial,
      ),
    },
  ];
}

interface FilterChipItem {
  key: string;
  label: ReactNode;
  ariaLabel: string;
  onClear: () => void;
}

function makeNamedChip(
  value: string,
  labels: ReadonlyMap<string, string>,
  config: { keyPrefix: string; labelPrefix: string; ariaPrefix: string; clear: () => void },
): FilterChipItem | null {
  if (!value) return null;
  const name = labels.get(value) ?? escapeControl(value);
  return {
    key: `${config.keyPrefix}:${value}`,
    label: `${config.labelPrefix}: ${name}`,
    ariaLabel: `Clear ${config.ariaPrefix} filter ${name}`,
    onClear: config.clear,
  };
}

function buildQnameChip(
  qname: string,
  match: MatchMode,
  flagged: ReadonlySet<string>,
  onPatch: (patch: Partial<LiveFilters>, clearSearch?: boolean) => void,
): { chip: FilterChipItem; inPopoverScope: boolean } | null {
  const trimmed = qname.trim();
  if (!trimmed) return null;
  const shown = displayText(trimmed, flagged);
  const prefixByMatch: Record<MatchMode, string> = {
    suffix: "",
    exact: "Exact: ",
    substring: "Contains: ",
  };
  return {
    chip: {
      key: `qname:${match}:${trimmed}`,
      label: `${prefixByMatch[match]}${shown}`,
      ariaLabel: `Clear domain filter ${shown}`,
      onClear: () => onPatch({ qname: undefined, match: undefined }, true),
    },
    inPopoverScope: match !== "suffix",
  };
}

function resolveDeviceChipLabel(
  deviceId: string,
  edgeId: string,
  index: DeviceInventoryIndex,
): string {
  if (edgeId) {
    const scoped = index.labelByEdgeId.get(encodeDeviceOptionId(edgeId, deviceId));
    if (scoped) return scoped;
  } else {
    const unambiguous = index.unambiguousLabelById.get(deviceId);
    if (unambiguous) return unambiguous;
  }
  return escapeControl(deviceId);
}

function buildActiveChips(params: {
  device: string;
  excludeDevice: string;
  network: string;
  profile: string;
  lookupProvider: string;
  wouldBlock: string;
  edge: string;
  sourceAddr: string;
  bundle: string;
  qname: string;
  match: MatchMode;
  flagged: ReadonlySet<string>;
  gatewayIds: ReadonlySet<string>;
  deviceIndex: DeviceInventoryIndex;
  networkLabelById: ReadonlyMap<string, string>;
  profileLabelById: ReadonlyMap<string, string>;
  lookupLabelById: ReadonlyMap<string, string>;
  bundleLabelById: ReadonlyMap<string, string>;
  edgeLabelById: ReadonlyMap<string, string>;
  onPatch: (patch: Partial<LiveFilters>, clearSearch?: boolean) => void;
}): { popoverScopeChips: FilterChipItem[]; allChips: FilterChipItem[] } {
  // One chip for each value, so that each can go on its own.
  const deviceChips = filterValues(params.device).map((id) => {
    const name = resolveDeviceChipLabel(id, params.edge, params.deviceIndex);
    return {
      key: `device:${params.edge}:${id}`,
      label: `Device: ${name}`,
      ariaLabel: `Clear device filter ${name}`,
      onClear: () => params.onPatch({ device: toggledValues(params.device, id) }),
    };
  });
  const profileChips = filterValues(params.profile).map((id) => {
    const chip = makeNamedChip(id, params.profileLabelById, {
      keyPrefix: "profile",
      labelPrefix: "Profile",
      ariaPrefix: "profile",
      clear: () => params.onPatch({ profile: toggledValues(params.profile, id) }),
    });
    return chip && { ...chip, label: <>Profile: <ProfileName id={id} /></> };
  });
  const networkChips = filterValues(params.network).map((id) =>
    makeNamedChip(id, params.networkLabelById, {
      keyPrefix: "network",
      labelPrefix: "Network",
      ariaPrefix: "network",
      clear: () => params.onPatch({ network: toggledValues(params.network, id) }),
    }),
  );
  const lookupChips = filterValues(params.lookupProvider).map((id) =>
    makeNamedChip(id, params.lookupLabelById, {
      keyPrefix: "lookup",
      labelPrefix: "Lookup",
      ariaPrefix: "lookup",
      clear: () => params.onPatch({ lookup_provider: toggledValues(params.lookupProvider, id) }),
    }),
  );

  const primaryCandidates: (FilterChipItem | null)[] = [
    ...deviceChips,
    ...networkChips,
    ...profileChips,
    ...lookupChips,
    makeNamedChip(params.wouldBlock, params.bundleLabelById, {
      keyPrefix: "trial",
      labelPrefix: "Trial",
      ariaPrefix: "trial",
      clear: () => params.onPatch({ would_block: undefined }),
    }),
  ];

  const escapedSource = params.sourceAddr.trim() ? escapeControl(params.sourceAddr.trim()) : "";
  const clearGatewayPatch = (): Partial<LiveFilters> => ({
    edge: undefined,
    ...(filterValues(params.device).some((id) => params.deviceIndex.ambiguousIds.has(id)) ? { device: undefined } : {}),
    ...(params.excludeDevice && params.deviceIndex.ambiguousIds.has(params.excludeDevice)
      ? { exclude_device: undefined }
      : {}),
  });
  const excludeDeviceChip =
    !params.device && params.excludeDevice
      ? (() => {
          const name = resolveDeviceChipLabel(params.excludeDevice, params.edge, params.deviceIndex);
          const gateway = params.gatewayIds.has(params.excludeDevice);
          return {
            key: `exclude_device:${params.edge}:${params.excludeDevice}`,
            label: gateway ? "Clients only" : `Excluding device: ${name}`,
            ariaLabel: `Clear excluded device filter ${name}`,
            onClear: () => params.onPatch({ exclude_device: undefined }),
          };
        })()
      : null;

  const edgeChip = makeNamedChip(params.edge, params.edgeLabelById, {
    keyPrefix: "edge",
    labelPrefix: "Gateway",
    ariaPrefix: "gateway",
    clear: () => params.onPatch(clearGatewayPatch()),
  });
  const sourceChip = escapedSource
    ? {
        key: `source_addr:${escapedSource}`,
        label: `Source IP: ${escapedSource}`,
        ariaLabel: `Clear source address filter ${escapedSource}`,
        onClear: () => params.onPatch({ source_addr: undefined }),
      }
    : null;
  // The panel repeats what is set but has no control of its own there.
  const gatewayTab = params.edgeLabelById.size > 1;
  primaryCandidates.push(gatewayTab ? edgeChip : null, excludeDeviceChip, params.qname.trim() ? null : sourceChip);

  const popoverCandidates: (FilterChipItem | null)[] = [
    gatewayTab ? null : edgeChip,
    params.qname.trim() ? sourceChip : null,
    makeNamedChip(params.bundle, params.bundleLabelById, {
      keyPrefix: "bundle",
      labelPrefix: "Bundle",
      ariaPrefix: "bundle",
      clear: () => params.onPatch({ bundle: undefined }),
    }),
  ];

  const primaryChips = primaryCandidates.filter((c): c is FilterChipItem => c !== null);
  const popoverScopeChips = popoverCandidates.filter((c): c is FilterChipItem => c !== null);
  const qnameChip = buildQnameChip(params.qname, params.match, params.flagged, params.onPatch);
  if (qnameChip) {
    (qnameChip.inPopoverScope ? popoverScopeChips : primaryChips).push(qnameChip.chip);
  }

  return { popoverScopeChips, allChips: [...primaryChips, ...popoverScopeChips] };
}

function renderChips(chips: readonly FilterChipItem[]) {
  return chips.map((chip) => (
    <button
      key={chip.key}
      type="button"
      className="clear-filter"
      aria-label={chip.ariaLabel}
      onClick={chip.onClear}
    >
      {chip.label}
      <X size={13} />
    </button>
  ));
}

function QueriesVolumeChart({
  loading,
  points,
  totals,
  range,
  selectedDecisions,
  visibleTotal,
  zoomed,
  canZoom,
  following,
  onZoom,
}: Readonly<{
  loading: boolean;
  points: readonly ChartPoint[];
  totals: LogTotals | undefined;
  range: TimeSpan;
  selectedDecisions: DecisionValue[];
  visibleTotal: number;
  zoomed: boolean;
  canZoom: boolean;
  following: boolean;
  onZoom: (span: TimeSpan) => void;
}>) {
  if (loading) {
    return (
      <section className="volume" aria-label="Queries over time">
        <div className="scale" aria-hidden="true" />
        <ChartLoading layout="bars" message="Loading query volume…" />
      </section>
    );
  }
  const first = points[0];
  const last = points.at(-1);
  if (!first || (visibleTotal === 0 && !zoomed && !first.expiredBefore && !last?.beforeData)) return null;
  const uneven = first.expiredBefore ?? first.beforeData;
  const max = Math.max(1, ...points.map((p) => p.total ?? 0));
  const time = tickTime(range);
  const ticks = CHART_TICK_SLOTS.map((slot) => {
    const bucket = points[Math.floor((slot * points.length) / 4)];
    const tick = uneven || !bucket ? range.from + ((range.to - range.from) * slot) / 4 : bucket.time;
    return <span key={slot}>{timestamp(tick, time(tick), { inline: true })}</span>;
  });
  let summary = buildChartSummary(totals, range, selectedDecisions, visibleTotal);
  if (last?.expiredBefore) summary = "Query logs expired";
  else if (last?.beforeData) summary = "No query logs yet";

  return (
    <section className="volume" aria-label="Queries over time">
      <div className="scale" aria-hidden="true">
        <span>{fmt(max)}</span>
        <span>{max % 2 === 0 ? fmt(max / 2) : ""}</span>
        <span>0</span>
      </div>
      <ChartBars
        unit="Queries"
        summary={summary}
        zoom={canZoom ? { range, select: onZoom } : undefined}
        points={points}
      />
      <div className={range.hours && !zoomed ? "ticks" : "ticks zoomed"}>
        {ticks}
        <span>{timestamp(range.to, following ? "Now" : time(range.to), { inline: true })}</span>
      </div>
    </section>
  );
}

function LookupCoverageNote({ lookupProvider }: Readonly<{ lookupProvider: string }>) {
  if (!lookupProvider) return null;
  return (
    <div className="log-gap">
      <Note title="Background lookup history depends on edge request tracing">
        <p>
          Background (after-answer) lookup matching relies on retained edge request traces. Queries from gateways with
          tracing disabled or whose trace links have aged out are not included in background matches.
        </p>
      </Note>
    </div>
  );
}

function QueriesNotices({
  validBounds,
  totals,
  totalsError,
  onRetryTotals,
  exportError,
  exportNotice,
  onDismissExportNotice,
  staleFollow,
  lookupProvider,
}: Readonly<{
  validBounds: boolean;
  totals: LogTotals | undefined;
  totalsError: unknown;
  onRetryTotals: () => void;
  exportError: string;
  exportNotice: PartialExportNotice | null;
  onDismissExportNotice: () => void;
  staleFollow: {
    from: string;
    to: string;
    detail: string;
    error: unknown;
    offline: boolean;
    retrying: boolean;
    onRetry: () => void;
  } | null;
  lookupProvider: string;
}>) {
  const staleShown = useAlreadyShown(staleFollow?.error);
  return (
    <>
      {!validBounds && (
        <div className="log-gap" role="alert">
          <Note severity="warning" title="Invalid time interval">
            <p>
              Specify valid RFC 3339 timestamps with UTC <code>Z</code> or an offset where From is earlier than To.
            </p>
          </Note>
        </div>
      )}

      {validBounds && staleFollow && !staleShown && (
        <div className="log-gap" role="alert">
          <Note
            severity="warning"
            title={
              staleFollow.offline
                ? "Follow cannot refresh offline — showing stale results"
                : "Follow refresh failed — showing stale results"
            }
            action={
              <button type="button" className="text-link" disabled={staleFollow.retrying} onClick={staleFollow.onRetry}>
                Retry
              </button>
            }
          >
            <p>
              Showing last successful results for {timestamp(staleFollow.from)} – {timestamp(staleFollow.to)}.{" "}
              {staleFollow.detail}
            </p>
          </Note>
        </div>
      )}

      {validBounds && !staleFollow && (
        <PageReadGap error={totalsError}>
          <ReadErrorNote title="Could not load query totals" error={totalsError} onRetry={onRetryTotals} />
        </PageReadGap>
      )}

      {validBounds && totals && !totals.complete && (
        <div className="log-gap">
          <Note title="Totals cover newest partitions">
            <p>
              Counted newest partitions from {timestamp(totals.from)}. Choose a shorter interval for complete totals.
            </p>
          </Note>
        </div>
      )}

      {validBounds && <LookupCoverageNote lookupProvider={lookupProvider} />}

      {exportError && (
        <div className="log-gap" role="alert">
          <Note severity="warning" title="Could not export queries">
            <p>{exportError}</p>
          </Note>
        </div>
      )}

      {exportNotice && (
        <output className="log-gap">
          <Note
            severity="warning"
            title="Partial query export"
            action={
              <button type="button" className="text-link" onClick={onDismissExportNotice}>
                Dismiss
              </button>
            }
          >
            <p>
              Exported {fmt(exportNotice.exportedCount)}{" "}
              {exportNotice.exportedCount === 1 ? "query" : "queries"}. More matching queries remain past the{" "}
              {MAX_EXPORT_PAGES}-page export limit (next cursor:{" "}
              <code>{escapeControl(exportNotice.nextCursor)}</code>). Narrow the time range or filters to download
              the rest.
            </p>
          </Note>
        </output>
      )}
    </>
  );
}

function buildDeviceFilterPatch(params: {
  id: string;
  device: string;
  excludeDevice: string;
  edge: string;
  severalGateways: boolean;
  edgeOfGateway: ReadonlyMap<string, string>;
  ambiguousIds: ReadonlySet<string>;
}): Partial<LiveFilters> {
  const { id, device, edge, ambiguousIds } = params;
  if (!id) return { device: undefined, exclude_device: undefined };
  if (id.startsWith(CLIENTS_ONLY)) {
    const gateway = id.slice(CLIENTS_ONLY.length);
    if (gateway === params.excludeDevice) return { exclude_device: undefined };
    const scope = params.severalGateways ? { edge: params.edgeOfGateway.get(gateway) } : {};
    return { device: undefined, exclude_device: gateway, ...scope };
  }
  const chosen = decodeDeviceOptionId(id);
  const next = toggledValues(device, chosen.id);
  const elsewhere = ambiguousIds.has(chosen.id) && Boolean(chosen.edge) && edge !== chosen.edge;
  const removed = filterValues(device).includes(chosen.id) && !elsewhere;
  const patch = { device: next, exclude_device: undefined };
  if (removed || !chosen.edge) return patch;
  // An ID that two gateways use means a device only together with its gateway, and a request names one gateway.
  if (elsewhere) return { ...patch, device: chosen.id, edge: chosen.edge };
  if (!edge || edge === chosen.edge) return patch;
  const others = filterValues(device);
  return others.some((other) => ambiguousIds.has(other))
    ? { ...patch, device: chosen.id, edge: undefined }
    : { ...patch, edge: undefined };
}

function buildPopoverFilterPatch(params: {
  kind: FilterKind;
  id: string;
  device: string;
  excludeDevice: string;
  edge: string;
  edges: readonly EdgeView[] | undefined;
  ambiguousIds: ReadonlySet<string>;
  network: string;
  profile: string;
  lookupProvider: string;
  wouldBlock: string;
}): Partial<LiveFilters> | null {
  switch (params.kind) {
    case "device":
      return buildDeviceFilterPatch({
        ...params,
        severalGateways: (params.edges?.length ?? 0) > 1,
        edgeOfGateway: new Map((params.edges ?? []).map((e) => [e.gateway_id ?? "", e.id ?? ""])),
      });
    case "gateway":
      // Devices were chosen on the gateway there was.
      return { edge: !params.id || params.id === params.edge ? undefined : params.id, device: undefined, exclude_device: undefined };
    case "network":
      return { network: toggledValues(params.network, params.id) };
    case "profile":
      return { profile: toggledValues(params.profile, params.id) };
    case "lookup":
      return { lookup_provider: toggledValues(params.lookupProvider, params.id) };
    case "trial":
      return { would_block: !params.id || params.id === params.wouldBlock ? undefined : params.id };
    default:
      return null;
  }
}

function snapshotScopeMatches(
  snap: Pick<FollowSnapshot, "sessionKey" | "listScopeKey" | "totalsScopeKey">,
  sessionKey: string,
  listScopeKey: string,
  totalsScopeKey: string,
): boolean {
  return (
    Boolean(sessionKey) &&
    snap.sessionKey === sessionKey &&
    snap.listScopeKey === listScopeKey &&
    snap.totalsScopeKey === totalsScopeKey
  );
}

function nextFollowFailure(params: {
  current: FollowFailure | null;
  following: boolean;
  compatible: FollowSnapshot | null;
  isFetchNextPageError: boolean;
  sessionKey: string;
  listScopeKey: string;
  totalsScopeKey: string;
  logsError: unknown;
  totalsError: unknown;
  paused: boolean;
}): FollowFailure | null | undefined {
  if (!params.following || !params.compatible || params.isFetchNextPageError) {
    return params.current === null ? undefined : null;
  }
  if (params.logsError || params.totalsError || params.paused) {
    const same =
      params.current !== null &&
      snapshotScopeMatches(params.current, params.sessionKey, params.listScopeKey, params.totalsScopeKey) &&
      params.current.logsError === params.logsError &&
      params.current.totalsError === params.totalsError &&
      params.current.offline === params.paused;
    if (same) return undefined;
    return {
      sessionKey: params.sessionKey,
      listScopeKey: params.listScopeKey,
      totalsScopeKey: params.totalsScopeKey,
      logsError: params.logsError,
      totalsError: params.totalsError,
      offline: params.paused,
    };
  }
  if (
    params.current !== null &&
    !snapshotScopeMatches(params.current, params.sessionKey, params.listScopeKey, params.totalsScopeKey)
  ) {
    return null;
  }
  return undefined;
}

function nextFollowSnapshot(params: {
  current: FollowSnapshot | null;
  sessionKey: string;
  validBounds: boolean;
  listScopeKey: string;
  totalsScopeKey: string;
  from: string;
  to: string;
  activeSpan: TimeSpan;
  logsPlaceholder: boolean;
  logsError: unknown;
  hasLogsData: boolean;
  liveRows: LogRecord[];
  totalsPlaceholder: boolean;
  totalsError: unknown;
  totalsData: LogTotals | undefined;
}): FollowSnapshot | null | undefined {
  if (
    params.current !== null &&
    !snapshotScopeMatches(params.current, params.sessionKey, params.listScopeKey, params.totalsScopeKey)
  ) {
    return null;
  }
  const freshTotals = !params.totalsPlaceholder && !params.totalsError ? (params.totalsData ?? null) : null;
  if (!params.sessionKey || !params.validBounds || params.logsPlaceholder || params.logsError || !params.hasLogsData || !freshTotals) {
    return undefined;
  }
  const same =
    params.current !== null &&
    params.current.from === params.from &&
    params.current.to === params.to &&
    params.current.rows === params.liveRows &&
    params.current.totals === freshTotals;
  if (same) return undefined;
  return {
    sessionKey: params.sessionKey,
    listScopeKey: params.listScopeKey,
    totalsScopeKey: params.totalsScopeKey,
    from: params.from,
    to: params.to,
    activeSpan: params.activeSpan,
    rows: params.liveRows,
    totals: freshTotals,
  };
}

/**
 * A read issued while Follow is on: its signal also aborts once the read, body included, outlasts
 * FOLLOW_READ_LIMIT_MS, so it fails like any other refresh (the stale notice) and the next tick
 * can try again. The time counts from the request, never while a read waits to be sent.
 */
async function followRead<T>(signal: AbortSignal, read: (signal: AbortSignal) => Promise<T>): Promise<T> {
  const controller = new AbortController();
  const stalled = new ApiError(0, "stalled", `Core did not finish answering within ${FOLLOW_READ_LIMIT_MS / 1000} seconds.`);
  const cancel = () => {
    controller.abort(signal.reason);
  };
  const timer = window.setTimeout(() => {
    controller.abort(stalled);
  }, FOLLOW_READ_LIMIT_MS);
  if (signal.aborted) cancel();
  else signal.addEventListener("abort", cancel, { once: true });
  try {
    return await read(controller.signal);
  } catch (e) {
    // However the read ended once stopped (a cancelled fetch, an error status whose body stalled),
    // the stall is what to report.
    throw controller.signal.reason === stalled ? stalled : e;
  } finally {
    window.clearTimeout(timer);
    signal.removeEventListener("abort", cancel);
  }
}

/** Whether a Follow read is fetching, or paused before sending while the browser is offline. */
export function isFollowRefreshInFlight(qc: QueryClient): boolean {
  const pending = (queryKey: readonly unknown[]) =>
    qc.getQueryCache().findAll({ queryKey, type: "active", predicate: (q) => q.state.fetchStatus !== "idle" }).length > 0;
  return pending(qk.logsListPrefix) || pending(qk.logTotalsPrefix);
}

function buildStaleFollowNotice(params: {
  snapshot: FollowSnapshot | null;
  logsError: unknown;
  totalsError: unknown;
  offline: boolean;
  retrying: boolean;
  onRefetchLogs: () => void;
  onRefetchTotals: () => void;
}): {
  from: string;
  to: string;
  detail: string;
  error: unknown;
  offline: boolean;
  retrying: boolean;
  onRetry: () => void;
} | null {
  if (!params.snapshot) return null;
  const errors = [params.logsError, params.totalsError].filter(Boolean);
  const parts: string[] = [];
  if (params.logsError) parts.push(`Queries: ${errorMessage(params.logsError)}`);
  if (params.totalsError) parts.push(`Totals: ${errorMessage(params.totalsError)}`);
  if (params.offline) parts.push("Follow resumes when the browser is back online.");
  return {
    from: params.snapshot.from,
    to: params.snapshot.to,
    detail: parts.join(" · "),
    error: errors.find((e) => !isUnreachable(e)) ?? errors[0],
    offline: params.offline,
    retrying: params.retrying,
    onRetry: () => {
      if (params.logsError) params.onRefetchLogs();
      if (params.totalsError) params.onRefetchTotals();
    },
  };
}

interface ExportSnapshotResult {
  exportTotals: LogTotals;
  collected: LogRecord[];
  cursor: string | null;
}

async function fetchExportSnapshot(
  exportFilter: LiveQueryFilters,
  signal: AbortSignal,
  isActive: () => boolean,
): Promise<ExportSnapshotResult | null> {
  const fetchPage = (cursor?: string) =>
    unwrap(
      client.GET("/api/ui/v1/logs", {
        params: { query: { ...buildLogApiQuery(exportFilter, cursor), limit: 500 } },
        signal,
      }),
    );
  // Use the same click-time filter and window for both requests even as Follow advances.
  const [exportTotals, firstPage] = await Promise.all([
    unwrap(
      client.GET("/api/ui/v1/logs/totals", {
        params: { query: buildLogApiQuery(exportFilter) },
        signal,
      }),
    ),
    fetchPage(),
  ]);
  if (!isActive()) return null;
  const collected = [...firstPage.items];
  let cursor = firstPage.next_cursor ?? null;
  for (let page = 1; cursor && page < MAX_EXPORT_PAGES; page++) {
    if (!isActive()) return null;
    const res = await fetchPage(cursor);
    if (!isActive()) return null;
    collected.push(...res.items);
    cursor = res.next_cursor ?? null;
  }
  return isActive() ? { exportTotals, collected, cursor } : null;
}

function namedLabelMap(items: readonly { id?: string; name?: string }[] | undefined): Map<string, string> {
  const map = new Map<string, string>();
  for (const item of items ?? []) {
    if (item.id) map.set(item.id, escapeControl(item.name || item.id));
  }
  return map;
}

function QueriesToolbar({
  selectedDecisions,
  totals,
  loadingTotals,
  visibleTotal,
  showZoomActions,
  canZoom,
  zoomed,
  onResetZoom,
  onChangeDecisions,
  allChipsCount,
  popoverScopeChips,
  filterGroups,
  popoverSelected,
  onPopoverChange,
  onClearPopover,
  text,
  onTextChange,
  exportDisabled,
  onExport,
}: Readonly<{
  selectedDecisions: DecisionValue[];
  totals: LogTotals | undefined;
  loadingTotals: boolean;
  visibleTotal: number;
  showZoomActions: boolean;
  canZoom: boolean;
  zoomed: boolean;
  onResetZoom: () => void;
  onChangeDecisions: (next: string[]) => void;
  allChipsCount: number;
  popoverScopeChips: readonly FilterChipItem[];
  filterGroups: FilterGroup[];
  popoverSelected: Selections;
  onPopoverChange: (kind: FilterKind, id: string) => void;
  onClearPopover: () => void;
  /** The domain, or the source address in its place. */
  text: string;
  onTextChange: (value: string) => void;
  exportDisabled: boolean;
  onExport: () => void;
}>) {
  return (
    <div className="toolbar">
      <ChartFilters
        className="decisions"
        label="Filter by decision"
        items={DECISIONS}
        selected={selectedDecisions}
        onChange={onChangeDecisions}
        summary={loadingTotals ? (
          <small className="chart-total"><Loading layout="text">Loading query total…</Loading></small>
        ) : (
          <ChartTotal total={totals?.total ?? 0} visible={visibleTotal} />
        )}
      >
        {(id) => {
          const count = loadingTotals ? <Loading layout="text">Loading</Loading> : fmt(totals?.by_decision[id] ?? 0);
          const label = (names[id] ?? id).toLowerCase();
          return (
            <>
              <i className="chart-key" />
              {count} {label}
            </>
          );
        }}
      </ChartFilters>
      <div className="tools">
        {showZoomActions && (
          <div className="zoom-actions">
            <small>{canZoom ? "Drag to zoom" : "1 min minimum"}</small>
            {zoomed && (
              <button type="button" className="text-link" onClick={onResetZoom}>
                Reset zoom
              </button>
            )}
          </div>
        )}
        <Pop label="Filter" active={allChipsCount > 0} trigger={<Funnel size={16} />} buttonClass="tool">
          {popoverScopeChips.length > 0 && <div className="filter-chips">{renderChips(popoverScopeChips)}</div>}
          <FilterPanel
            groups={filterGroups}
            selected={popoverSelected}
            onChange={onPopoverChange}
            clear={onClearPopover}
            search={
              <ListSearch
                className="table-search"
                label="Filter by domain or client IP"
                placeholder="Domain or client IP address"
                value={text}
                onChange={(e) => onTextChange(e.target.value)}
              />
            }
          />
        </Pop>
        <button
          type="button"
          className="tool"
          title="Export matching queries"
          aria-label="Export matching queries"
          disabled={exportDisabled}
          onClick={onExport}
        >
          <Download size={16} />
        </button>
      </div>
    </div>
  );
}

function formatRowLookupTag(r: LogRecord): string | null {
  const inline = (r.has_inline_lookups ?? false) || (r.provider_lookups?.length ?? 0) > 0;
  const bg = (r.has_background_lookups ?? false) || (r.provider_async_lookups?.length ?? 0) > 0;
  if (inline && bg) return "Inline + background lookup";
  if (inline) return "Inline lookup";
  if (bg) return "Background lookup";
  return null;
}

/** Who asked. A device that UniFi doesn't list has no name, so its address and network say which one it was. */
function QueryDevice({
  record,
  devices,
  networks,
}: Readonly<{
  record: LogRecord;
  /** Left out until UniFi's list is read. */
  devices: ReadonlyMap<string, string> | undefined;
  networks: ReadonlyMap<string, string>;
}>) {
  if (!devices) return escapeControl(record.device || record.source_addr);
  const known = record.device ? devices.get(`${record.edge}\0${record.device}`) : undefined;
  if (known) return known;
  const network = record.network ? networks.get(encodeNetworkKey(record.edge, record.network)) : undefined;
  return (
    <>
      Unknown device{" "}
      <small>
        {escapeControl(record.source_addr)}
        {network && ` · ${escapeControl(network)}`}
      </small>
    </>
  );
}

function QueriesResultsTable({
  rows,
  selectedId,
  flagged,
  deviceByMacEdge,
  networks,
  edgeMap,
  rowLink,
  isPending,
  hasError,
  validBounds,
}: Readonly<{
  rows: readonly LogRecord[];
  selectedId?: string;
  flagged: ReadonlySet<string>;
  deviceByMacEdge: ReadonlyMap<string, string> | undefined;
  networks: ReadonlyMap<string, string>;
  edgeMap: ReadonlyMap<string, string>;
  rowLink: (id: string) => LinkProps;
  isPending: boolean;
  hasError: boolean;
  validBounds: boolean;
}>) {
  return (
    <>
      <table aria-label="Queries" className="grid queries">
        <thead>
          <tr>
            <th>Domain</th>
            <th className="col-status">Decision</th>
            <th className="col-secondary">Client</th>
            <th className="col-secondary">Gateway</th>
            <th className="col-time">Time</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((r) => {
            const lookupTag = formatRowLookupTag(r);
            return (
              <ListRow
                key={r.id}
                selected={selectedId === r.id}
                link={rowLink(r.id)}
                icon={Globe}
                name={
                  <>
                    <span title={displayText(r.qname, flagged)}>{displayText(r.qname, flagged)}</span>
                    <small>{escapeControl(r.qtype)}</small>
                    {lookupTag && <small>· {lookupTag}</small>}
                  </>
                }
              >
                <td>
                  <QueryResult record={r} />
                </td>
                <td className="col-secondary">
                  <QueryDevice record={r} devices={deviceByMacEdge} networks={networks} />
                </td>
                <td className="col-secondary">{edgeMap.get(r.edge) ?? escapeControl(r.edge)}</td>
                <td>{relativeTime(r.ts, undefined, { inline: true })}</td>
              </ListRow>
            );
          })}
        </tbody>
      </table>
      {!isPending && !hasError && validBounds && rows.length === 0 && (
        <p className="log-empty">No matching queries in this interval.</p>
      )}
      {isPending && validBounds && rows.length === 0 && <Loading layout="list">Loading queries…</Loading>}
    </>
  );
}

function buildSessionKey(
  signedIn: boolean,
  sessionState: string,
  sessionView: { id?: string } | null | undefined,
  account: { provider?: string; user?: string } | null | undefined,
): string {
  if (!signedIn || sessionState !== "ok") return "";
  return `${sessionView?.id ?? ""}|${account?.provider ?? ""}:${account?.user ?? ""}`;
}

function resolveActiveDeviceKey(
  device: string,
  edge: string,
  deviceIndex: ReturnType<typeof indexKnownDevices>,
): string {
  if (!device) return "";
  if (edge) return encodeDeviceOptionId(edge, device);
  const onlyEdge = deviceIndex.edgeByUnambiguousId.get(device);
  return onlyEdge ? encodeDeviceOptionId(onlyEdge, device) : device;
}

function buildDeviceByMacEdge(devices: readonly KnownDevice[] | undefined): Map<string, string> | undefined {
  return devices && new Map(devices.map((d) => [`${d.edge}\0${d.mac}`, escapeControl(d.name || d.mac)]));
}

function buildPopoverSelected(
  activeDeviceKeys: readonly string[],
  excludeDevice: string,
  edge: string,
  network: string,
  profile: string,
  lookupProvider: string,
  wouldBlock: string,
): Selections {
  const selected: Selections = {};
  if (activeDeviceKeys.length > 0) selected.device = [...activeDeviceKeys];
  else if (excludeDevice) selected.device = [CLIENTS_ONLY + excludeDevice];
  if (edge) selected.gateway = [edge];
  if (network) selected.network = filterValues(network);
  if (profile) selected.profile = filterValues(profile);
  if (lookupProvider) selected.lookup = filterValues(lookupProvider);
  if (wouldBlock) selected.trial = [wouldBlock];
  return selected;
}

function computeVisibleTotal(totals: LogTotals | undefined, selectedDecisions: readonly DecisionValue[]): number {
  if (!totals) return 0;
  if (selectedDecisions.length === 0) return totals.total;
  return selectedDecisions.reduce((sum, id) => sum + (totals.by_decision[id] ?? 0), 0);
}

function buildZoomFilterPatch(win: ResolvedLiveQueryWindow, nextSpan?: TimeSpan): Partial<LiveFilters> | null {
  if (!nextSpan) {
    if (!win.zoomed || !win.parentFrom || !win.parentTo) return null;
    return { from: win.parentFrom, to: win.parentTo, parentFrom: undefined, parentTo: undefined };
  }
  return {
    from: toQueryInstant(nextSpan.from),
    to: toQueryInstant(nextSpan.to),
    parentFrom: win.zoomed ? win.parentFrom : win.from,
    parentTo: win.zoomed ? win.parentTo : win.to,
  };
}

function buildNextQueryFilters(
  filters: LiveFilters | undefined,
  win: ResolvedLiveQueryWindow,
  patch: Partial<LiveFilters>,
): LiveFilters | undefined {
  const windowPatch = win.hasExplicitBounds ? {} : { window: `${win.activeSpan.hours ?? DEFAULT_PRESET_HOURS}h` };
  return cleanLiveFilters({
    ...filters,
    ...windowPatch,
    from: win.from,
    to: win.to,
    ...patch,
  });
}

function buildExportPayload(exportFilter: LiveQueryFilters, result: ExportSnapshotResult) {
  return {
    exported_at: new Date().toISOString(),
    filter: exportFilter,
    totals: result.exportTotals,
    truncated: Boolean(result.cursor),
    ...(result.cursor ? { next_cursor: result.cursor } : {}),
    items: result.collected,
  };
}

function finalizeExportFile(
  exportFilter: LiveQueryFilters,
  result: ExportSnapshotResult,
  notify: (message: string) => void,
  setExportNotice: (notice: PartialExportNotice | null) => void,
) {
  const blob = new Blob([JSON.stringify(buildExportPayload(exportFilter, result), null, 2)], {
    type: "application/json",
  });
  saveBlob(blob, "picket-queries.json");
  if (result.cursor) {
    setExportNotice({ exportedCount: result.collected.length, nextCursor: result.cursor });
    return;
  }
  setExportNotice(null);
  notify(`Exported ${fmt(result.collected.length)} ${result.collected.length === 1 ? "query" : "queries"}`);
}

async function runQueryExport(params: {
  controller: AbortController;
  reqId: number;
  clickMark: SessionMark;
  clickSessionKey: string;
  exportFilter: LiveQueryFilters;
  mountedRef: { current: boolean };
  exportAbortRef: { current: AbortController | null };
  exportSeqRef: { current: number };
  sessionKeyRef: { current: string };
  notify: (message: string) => void;
  setExportError: (message: string) => void;
  setExportNotice: (notice: PartialExportNotice | null) => void;
  setExporting: (exporting: boolean) => void;
}) {
  const {
    controller,
    reqId,
    clickMark,
    clickSessionKey,
    exportFilter,
    mountedRef,
    exportAbortRef,
    exportSeqRef,
    sessionKeyRef,
    notify,
    setExportError,
    setExportNotice,
    setExporting,
  } = params;

  const isActive = () =>
    mountedRef.current &&
    !controller.signal.aborted &&
    exportSeqRef.current === reqId &&
    session.get() === "ok" &&
    session.stillSignedIn(clickMark) &&
    sessionKeyRef.current === clickSessionKey;

  const unsubSession = session.subscribe(() => {
    if (session.get() !== "ok" || !session.stillSignedIn(clickMark)) {
      controller.abort();
    }
  });

  setExportError("");
  setExportNotice(null);
  setExporting(true);
  try {
    const result = await fetchExportSnapshot(exportFilter, controller.signal, isActive);
    if (!result || !isActive()) return;
    finalizeExportFile(exportFilter, result, notify, setExportNotice);
  } catch (e) {
    const stillCurrent = isActive();
    controller.abort();
    if (stillCurrent) setExportError(errorMessage(e));
  } finally {
    unsubSession();
    if (exportAbortRef.current === controller) exportAbortRef.current = null;
    if (mountedRef.current && exportSeqRef.current === reqId) setExporting(false);
  }
}

function useQueryExport(params: {
  validBounds: boolean;
  sessionKey: string;
  listFilter: LiveQueryFilters;
  notify: (message: string) => void;
}) {
  const { validBounds, sessionKey, listFilter, notify } = params;
  const [exporting, setExporting] = useState(false);
  const [exportError, setExportError] = useState("");
  const [exportNotice, setExportNotice] = useState<PartialExportNotice | null>(null);
  const [prevSessionKey, setPrevSessionKey] = useState(sessionKey);
  if (sessionKey !== prevSessionKey) {
    setPrevSessionKey(sessionKey);
    setExporting(false);
    setExportError("");
    setExportNotice(null);
  }

  const mountedRef = useRef(true);
  const exportAbortRef = useRef<AbortController | null>(null);
  const exportSeqRef = useRef(0);
  const sessionKeyRef = useRef(sessionKey);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      exportSeqRef.current += 1;
      exportAbortRef.current?.abort();
      exportAbortRef.current = null;
    };
  }, []);

  useEffect(() => {
    const changed = sessionKeyRef.current !== sessionKey;
    sessionKeyRef.current = sessionKey;
    if (!sessionKey || changed) {
      exportSeqRef.current += 1;
      exportAbortRef.current?.abort();
      exportAbortRef.current = null;
    }
  }, [sessionKey]);

  function startExport() {
    if (!validBounds || !sessionKey) return;
    exportAbortRef.current?.abort();
    const controller = new AbortController();
    exportAbortRef.current = controller;
    const reqId = ++exportSeqRef.current;
    void runQueryExport({
      controller,
      reqId,
      clickMark: session.mark(),
      clickSessionKey: sessionKey,
      exportFilter: listFilter,
      mountedRef,
      exportAbortRef,
      exportSeqRef,
      sessionKeyRef,
      notify,
      setExportError,
      setExportNotice,
      setExporting,
    });
  }

  return {
    exporting,
    exportError: sessionKey ? exportError : "",
    exportNotice: sessionKey ? exportNotice : null,
    dismissExportNotice: () => setExportNotice(null),
    startExport,
  };
}

function followPlaceholderValue<T>(
  enabled: boolean,
  scopeKey: string,
  prev: T | undefined,
  prevQuery: { queryKey: readonly unknown[] } | undefined,
): T | undefined {
  return enabled && matchesNonTimeQueryKey(prevQuery?.queryKey, scopeKey) ? prev : undefined;
}

function useQueryWindowEffects(params: {
  win: ResolvedLiveQueryWindow;
  filters: LiveFilters | undefined;
  following: boolean;
  onRouteChange: (patch: { search?: string; filters?: LiveFilters }, replace?: boolean) => void;
}) {
  const { win, filters, following, onRouteChange } = params;
  const { from, to, activeSpan } = win;
  const scrollFrame = useRef<HTMLDivElement>(null);

  // Pin initial explicit UTC [from, to) into the URL once when omitted so reload keeps exact bounds.
  useEffect(() => {
    if (win.hasExplicitBounds) return;
    const hours = activeSpan.hours ?? DEFAULT_PRESET_HOURS;
    const next = cleanLiveFilters({ ...filters, window: `${hours}h`, from, to });
    onRouteChange({ filters: next }, true);
  }, [win.hasExplicitBounds, activeSpan.hours, filters, from, to, onRouteChange]);

  // Reset scroll to top when the active window changes (e.g. zoom or range change).
  const prevWindowKey = useRef(`${from}:${to}`);
  useEffect(() => {
    const nextKey = `${from}:${to}`;
    if (prevWindowKey.current === nextKey) return;
    prevWindowKey.current = nextKey;
    if (!following && scrollFrame.current) scrollFrame.current.scrollTop = 0;
  }, [from, to, following]);

  return scrollFrame;
}

function QueriesLogsErrorBanner({
  error,
  usingFollowFallback,
  isFetchNextPageError,
  isFetching,
  onRetry,
}: Readonly<{
  error: unknown;
  usingFollowFallback: boolean;
  isFetchNextPageError: boolean;
  isFetching: boolean;
  onRetry: () => void;
}>) {
  if (usingFollowFallback) return null;
  return (
    <PageReadGap error={error}>
      <ReadErrorNote
        severity="critical"
        title={isFetchNextPageError ? "Could not load more queries" : "Could not load queries"}
        error={error}
        retrying={isFetching}
        onRetry={onRetry}
      />
    </PageReadGap>
  );
}

function QueriesPagerFooter({
  rowCount,
  pending,
  failed,
  usingFollowFallback,
  hasNextPage,
  isFetching,
  loadingMore,
  onLoadMore,
}: Readonly<{
  rowCount: number;
  pending: boolean;
  failed: boolean;
  usingFollowFallback: boolean;
  hasNextPage: boolean;
  isFetching: boolean;
  loadingMore: boolean;
  onLoadMore: () => void;
}>) {
  const showMore = !usingFollowFallback && hasNextPage;
  return (
    // eslint-disable-next-line no-restricted-syntax -- the page has a chart and Follow around its scroll frame, which ListPage has no room for
    <footer className="live-pager">
      {(rowCount > 0 || !failed) && (
        <ListCount pending={pending}>
          Showing {fmt(rowCount)} {usingFollowFallback ? "stale " : ""}
          {rowCount === 1 ? "query" : "queries"}
          {showMore ? " (more available)" : ""}
        </ListCount>
      )}
      {showMore && (
        <button
          type="button"
          className="action secondary"
          disabled={isFetching}
          aria-busy={loadingMore}
          onClick={onLoadMore}
        >
          {loadingMore ? "Loading…" : "Load more"}
        </button>
      )}
    </footer>
  );
}

function trimUnfang(value: string): string | undefined {
  return value.trim() ? unfangDomain(value.trim()) : undefined;
}

function canZoomQuerySpan(validBounds: boolean, usingFollowFallback: boolean, span: TimeSpan): boolean {
  return validBounds && !usingFollowFallback && span.to - span.from > SHORTEST_RANGE_MS;
}

function showQueryZoomActions(chartPointCount: number, visibleTotal: number, zoomed: boolean): boolean {
  return zoomed || (chartPointCount > 0 && visibleTotal > 0);
}

function withOptionalDecision(
  scopeFilter: LiveQueryFilters,
  serializedDecision: string | undefined,
): LiveQueryFilters {
  return serializedDecision ? { ...scopeFilter, decision: serializedDecision } : scopeFilter;
}

function applyQueryRoutePatch(
  onRouteChange: (patch: { search?: string; filters?: LiveFilters }, replace?: boolean) => void,
  filters: LiveFilters | undefined,
  win: ResolvedLiveQueryWindow,
  patch: Partial<LiveFilters>,
  options?: { clearSearch?: boolean; replace?: boolean },
) {
  const next = buildNextQueryFilters(filters, win, patch);
  onRouteChange(options?.clearSearch ? { search: "", filters: next } : { filters: next }, options?.replace ?? false);
}

function retryQueryLogs(
  isFetchNextPageError: boolean,
  following: boolean,
  onPauseFollow: () => void,
  fetchNext: () => void,
  refetch: () => void,
) {
  if (!isFetchNextPageError) {
    refetch();
    return;
  }
  if (following) onPauseFollow();
  fetchNext();
}

function loadMoreQueryLogs(following: boolean, onPauseFollow: () => void, fetchNext: () => void) {
  if (following) onPauseFollow();
  fetchNext();
}

function pauseFollowOnScroll(following: boolean, scrollTop: number, onPauseFollow: () => void) {
  if (following && scrollTop > 0) onPauseFollow();
}

function useQueryFollowView(params: {
  followSnapshot: FollowSnapshot | null;
  setFollowSnapshot: (snapshot: FollowSnapshot | null) => void;
  following: boolean;
  sessionKey: string;
  validBounds: boolean;
  listScopeKey: string;
  totalsScopeKey: string;
  from: string;
  to: string;
  activeSpan: TimeSpan;
  logsPlaceholder: boolean;
  logsError: unknown;
  logsFetching: boolean;
  /** Either read is paused before sending because the browser is offline. */
  paused: boolean;
  isFetchNextPageError: boolean;
  hasLogsData: boolean;
  liveRows: LogRecord[];
  totalsPlaceholder: boolean;
  totalsError: unknown;
  totalsFetching: boolean;
  totalsData: LogTotals | undefined;
  onRefetchLogs: () => void;
  onRefetchTotals: () => void;
}) {
  const { followSnapshot, setFollowSnapshot } = params;
  const [followFailure, setFollowFailure] = useState<FollowFailure | null>(null);
  const snapshotUpdate = nextFollowSnapshot({
    current: followSnapshot,
    sessionKey: params.sessionKey,
    validBounds: params.validBounds,
    listScopeKey: params.listScopeKey,
    totalsScopeKey: params.totalsScopeKey,
    from: params.from,
    to: params.to,
    activeSpan: params.activeSpan,
    logsPlaceholder: params.logsPlaceholder,
    logsError: params.logsError,
    hasLogsData: params.hasLogsData,
    liveRows: params.liveRows,
    totalsPlaceholder: params.totalsPlaceholder,
    totalsError: params.totalsError,
    totalsData: params.totalsData,
  });
  if (snapshotUpdate !== undefined) {
    setFollowSnapshot(snapshotUpdate);
  }
  const effectiveSnapshot = snapshotUpdate !== undefined ? snapshotUpdate : followSnapshot;

  const compatible =
    params.following &&
    params.validBounds &&
    effectiveSnapshot !== null &&
    snapshotScopeMatches(effectiveSnapshot, params.sessionKey, params.listScopeKey, params.totalsScopeKey) &&
    // A paused refetch of the verified window (e.g. on focus) cannot confirm it is still current either.
    (effectiveSnapshot.from !== params.from || effectiveSnapshot.to !== params.to || params.paused)
      ? effectiveSnapshot
      : null;

  const failureUpdate = nextFollowFailure({
    current: followFailure,
    following: params.following,
    compatible,
    isFetchNextPageError: params.isFetchNextPageError,
    sessionKey: params.sessionKey,
    listScopeKey: params.listScopeKey,
    totalsScopeKey: params.totalsScopeKey,
    logsError: params.logsError,
    totalsError: params.totalsError,
    paused: params.paused,
  });
  if (failureUpdate !== undefined) {
    setFollowFailure(failureUpdate);
  }
  const effectiveFailure = failureUpdate !== undefined ? failureUpdate : followFailure;

  const usingFollowFallback = Boolean(compatible && !params.isFetchNextPageError && effectiveFailure !== null);
  const fallbackView = usingFollowFallback ? compatible : null;
  const staleFollowNotice = buildStaleFollowNotice({
    snapshot: fallbackView,
    logsError: effectiveFailure?.logsError,
    totalsError: effectiveFailure?.totalsError,
    offline: effectiveFailure?.offline ?? false,
    retrying: params.logsFetching || params.totalsFetching || params.paused,
    onRefetchLogs: params.onRefetchLogs,
    onRefetchTotals: params.onRefetchTotals,
  });

  return {
    usingFollowFallback,
    rows: fallbackView ? fallbackView.rows : params.liveRows,
    displayedSpan: fallbackView ? fallbackView.activeSpan : params.activeSpan,
    displayedTotals: fallbackView ? (fallbackView.totals ?? undefined) : params.totalsData,
    staleFollowNotice,
  };
}

export function LiveQueriesPage({
  selectedId,
  search,
  filters,
  fallbackSpan,
  following,
  onPauseFollow,
  onRouteChange,
  rowLink,
}: Readonly<{
  selectedId?: string;
  search: string;
  filters?: LiveFilters;
  fallbackSpan: TimeSpan;
  following: boolean;
  onPauseFollow: () => void;
  onRouteChange: (patch: { search?: string; filters?: LiveFilters }, replace?: boolean) => void;
  rowLink: (id: string) => LinkProps;
}>) {
  const { signedIn, sessionState, sessionView, account, notify } = useLiveSession();
  const sessionKey = buildSessionKey(signedIn, sessionState, sessionView, account);

  const win = useMemo(() => readLiveQueryWindow(filters, fallbackSpan), [filters, fallbackSpan]);
  const { from, to, validBounds, activeSpan, zoomed } = win;
  const scrollFrame = useQueryWindowEffects({ win, filters, following, onRouteChange });

  const edge = filters?.edge ?? "";
  const device = filters?.device ?? "";
  const excludeDevice = filters?.exclude_device ?? "";
  const sourceAddr = filters?.source_addr ?? "";
  const qname = filters?.qname ?? search;
  const match = parseMatchParam(filters?.match);
  const selectedDecisions = useMemo(() => parseDecisionList(filters?.decision), [filters?.decision]);
  const serializedDecision = useMemo(() => serializeDecisionList(selectedDecisions), [selectedDecisions]);
  const network = filters?.network ?? "";
  const profile = filters?.profile ?? "";
  const bundle = filters?.bundle ?? "";
  const wouldBlock = filters?.would_block ?? "";
  const lookupProvider = filters?.lookup_provider ?? "";

  function updateFilters(patch: Partial<LiveFilters>, options?: { clearSearch?: boolean; replace?: boolean }) {
    applyQueryRoutePatch(onRouteChange, filters, win, patch, options);
  }

  function handleZoom(nextSpan?: TimeSpan) {
    const patch = buildZoomFilterPatch(win, nextSpan);
    if (!patch) return;
    if (nextSpan) onPauseFollow();
    updateFilters(patch, { replace: false });
  }

  const normalizedQname = trimUnfang(qname);
  const scopeFilter = useMemo<LiveQueryFilters>(
    () =>
      buildScopeFilters({
        from,
        to,
        edge,
        device,
        excludeDevice,
        sourceAddr,
        normalizedQname,
        match,
        network,
        profile,
        bundle,
        wouldBlock,
        lookupProvider,
      }),
    [
      from,
      to,
      edge,
      device,
      excludeDevice,
      sourceAddr,
      normalizedQname,
      match,
      network,
      profile,
      bundle,
      wouldBlock,
      lookupProvider,
    ],
  );
  const listFilter = useMemo<LiveQueryFilters>(
    () => withOptionalDecision(scopeFilter, serializedDecision),
    [scopeFilter, serializedDecision],
  );

  const logs = useCoverage().data;
  const edgesQuery = useEdges();
  const bundlesQuery = useEntities("bundles");
  const profilesQuery = useEntities("profiles");
  const lookupsQuery = useEntities("lookup-providers");
  const devicesQuery = useKnownDevices();
  const openAlertsQuery = useOpenAlerts();

  const listScopeKey = useMemo(() => nonTimeFilterSignature(listFilter), [listFilter]);
  const totalsScopeKey = useMemo(() => nonTimeFilterSignature(scopeFilter), [scopeFilter]);
  const [followSnapshot, setFollowSnapshot] = useState<FollowSnapshot | null>(null);
  // Keep the previous window's results only while they are the verified snapshot for this session and
  // scope, so a pending or paused read never shows another scope's or session's results unmarked.
  const followPlaceholder =
    following &&
    followSnapshot !== null &&
    snapshotScopeMatches(followSnapshot, sessionKey, listScopeKey, totalsScopeKey);
  const queryEnabled = validBounds && Boolean(sessionKey);

  // Disable per-tick retries while Follow advances every 3s so transient failures surface immediately
  // instead of being cancelled by the next tick before exponential retry backoff settles.
  const followRetryOption = following ? { retry: false as const } : {};
  // Only reads issued while Follow is on are bounded; ordinary reads may take as long as they need.
  const bounded = <T,>(signal: AbortSignal, read: (signal: AbortSignal) => Promise<T>) =>
    following ? followRead(signal, read) : read(signal);

  const logsQuery = useInfiniteQuery({
    queryKey: qk.logs(listFilter),
    queryFn: ({ pageParam, signal }) =>
      bounded(signal, (readSignal) =>
        unwrap(
          client.GET("/api/ui/v1/logs", {
            params: { query: { ...buildLogApiQuery(listFilter, pageParam), limit: 100 } },
            signal: readSignal,
          }),
        ),
      ),
    initialPageParam: undefined as string | undefined,
    getNextPageParam: (last) => last.next_cursor ?? undefined,
    placeholderData: (prev, prevQuery) => followPlaceholderValue(followPlaceholder, listScopeKey, prev, prevQuery),
    enabled: queryEnabled,
    ...followRetryOption,
  });

  // Fetch totals without `decision` so all five decision counts stay visible while toggling decisions.
  const totalsQuery = useQuery({
    queryKey: qk.logTotals(scopeFilter),
    queryFn: ({ signal }) =>
      bounded(signal, (readSignal) =>
        unwrap(
          client.GET("/api/ui/v1/logs/totals", {
            params: { query: buildLogApiQuery(scopeFilter) },
            signal: readSignal,
          }),
        ),
      ),
    placeholderData: (prev, prevQuery) => followPlaceholderValue(followPlaceholder, totalsScopeKey, prev, prevQuery),
    enabled: queryEnabled,
    ...followRetryOption,
  });

  // Follow switched on for the window already being read (within the same second) joins the read
  // already out or waiting offline, which was set up unbounded and would hold Follow's ticks for as
  // long as it stalls: cancel it and read that window again, bounded.
  const qc = useQueryClient();
  const logsKey = hashKey(qk.logs(listFilter));
  const totalsKey = hashKey(qk.logTotals(scopeFilter));
  const beforeFollow = useRef({ following, logsKey, totalsKey });
  useEffect(() => {
    const before = beforeFollow.current;
    beforeFollow.current = { following, logsKey, totalsKey };
    if (!following || before.following) return;
    const readAgain = (queryKey: readonly unknown[]) => {
      if ((qc.getQueryCache().find({ queryKey, exact: true })?.state.fetchStatus ?? "idle") === "idle") return;
      void qc
        .cancelQueries({ queryKey, exact: true })
        .then(() => qc.refetchQueries({ queryKey, exact: true, type: "active" }));
    };
    if (before.logsKey === logsKey) readAgain(qk.logs(listFilter));
    if (before.totalsKey === totalsKey) readAgain(qk.logTotals(scopeFilter));
  });

  const flagged = useMemo(() => flaggedDomainsOf(openAlertsQuery.data), [openAlertsQuery.data]);
  const liveRows: LogRecord[] = useMemo(
    () => logsQuery.data?.pages.flatMap((p) => p.items) ?? [],
    [logsQuery.data],
  );

  const { usingFollowFallback, rows, displayedSpan, displayedTotals, staleFollowNotice } = useQueryFollowView({
    followSnapshot,
    setFollowSnapshot,
    following,
    sessionKey,
    validBounds,
    listScopeKey,
    totalsScopeKey,
    from,
    to,
    activeSpan,
    logsPlaceholder: logsQuery.isPlaceholderData,
    logsError: logsQuery.error,
    logsFetching: logsQuery.isFetching,
    paused: logsQuery.isPaused || totalsQuery.isPaused,
    isFetchNextPageError: logsQuery.isFetchNextPageError,
    hasLogsData: Boolean(logsQuery.data),
    liveRows,
    totalsPlaceholder: totalsQuery.isPlaceholderData,
    totalsError: totalsQuery.error,
    totalsFetching: totalsQuery.isFetching,
    totalsData: totalsQuery.data,
    onRefetchLogs: () => void logsQuery.refetch({ cancelRefetch: false }),
    onRefetchTotals: () => void totalsQuery.refetch({ cancelRefetch: false }),
  });

  const { exporting, exportError, exportNotice, dismissExportNotice, startExport } = useQueryExport({
    validBounds,
    sessionKey,
    listFilter,
    notify,
  });

  const edgeMap = useMemo(() => namedLabelMap(edgesQuery.data), [edgesQuery.data]);
  const deviceIndex = useMemo(() => indexKnownDevices(devicesQuery.data, edgeMap), [devicesQuery.data, edgeMap]);
  const activeDeviceKeys = useMemo(
    () => filterValues(device).map((id) => resolveActiveDeviceKey(id, edge, deviceIndex)),
    [device, edge, deviceIndex],
  );
  const gatewayIds = useMemo(
    () => new Set((edgesQuery.data ?? []).flatMap((e) => e.gateway_id ?? [])),
    [edgesQuery.data],
  );
  const profileLabelById = useMemo(() => namedLabelMap(profilesQuery.data), [profilesQuery.data]);
  const lookupLabelById = useMemo(() => namedLabelMap(lookupsQuery.data), [lookupsQuery.data]);
  const bundleLabelById = useMemo(() => namedLabelMap(bundlesQuery.data), [bundlesQuery.data]);
  const deviceByMacEdge = useMemo(() => buildDeviceByMacEdge(devicesQuery.data), [devicesQuery.data]);
  const networksQuery = useUnifiNetworks();
  const networks = useMemo(() => networkNames(networksQuery.data), [networksQuery.data]);

  const networkLabelById = useMemo(() => namedLabelMap(networksQuery.data), [networksQuery.data]);

  const filterGroups = useMemo(
    () =>
      buildFilterGroups({
        deviceIndex,
        edgeMap,
        profiles: profilesQuery.data,
        lookups: lookupsQuery.data,
        bundles: bundlesQuery.data,
        edges: edgesQuery.data,
        activeDeviceKeys,
        activeEdge: edge,
        networks: networksQuery.data,
        activeNetworks: filterValues(network),
        activeProfiles: filterValues(profile),
        activeLookups: filterValues(lookupProvider),
        activeTrial: wouldBlock,
      }),
    [
      deviceIndex,
      edgeMap,
      profilesQuery.data,
      lookupsQuery.data,
      bundlesQuery.data,
      edgesQuery.data,
      activeDeviceKeys,
      edge,
      networksQuery.data,
      network,
      profile,
      lookupProvider,
      wouldBlock,
    ],
  );

  const popoverSelected = useMemo(
    () => buildPopoverSelected(activeDeviceKeys, excludeDevice, edge, network, profile, lookupProvider, wouldBlock),
    [activeDeviceKeys, excludeDevice, edge, network, profile, lookupProvider, wouldBlock],
  );

  function handlePopoverFilterChange(kind: FilterKind, id: string) {
    const patch = buildPopoverFilterPatch({
      kind,
      id,
      device,
      excludeDevice,
      edge,
      edges: edgesQuery.data,
      ambiguousIds: deviceIndex.ambiguousIds,
      network,
      profile,
      lookupProvider,
      wouldBlock,
    });
    if (!patch) return;
    if (Object.values(patch).some((value) => value && filterValues(value).length > MAX_FILTER_VALUES)) {
      notify(`Choose at most ${MAX_FILTER_VALUES}`);
      return;
    }
    updateFilters(patch);
  }

  function handleClearPopover() {
    updateFilters(
      {
        edge: undefined,
        device: undefined,
        exclude_device: undefined,
        source_addr: undefined,
        qname: undefined,
        match: undefined,
        network: undefined,
        profile: undefined,
        bundle: undefined,
        would_block: undefined,
        lookup_provider: undefined,
      },
      { clearSearch: true, replace: false },
    );
  }

  const { popoverScopeChips, allChips } = buildActiveChips({
    device,
    excludeDevice,
    network,
    profile,
    lookupProvider,
    wouldBlock,
    edge,
    sourceAddr,
    bundle,
    qname,
    match,
    flagged,
    gatewayIds,
    deviceIndex,
    networkLabelById,
    profileLabelById,
    lookupLabelById,
    bundleLabelById,
    edgeLabelById: edgeMap,
    onPatch: (patch, clearSearch) => updateFilters(patch, { clearSearch, replace: false }),
  });

  const totals = displayedTotals;
  const loadingTotals = queryEnabled && totalsQuery.isLoading && !totals;
  const visibleTotal = useMemo(
    () => computeVisibleTotal(totals, selectedDecisions),
    [totals, selectedDecisions],
  );
  const rejectedFrom = usingFollowFallback ? null : retainedFromOf(totalsQuery.error) ?? retainedFromOf(logsQuery.error);
  // What complete totals count from says how far back logs are kept, however late the oldest one is.
  const retainedFrom = rejectedFrom ?? (totals?.complete ? totals.from : logs?.query_logs.retained_from);
  const chartPoints = useMemo(
    () =>
      validBounds
        ? markBeforeLog(buildQueryChartPoints(totals, displayedSpan, selectedDecisions, retainedFrom), logs?.logs_began)
        : [],
    [validBounds, totals, displayedSpan, selectedDecisions, retainedFrom, logs?.logs_began],
  );
  const fullyExpired = !!chartPoints.at(-1)?.expiredBefore;
  const explained = fullyExpired || !!chartPoints.at(-1)?.beforeData;
  const canZoom = canZoomQuerySpan(validBounds, usingFollowFallback, displayedSpan);

  return (
    <>
      <QueriesToolbar
        selectedDecisions={selectedDecisions}
        totals={totals}
        loadingTotals={loadingTotals}
        visibleTotal={visibleTotal}
        showZoomActions={showQueryZoomActions(chartPoints.length, visibleTotal, zoomed)}
        canZoom={canZoom}
        zoomed={zoomed}
        onResetZoom={() => handleZoom()}
        onChangeDecisions={(next) => updateFilters({ decision: serializeDecisionList(next) }, { replace: false })}
        allChipsCount={allChips.length}
        popoverScopeChips={popoverScopeChips}
        filterGroups={filterGroups}
        popoverSelected={popoverSelected}
        onPopoverChange={handlePopoverFilterChange}
        onClearPopover={handleClearPopover}
        text={qname || sourceAddr}
        onTextChange={(value) => {
          const text = trimUnfang(value);
          const address = text !== undefined && isIpAddress(text);
          // The box shows one of the two. A source address that a link set beside a domain stays.
          const source = address || !qname ? { source_addr: address ? text : undefined } : {};
          updateFilters(
            { qname: address ? undefined : text, match: undefined, ...source },
            { clearSearch: true, replace: true },
          );
        }}
        exportDisabled={exporting || !validBounds}
        onExport={startExport}
      />

      <div className="filter-chips">{renderChips(allChips)}</div>

      <QueriesNotices
        validBounds={validBounds}
        totals={totals}
        totalsError={explained && isRangeNotRetained(totalsQuery.error) ? null : totalsQuery.error}
        onRetryTotals={() => void totalsQuery.refetch()}
        exportError={exportError}
        exportNotice={exportNotice}
        onDismissExportNotice={dismissExportNotice}
        staleFollow={staleFollowNotice}
        lookupProvider={lookupProvider}
      />

      <QueriesLogsErrorBanner
        error={explained && isRangeNotRetained(logsQuery.error) ? null : logsQuery.error}
        usingFollowFallback={usingFollowFallback}
        isFetchNextPageError={logsQuery.isFetchNextPageError}
        isFetching={logsQuery.isFetching}
        onRetry={() =>
          retryQueryLogs(
            logsQuery.isFetchNextPageError,
            following,
            onPauseFollow,
            () => void logsQuery.fetchNextPage(),
            () => void logsQuery.refetch(),
          )
        }
      />

      <div
        className="grid-scroll"
        ref={scrollFrame}
        onScroll={(e) => pauseFollowOnScroll(following, e.currentTarget.scrollTop, onPauseFollow)}
      >
        <QueriesVolumeChart
          loading={loadingTotals}
          points={chartPoints}
          totals={totals}
          range={displayedSpan}
          selectedDecisions={selectedDecisions}
          visibleTotal={visibleTotal}
          zoomed={zoomed}
          canZoom={canZoom}
          following={following && !usingFollowFallback}
          onZoom={(span) => handleZoom(span)}
        />

        <QueriesResultsTable
          rows={rows}
          selectedId={selectedId}
          flagged={flagged}
          deviceByMacEdge={deviceByMacEdge}
          networks={networks}
          edgeMap={edgeMap}
          rowLink={rowLink}
          isPending={logsQuery.isPending}
          hasError={fullyExpired || Boolean(logsQuery.error)}
          validBounds={validBounds}
        />
      </div>

      <QueriesPagerFooter
        rowCount={rows.length}
        pending={queryEnabled && logsQuery.isPending && !usingFollowFallback}
        failed={Boolean(logsQuery.error)}
        usingFollowFallback={usingFollowFallback}
        // From the pages shown: the query itself knows of none while a new window loads behind them.
        hasNextPage={Boolean(logsQuery.data?.pages.at(-1)?.next_cursor)}
        isFetching={logsQuery.isFetching}
        loadingMore={logsQuery.isFetchingNextPage}
        onLoadMore={() => loadMoreQueryLogs(following, onPauseFollow, () => void logsQuery.fetchNextPage())}
      />
    </>
  );
}
