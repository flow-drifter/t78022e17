import { useEffect, useMemo, useRef, useState, type MouseEvent as ReactMouseEvent } from "react";
import { useInfiniteQuery, useQuery } from "@tanstack/react-query";
import { Download, Funnel, Globe, X } from "lucide-react";
import { errorMessage } from "@/api/errors";
import { client, saveBlob, unwrap } from "@/api/http";
import { useOpenAlerts } from "@/api/queries/alerts";
import { useEdges } from "@/api/queries/edges";
import { useEntities } from "@/api/queries/entities";
import { qk } from "@/api/queries/keys";
import { session } from "@/api/session";
import type {
  BundleDef,
  Coverage,
  KnownDevice,
  LogRecord,
  LogTotals,
  LookupProviderDef,
  ProfileDef,
} from "@/api/types";
import { displayText, flaggedDomainsOf, unfangDomain } from "@/lib/defang";
import { escapeControl } from "@/lib/text";
import { ChartBars, type ChartPart, type ChartPoint } from "../../console/charts";
import { ChartFilters, ChartTotal } from "../../console/chart-filters";
import { ListSearch, Note, Pop, State } from "../../console/primitives";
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
import { useLiveSession } from "./provider";

const DECISION_ITEMS = [
  { id: "allow", label: "Allowed", colour: "blue", barColour: "blue-fill" },
  { id: "block", label: "Blocked", colour: "red", barColour: "coral" },
  { id: "refused", label: "Refused", colour: "amber", barColour: "gold" },
  { id: "servfail", label: "Failed", colour: "violet", barColour: "violet" },
  { id: "rewrite", label: "Rewritten", colour: "teal", barColour: "teal" },
] as const;

type DecisionValue = (typeof DECISION_ITEMS)[number]["id"];
type MatchMode = "suffix" | "exact" | "substring";

const DECISION_IDS: readonly DecisionValue[] = DECISION_ITEMS.map((item) => item.id);
const MATCHES: ReadonlySet<string> = new Set<MatchMode>(["suffix", "exact", "substring"]);
const CHART_TICK_SLOTS = [0, 1, 2, 3] as const;
const MAX_EXPORT_PAGES = 10;
const RFC3339_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/;

export const FOLLOW_TICK_MS = 3_000;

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

interface PartialExportNotice {
  exportedCount: number;
  nextCursor: string;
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
  profile?: string;
  bundle?: string;
  would_block?: string;
  lookup_provider?: string;
}

export function snapToSecond(ms: number): number {
  return Math.floor(ms / 1000) * 1000;
}

function toQueryInstant(ms: number): string {
  return new Date(ms).toISOString().replace(/\.000Z$/, "Z");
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
  const pFrom = filters.parentFrom;
  const pTo = filters.parentTo;
  if (pFrom && pTo && isValidBounds(pFrom, pTo)) {
    const pFromMs = Date.parse(pFrom);
    const pToMs = Date.parse(pTo);
    const containsChild =
      pFromMs <= fromMs && toMs <= pToMs && (pFromMs < fromMs || pToMs > toMs);
    if (containsChild) {
      const parentMatchesDuration =
        rawPresetHours !== undefined && pToMs - pFromMs === rawPresetHours * 3_600_000;
      const parentIsRecent =
        nowMs - pToMs <= SHORTEST_RANGE_MS && pToMs <= nowMs + SHORTEST_RANGE_MS;
      const period: TimeSpan = {
        from: pFromMs,
        to: pToMs,
        ...(parentMatchesDuration && parentIsRecent ? { hours: rawPresetHours } : {}),
      };
      return {
        from: rawFrom,
        to: rawTo,
        hasExplicitBounds: true,
        validBounds: true,
        activeSpan: { from: fromMs, to: toMs },
        period,
        ...(parentMatchesDuration ? { presetHours: rawPresetHours } : {}),
        zoomed: true,
        parentFrom: pFrom,
        parentTo: pTo,
      };
    }
  }

  const matchesDuration =
    rawPresetHours !== undefined && toMs - fromMs === rawPresetHours * 3_600_000;
  const isRecent = nowMs - toMs <= SHORTEST_RANGE_MS && toMs <= nowMs + SHORTEST_RANGE_MS;
  const span: TimeSpan = {
    from: fromMs,
    to: toMs,
    ...(matchesDuration && isRecent ? { hours: rawPresetHours } : {}),
  };
  return {
    from: rawFrom,
    to: rawTo,
    hasExplicitBounds: true,
    validBounds: true,
    activeSpan: span,
    period: span,
    ...(matchesDuration ? { presetHours: rawPresetHours } : {}),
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

function decisionTone(decision: string): string {
  if (decision === "block") return "red";
  if (decision === "allow") return "green";
  if (decision === "rewrite") return "blue";
  return "amber";
}

function parseMatchParam(raw: string | undefined): MatchMode {
  return raw && MATCHES.has(raw) ? (raw as MatchMode) : "suffix";
}

function shouldSelectLiveRow(event: ReactMouseEvent<HTMLTableRowElement>): boolean {
  if (!(event.target instanceof Element)) return true;
  return event.currentTarget.contains(event.target) && !event.target.closest("a, button");
}

function coverageWarning(
  coverage: Coverage | undefined,
  from: string,
  to: string,
): { severity: "warning"; title: string; retained: string; outside: boolean } | null {
  if (!coverage || !isValidBounds(from, to)) return null;
  const fromMs = Date.parse(from);
  const toMs = Date.parse(to);
  const retainedStr = coverage.query_logs.retained_from;
  const retentionS = coverage.query_logs.retention_s;
  const retainedMs = retainedStr ? Date.parse(retainedStr) : Number.NaN;
  // Prefer Core's server-clock `retained_from`; fall back to `retention_s` only when absent.
  let floorMs: number | null = null;
  if (!Number.isNaN(retainedMs)) {
    floorMs = retainedMs;
  } else if (typeof retentionS === "number" && retentionS > 0) {
    floorMs = Date.now() - retentionS * 1000;
  }
  if (floorMs === null) return null;
  const floorIso =
    !Number.isNaN(retainedMs) && retainedStr
      ? retainedStr
      : new Date(floorMs).toISOString().replace(/\.\d{3}Z$/, "Z");
  if (toMs <= floorMs) {
    return {
      severity: "warning",
      title: "Selected interval outside retained query logs",
      retained: floorIso,
      outside: true,
    };
  }
  if (fromMs < floorMs || (typeof retentionS === "number" && retentionS > 0 && toMs - fromMs > retentionS * 1000)) {
    return {
      severity: "warning",
      title: "Partial query log coverage",
      retained: floorIso,
      outside: false,
    };
  }
  return null;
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
  for (const item of DECISION_ITEMS) {
    if (active && !active.has(item.id)) continue;
    const count = counts[item.id] ?? 0;
    parts.push([item.barColour, count, item.label]);
    total += count;
  }
  return { parts, total };
}

function buildQueryChartPoints(
  totals: LogTotals | undefined,
  range: TimeSpan,
  selectedDecisions: readonly DecisionValue[],
): ChartPoint[] {
  if (!totals || totals.over_time.length === 0 || !Number.isFinite(totals.step_s) || totals.step_s <= 0) {
    return [];
  }
  const stepMs = totals.step_s * 1000;
  const active = selectedDecisions.length > 0 ? new Set<string>(selectedDecisions) : null;
  const buckets = new Map<number, Record<string, number>>();
  for (const line of totals.over_time) {
    addLineToBuckets(buckets, line, range.to);
  }
  const sortedTimes = [...buckets.keys()].sort((a, b) => a - b);
  const points: ChartPoint[] = [];
  for (const tSec of sortedTimes) {
    const rawStart = tSec * 1000;
    const time = Math.max(range.from, rawStart);
    const end = Math.min(range.to, rawStart + stepMs);
    if (end <= time) continue;
    const { parts, total } = buildDecisionParts(buckets.get(tSec) ?? {}, active);
    points.push({ time, end, total, parts });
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
  activeId: string,
  activeFallback?: FilterGroup["options"][number],
): FilterGroup["options"] {
  const options: FilterGroup["options"] = [];
  const seen = new Set<string>();
  for (const item of items ?? []) {
    const option = toOption(item);
    if (!option || seen.has(option.id)) continue;
    seen.add(option.id);
    options.push(option);
  }
  if (activeId && !seen.has(activeId)) {
    options.push(activeFallback ?? { id: activeId, text: activeId, label: escapeControl(activeId) });
  }
  return options;
}

function buildFilterGroups(params: {
  deviceIndex: DeviceInventoryIndex;
  edgeMap: ReadonlyMap<string, string>;
  profiles: ProfileDef[] | undefined;
  lookups: LookupProviderDef[] | undefined;
  bundles: BundleDef[] | undefined;
  activeDeviceKey: string;
  activeDevice: string;
  activeEdge: string;
  activeProfile: string;
  activeLookup: string;
  activeTrial: string;
}): FilterGroup[] {
  const activeTrialIds = collectActiveTrialIds(params.profiles, params.bundles);
  const trialBundles = (params.bundles ?? []).filter((b) => Boolean(b.id && activeTrialIds.has(b.id)));
  const activeBundle = params.activeTrial
    ? (params.bundles ?? []).find((b) => b.id === params.activeTrial)
    : undefined;
  const endedTrialFallback = params.activeTrial
    ? {
        id: params.activeTrial,
        text: `${activeBundle?.name ?? ""} ${params.activeTrial}`,
        label: `${escapeControl(activeBundle?.name || params.activeTrial)} (ended)`,
      }
    : undefined;

  const activeDeviceFallback = params.activeDeviceKey
    ? {
        id: params.activeDeviceKey,
        text: `${params.activeDevice} ${params.activeEdge}`.trim(),
        label: params.activeEdge
          ? `${escapeControl(params.activeDevice)} (${params.edgeMap.get(params.activeEdge) ?? escapeControl(params.activeEdge)})`
          : escapeControl(params.activeDevice),
      }
    : undefined;

  return [
    {
      kind: "device",
      mode: "single",
      options: collectFilterOptions(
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
        params.activeDeviceKey,
        activeDeviceFallback,
      ),
    },
    {
      kind: "profile",
      mode: "single",
      options: collectFilterOptions(
        params.profiles,
        (p) => namedFilterOption(p.id, p.name),
        params.activeProfile,
      ),
    },
    {
      kind: "lookup",
      mode: "single",
      options: collectFilterOptions(
        params.lookups,
        (p) => namedFilterOption(p.id, p.name, p.module),
        params.activeLookup,
      ),
    },
    {
      kind: "trial",
      mode: "single",
      options: collectFilterOptions(
        trialBundles,
        (b) => namedFilterOption(b.id, b.name),
        params.activeTrial,
        endedTrialFallback,
      ),
    },
  ];
}

interface FilterChipItem {
  key: string;
  label: string;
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
  profile: string;
  lookupProvider: string;
  wouldBlock: string;
  edge: string;
  sourceAddr: string;
  bundle: string;
  qname: string;
  match: MatchMode;
  flagged: ReadonlySet<string>;
  deviceIndex: DeviceInventoryIndex;
  profileLabelById: ReadonlyMap<string, string>;
  lookupLabelById: ReadonlyMap<string, string>;
  bundleLabelById: ReadonlyMap<string, string>;
  edgeLabelById: ReadonlyMap<string, string>;
  onPatch: (patch: Partial<LiveFilters>, clearSearch?: boolean) => void;
}): { popoverScopeChips: FilterChipItem[]; allChips: FilterChipItem[] } {
  const deviceChip = params.device
    ? (() => {
        const name = resolveDeviceChipLabel(params.device, params.edge, params.deviceIndex);
        return {
          key: `device:${params.edge}:${params.device}`,
          label: `Device: ${name}`,
          ariaLabel: `Clear device filter ${name}`,
          onClear: () => params.onPatch({ device: undefined }),
        };
      })()
    : null;

  const primaryCandidates = [
    deviceChip,
    makeNamedChip(params.profile, params.profileLabelById, {
      keyPrefix: "profile",
      labelPrefix: "Profile",
      ariaPrefix: "profile",
      clear: () => params.onPatch({ profile: undefined }),
    }),
    makeNamedChip(params.lookupProvider, params.lookupLabelById, {
      keyPrefix: "lookup",
      labelPrefix: "Lookup",
      ariaPrefix: "lookup",
      clear: () => params.onPatch({ lookup_provider: undefined }),
    }),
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
    ...(params.device && params.deviceIndex.ambiguousIds.has(params.device) ? { device: undefined } : {}),
    ...(params.excludeDevice && params.deviceIndex.ambiguousIds.has(params.excludeDevice)
      ? { exclude_device: undefined }
      : {}),
  });
  const excludeDeviceChip =
    !params.device && params.excludeDevice
      ? (() => {
          const name = resolveDeviceChipLabel(params.excludeDevice, params.edge, params.deviceIndex);
          return {
            key: `exclude_device:${params.edge}:${params.excludeDevice}`,
            label: `Excluding device: ${name}`,
            ariaLabel: `Clear excluded device filter ${name}`,
            onClear: () => params.onPatch({ exclude_device: undefined }),
          };
        })()
      : null;

  const popoverCandidates: (FilterChipItem | null)[] = [
    makeNamedChip(params.edge, params.edgeLabelById, {
      keyPrefix: "edge",
      labelPrefix: "Gateway",
      ariaPrefix: "gateway",
      clear: () => params.onPatch(clearGatewayPatch()),
    }),
    excludeDeviceChip,
    escapedSource
      ? {
          key: `source_addr:${escapedSource}`,
          label: `Source IP: ${escapedSource}`,
          ariaLabel: `Clear source address filter ${escapedSource}`,
          onClear: () => params.onPatch({ source_addr: undefined }),
        }
      : null,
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
  points: readonly ChartPoint[];
  totals: LogTotals | undefined;
  range: TimeSpan;
  selectedDecisions: readonly DecisionValue[];
  visibleTotal: number;
  zoomed: boolean;
  canZoom: boolean;
  following: boolean;
  onZoom: (span: TimeSpan) => void;
}>) {
  if (points.length === 0 || (visibleTotal === 0 && !zoomed)) return null;
  const max = Math.max(1, ...points.map((p) => p.total ?? 0));
  const time = tickTime(range);
  const ticks = CHART_TICK_SLOTS.map((slot) => {
    const idx = Math.min(points.length - 1, Math.floor((slot * points.length) / 4));
    const pt = points[idx];
    return pt ? { key: `tick-${slot}-${pt.time}`, time: pt.time } : null;
  }).filter((tick): tick is { key: string; time: number } => tick !== null);
  const summary = buildChartSummary(totals, range, selectedDecisions, visibleTotal);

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
        {ticks.map((tick) => (
          <span key={tick.key}>{timestamp(tick.time, time(tick.time), { inline: true })}</span>
        ))}
        <span>{timestamp(range.to, following ? "Now" : time(range.to), { inline: true })}</span>
      </div>
    </section>
  );
}

function QueriesNotices({
  validBounds,
  totals,
  totalsError,
  onRetryTotals,
  covNote,
  exportError,
  exportNotice,
  onDismissExportNotice,
  staleFollow,
}: Readonly<{
  validBounds: boolean;
  totals: LogTotals | undefined;
  totalsError: unknown;
  onRetryTotals: () => void;
  covNote: ReturnType<typeof coverageWarning>;
  exportError: string;
  exportNotice: PartialExportNotice | null;
  onDismissExportNotice: () => void;
  staleFollow: {
    from: string;
    to: string;
    detail: string;
    onRetry: () => void;
  } | null;
}>) {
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

      {validBounds && staleFollow && (
        <div className="log-gap" role="alert">
          <Note
            severity="warning"
            title="Follow refresh failed — showing stale results"
            action={
              <button type="button" className="text-link" onClick={staleFollow.onRetry}>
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

      {validBounds && !staleFollow && totalsError ? (
        <div className="log-gap" role="alert">
          <Note
            severity="warning"
            title="Could not load query totals"
            action={
              <button type="button" className="text-link" onClick={onRetryTotals}>
                Retry
              </button>
            }
          >
            <p>{errorMessage(totalsError)}</p>
          </Note>
        </div>
      ) : null}

      {validBounds && totals && !totals.complete && (
        <div className="log-gap">
          <Note title="Totals cover newest partitions">
            <p>
              Counted newest partitions from {timestamp(totals.from)}. Choose a shorter interval for complete totals.
            </p>
          </Note>
        </div>
      )}

      {covNote && (
        <div className="log-gap">
          <Note severity={covNote.severity} title={covNote.title}>
            <p>
              Retained query logs start at {timestamp(covNote.retained)}.{" "}
              {covNote.outside ? "Earlier records have expired." : "Queries before that instant have expired."}
            </p>
          </Note>
        </div>
      )}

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

export function LiveQueriesPage({
  selectedId,
  search,
  filters,
  fallbackSpan,
  following,
  onPauseFollow,
  onRouteChange,
  rowLink,
  selectRow,
}: Readonly<{
  selectedId?: string;
  search: string;
  filters?: LiveFilters;
  fallbackSpan: TimeSpan;
  following: boolean;
  onPauseFollow: () => void;
  onRouteChange: (patch: { search?: string; filters?: LiveFilters }, replace?: boolean) => void;
  rowLink: (id: string) => LinkProps;
  selectRow: (id: string) => void;
}>) {
  const { signedIn, sessionState, sessionView, account, notify } = useLiveSession();
  const sessionKey =
    signedIn && sessionState === "ok"
      ? `${sessionView?.id ?? ""}|${account?.provider ?? ""}:${account?.user ?? ""}`
      : "";

  const [exporting, setExporting] = useState(false);
  const [exportError, setExportError] = useState("");
  const [exportNotice, setExportNotice] = useState<PartialExportNotice | null>(null);
  const [followSnapshot, setFollowSnapshot] = useState<FollowSnapshot | null>(null);
  const [prevSessionKey, setPrevSessionKey] = useState(sessionKey);
  if (sessionKey !== prevSessionKey) {
    setPrevSessionKey(sessionKey);
    if (exporting) setExporting(false);
    if (exportError) setExportError("");
    if (exportNotice) setExportNotice(null);
  }
  const scrollFrame = useRef<HTMLDivElement>(null);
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

  const win = useMemo(() => readLiveQueryWindow(filters, fallbackSpan), [filters, fallbackSpan]);
  const { from, to, validBounds, activeSpan, zoomed } = win;

  // Pin initial explicit UTC [from, to) into the URL once when omitted so reload keeps exact bounds.
  useEffect(() => {
    if (win.hasExplicitBounds) return;
    const hours = activeSpan.hours ?? DEFAULT_PRESET_HOURS;
    const next = cleanLiveFilters({
      ...filters,
      window: `${hours}h`,
      from,
      to,
    });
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

  const edge = filters?.edge ?? "";
  const device = filters?.device ?? "";
  const excludeDevice = filters?.exclude_device ?? "";
  const sourceAddr = filters?.source_addr ?? "";
  const qname = filters?.qname ?? search;
  const match = parseMatchParam(filters?.match);
  const selectedDecisions = useMemo(() => parseDecisionList(filters?.decision), [filters?.decision]);
  const serializedDecision = useMemo(() => serializeDecisionList(selectedDecisions), [selectedDecisions]);
  const profile = filters?.profile ?? "";
  const bundle = filters?.bundle ?? "";
  const wouldBlock = filters?.would_block ?? "";
  const lookupProvider = filters?.lookup_provider ?? "";

  function updateFilters(patch: Partial<LiveFilters>, options?: { clearSearch?: boolean; replace?: boolean }) {
    const merged: LiveFilters = {
      ...filters,
      ...(win.hasExplicitBounds ? {} : { window: `${activeSpan.hours ?? DEFAULT_PRESET_HOURS}h` }),
      from,
      to,
      ...patch,
    };
    const next = cleanLiveFilters(merged);
    onRouteChange(options?.clearSearch ? { search: "", filters: next } : { filters: next }, options?.replace ?? false);
  }

  function handleZoom(nextSpan?: TimeSpan) {
    if (!nextSpan) {
      if (!win.zoomed || !win.parentFrom || !win.parentTo) return;
      updateFilters(
        {
          from: win.parentFrom,
          to: win.parentTo,
          parentFrom: undefined,
          parentTo: undefined,
        },
        { replace: false },
      );
      return;
    }
    onPauseFollow();
    const baseParentFrom = win.zoomed ? win.parentFrom : win.from;
    const baseParentTo = win.zoomed ? win.parentTo : win.to;
    updateFilters(
      {
        from: toQueryInstant(nextSpan.from),
        to: toQueryInstant(nextSpan.to),
        parentFrom: baseParentFrom,
        parentTo: baseParentTo,
      },
      { replace: false },
    );
  }

  const normalizedQname = qname.trim() ? unfangDomain(qname.trim()) : undefined;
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
        profile,
        bundle,
        wouldBlock,
        lookupProvider,
      }),
    [from, to, edge, device, excludeDevice, sourceAddr, normalizedQname, match, profile, bundle, wouldBlock, lookupProvider],
  );
  const listFilter = useMemo<LiveQueryFilters>(
    () => (serializedDecision ? { ...scopeFilter, decision: serializedDecision } : scopeFilter),
    [scopeFilter, serializedDecision],
  );

  const coverageQuery = useQuery({
    queryKey: qk.coverage,
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/coverage", { signal })),
  });
  const edgesQuery = useEdges();
  const bundlesQuery = useEntities("bundles");
  const profilesQuery = useEntities("profiles");
  const lookupsQuery = useEntities("lookup-providers");
  const devicesQuery = useQuery({
    queryKey: qk.knownDevices,
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/unifi/known-devices", { signal })),
  });
  const openAlertsQuery = useOpenAlerts();

  const listScopeKey = useMemo(() => nonTimeFilterSignature(listFilter), [listFilter]);
  const totalsScopeKey = useMemo(() => nonTimeFilterSignature(scopeFilter), [scopeFilter]);

  const logsQuery = useInfiniteQuery({
    queryKey: qk.logs(listFilter),
    queryFn: ({ pageParam, signal }) =>
      unwrap(
        client.GET("/api/ui/v1/logs", {
          params: { query: { ...buildLogApiQuery(listFilter, pageParam), limit: 100 } },
          signal,
        }),
      ),
    initialPageParam: undefined as string | undefined,
    getNextPageParam: (last) => last.next_cursor ?? undefined,
    placeholderData:
      following && sessionKey
        ? (prev, prevQuery) => (matchesNonTimeQueryKey(prevQuery?.queryKey, listScopeKey) ? prev : undefined)
        : undefined,
    enabled: validBounds && Boolean(sessionKey),
  });

  // Fetch totals without `decision` so all five decision counts stay visible while toggling decisions.
  const totalsQuery = useQuery({
    queryKey: qk.logTotals(scopeFilter),
    queryFn: ({ signal }) =>
      unwrap(
        client.GET("/api/ui/v1/logs/totals", {
          params: { query: buildLogApiQuery(scopeFilter) },
          signal,
        }),
      ),
    placeholderData:
      following && sessionKey
        ? (prev, prevQuery) => (matchesNonTimeQueryKey(prevQuery?.queryKey, totalsScopeKey) ? prev : undefined)
        : undefined,
    enabled: validBounds && Boolean(sessionKey),
  });

  const flagged = useMemo(() => flaggedDomainsOf(openAlertsQuery.data), [openAlertsQuery.data]);
  const liveRows: LogRecord[] = useMemo(
    () => logsQuery.data?.pages.flatMap((p) => p.items) ?? [],
    [logsQuery.data],
  );

  // Clear or update the last successful view for transient Follow failures within the exact same
  // session and non-time scope, never pairing rows and totals from different time bounds.
  if (
    followSnapshot !== null &&
    (!sessionKey ||
      followSnapshot.sessionKey !== sessionKey ||
      followSnapshot.listScopeKey !== listScopeKey ||
      followSnapshot.totalsScopeKey !== totalsScopeKey)
  ) {
    setFollowSnapshot(null);
  } else if (
    sessionKey &&
    validBounds &&
    !logsQuery.isPlaceholderData &&
    !logsQuery.error &&
    logsQuery.data
  ) {
    const freshTotals =
      !totalsQuery.isPlaceholderData && !totalsQuery.error ? (totalsQuery.data ?? null) : null;
    if (
      freshTotals !== null &&
      (followSnapshot === null ||
        followSnapshot.from !== from ||
        followSnapshot.to !== to ||
        followSnapshot.rows !== liveRows ||
        followSnapshot.totals !== freshTotals)
    ) {
      setFollowSnapshot({
        sessionKey,
        listScopeKey,
        totalsScopeKey,
        from,
        to,
        activeSpan,
        rows: liveRows,
        totals: freshTotals,
      });
    }
  }

  const compatibleFollowSnapshot =
    following &&
    sessionKey &&
    followSnapshot?.sessionKey === sessionKey &&
    followSnapshot.listScopeKey === listScopeKey &&
    followSnapshot.totalsScopeKey === totalsScopeKey &&
    (followSnapshot.from !== from || followSnapshot.to !== to)
      ? followSnapshot
      : null;

  const usingFollowFallback = Boolean(
    compatibleFollowSnapshot &&
      !logsQuery.isFetchNextPageError &&
      (Boolean(logsQuery.error) || Boolean(totalsQuery.error)),
  );

  const rows = usingFollowFallback && compatibleFollowSnapshot ? compatibleFollowSnapshot.rows : liveRows;
  const displayedSpan =
    usingFollowFallback && compatibleFollowSnapshot ? compatibleFollowSnapshot.activeSpan : activeSpan;
  const displayedTotals =
    usingFollowFallback && compatibleFollowSnapshot
      ? (compatibleFollowSnapshot.totals ?? undefined)
      : totalsQuery.data;

  let staleFollowNotice: { from: string; to: string; detail: string; onRetry: () => void } | null = null;
  if (usingFollowFallback && compatibleFollowSnapshot) {
    const parts: string[] = [];
    if (logsQuery.error) parts.push(`Queries: ${errorMessage(logsQuery.error)}`);
    if (totalsQuery.error) parts.push(`Totals: ${errorMessage(totalsQuery.error)}`);
    staleFollowNotice = {
      from: compatibleFollowSnapshot.from,
      to: compatibleFollowSnapshot.to,
      detail: parts.join(" · "),
      onRetry: () => {
        if (logsQuery.error) void logsQuery.refetch();
        if (totalsQuery.error) void totalsQuery.refetch();
      },
    };
  }

  const edgeMap = useMemo(
    () => new Map((edgesQuery.data ?? []).map((e) => [e.id ?? "", escapeControl(e.name || e.id || "")])),
    [edgesQuery.data],
  );
  const deviceIndex = useMemo(
    () => indexKnownDevices(devicesQuery.data, edgeMap),
    [devicesQuery.data, edgeMap],
  );
  const activeDeviceKey = useMemo(() => {
    if (!device) return "";
    if (edge) return encodeDeviceOptionId(edge, device);
    const onlyEdge = deviceIndex.edgeByUnambiguousId.get(device);
    return onlyEdge ? encodeDeviceOptionId(onlyEdge, device) : device;
  }, [device, edge, deviceIndex]);
  const profileLabelById = useMemo(() => {
    const map = new Map<string, string>();
    for (const p of profilesQuery.data ?? []) {
      if (p.id) map.set(p.id, escapeControl(p.name || p.id));
    }
    return map;
  }, [profilesQuery.data]);
  const lookupLabelById = useMemo(() => {
    const map = new Map<string, string>();
    for (const p of lookupsQuery.data ?? []) {
      if (p.id) map.set(p.id, escapeControl(p.name || p.id));
    }
    return map;
  }, [lookupsQuery.data]);
  const bundleLabelById = useMemo(() => {
    const map = new Map<string, string>();
    for (const b of bundlesQuery.data ?? []) {
      if (b.id) map.set(b.id, escapeControl(b.name || b.id));
    }
    return map;
  }, [bundlesQuery.data]);
  const deviceByMacEdge = useMemo(() => {
    const map = new Map<string, string>();
    for (const d of devicesQuery.data ?? []) {
      if (d.name) map.set(`${d.edge}\0${d.mac}`, escapeControl(d.name));
    }
    return map;
  }, [devicesQuery.data]);

  const filterGroups = useMemo(
    () =>
      buildFilterGroups({
        deviceIndex,
        edgeMap,
        profiles: profilesQuery.data,
        lookups: lookupsQuery.data,
        bundles: bundlesQuery.data,
        activeDeviceKey,
        activeDevice: device,
        activeEdge: edge,
        activeProfile: profile,
        activeLookup: lookupProvider,
        activeTrial: wouldBlock,
      }),
    [
      deviceIndex,
      edgeMap,
      profilesQuery.data,
      lookupsQuery.data,
      bundlesQuery.data,
      activeDeviceKey,
      device,
      edge,
      profile,
      lookupProvider,
      wouldBlock,
    ],
  );

  const popoverSelected: Selections = useMemo(
    () => ({
      ...(activeDeviceKey ? { device: [activeDeviceKey] } : {}),
      ...(profile ? { profile: [profile] } : {}),
      ...(lookupProvider ? { lookup: [lookupProvider] } : {}),
      ...(wouldBlock ? { trial: [wouldBlock] } : {}),
    }),
    [activeDeviceKey, profile, lookupProvider, wouldBlock],
  );

  function handlePopoverFilterChange(kind: FilterKind, id: string) {
    if (kind === "device") {
      if (!id || id === activeDeviceKey) {
        updateFilters({ device: undefined });
        return;
      }
      const decoded = decodeDeviceOptionId(id);
      const isAmbiguous = deviceIndex.ambiguousIds.has(decoded.id);
      const nextEdgePatch: Partial<LiveFilters> =
        decoded.edge && (isAmbiguous || (edge && edge !== decoded.edge))
          ? { edge: decoded.edge }
          : {};
      updateFilters({
        device: decoded.id,
        exclude_device: undefined,
        ...nextEdgePatch,
      });
    } else if (kind === "profile") {
      updateFilters({ profile: !id || id === profile ? undefined : id });
    } else if (kind === "lookup") {
      updateFilters({ lookup_provider: !id || id === lookupProvider ? undefined : id });
    } else if (kind === "trial") {
      updateFilters({ would_block: !id || id === wouldBlock ? undefined : id });
    }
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
    profile,
    lookupProvider,
    wouldBlock,
    edge,
    sourceAddr,
    bundle,
    qname,
    match,
    flagged,
    deviceIndex,
    profileLabelById,
    lookupLabelById,
    bundleLabelById,
    edgeLabelById: edgeMap,
    onPatch: (patch, clearSearch) => updateFilters(patch, { clearSearch, replace: false }),
  });

  const totals = displayedTotals;
  const scopeTotal = totals?.total ?? 0;
  const visibleTotal = useMemo(() => {
    if (!totals) return 0;
    if (selectedDecisions.length === 0) return totals.total;
    return selectedDecisions.reduce((sum, id) => sum + (totals.by_decision[id] ?? 0), 0);
  }, [totals, selectedDecisions]);

  const chartPoints = useMemo(
    () => (validBounds ? buildQueryChartPoints(totals, displayedSpan, selectedDecisions) : []),
    [validBounds, totals, displayedSpan, selectedDecisions],
  );
  const canZoom = validBounds && !usingFollowFallback && displayedSpan.to - displayedSpan.from > SHORTEST_RANGE_MS;
  const covNote = coverageWarning(coverageQuery.data, from, to);

  async function handleExport() {
    if (!validBounds || !sessionKey) return;
    exportAbortRef.current?.abort();
    const controller = new AbortController();
    exportAbortRef.current = controller;
    const reqId = ++exportSeqRef.current;
    const clickMark = session.mark();
    const clickSessionKey = sessionKey;
    const exportFilter = listFilter;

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
      const fetchPage = (cursor?: string) =>
        unwrap(
          client.GET("/api/ui/v1/logs", {
            params: { query: { ...buildLogApiQuery(exportFilter, cursor), limit: 500 } },
            signal: controller.signal,
          }),
        );
      // Use the same click-time filter and window for both requests even as Follow advances.
      const [exportTotals, firstPage] = await Promise.all([
        unwrap(
          client.GET("/api/ui/v1/logs/totals", {
            params: { query: buildLogApiQuery(exportFilter) },
            signal: controller.signal,
          }),
        ),
        fetchPage(),
      ]);
      if (!isActive()) return;
      const collected = [...firstPage.items];
      let cursor = firstPage.next_cursor;
      for (let page = 1; cursor && page < MAX_EXPORT_PAGES; page++) {
        if (!isActive()) return;
        const res = await fetchPage(cursor);
        if (!isActive()) return;
        collected.push(...res.items);
        cursor = res.next_cursor;
      }
      if (!isActive()) return;
      const truncated = Boolean(cursor);
      const payload = {
        exported_at: new Date().toISOString(),
        filter: exportFilter,
        totals: exportTotals,
        truncated,
        ...(cursor ? { next_cursor: cursor } : {}),
        items: collected,
      };
      const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" });
      if (!isActive()) return;
      saveBlob(blob, "picket-queries.json");
      if (cursor) {
        setExportNotice({ exportedCount: collected.length, nextCursor: cursor });
      } else {
        setExportNotice(null);
        notify(`Exported ${fmt(collected.length)} ${collected.length === 1 ? "query" : "queries"}`);
      }
    } catch (e) {
      const stillCurrent = isActive();
      controller.abort();
      if (!stillCurrent) return;
      setExportError(errorMessage(e));
    } finally {
      unsubSession();
      if (exportAbortRef.current === controller) {
        exportAbortRef.current = null;
      }
      if (mountedRef.current && exportSeqRef.current === reqId) {
        setExporting(false);
      }
    }
  }

  return (
    <>
      <div className="toolbar">
        <ChartFilters
          className="decisions"
          label="Filter by decision"
          items={DECISION_ITEMS}
          selected={selectedDecisions}
          onChange={(next) => updateFilters({ decision: serializeDecisionList(next) }, { replace: false })}
          summary={<ChartTotal total={scopeTotal} visible={visibleTotal} />}
        >
          {(id) => {
            const count = fmt(totals?.by_decision[id] ?? 0);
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
          {(chartPoints.length > 0 && (visibleTotal > 0 || zoomed)) || zoomed ? (
            <div className="zoom-actions">
              <small>{canZoom ? "Drag to zoom" : "1 min minimum"}</small>
              {zoomed && (
                <button type="button" className="text-link" onClick={() => handleZoom()}>
                  Reset zoom
                </button>
              )}
            </div>
          ) : null}
          <Pop label="Filter" active={allChips.length > 0} trigger={<Funnel size={16} />} buttonClass="tool">
            {popoverScopeChips.length > 0 && <div className="filter-chips">{renderChips(popoverScopeChips)}</div>}
            <FilterPanel
              groups={filterGroups}
              selected={popoverSelected}
              onChange={handlePopoverFilterChange}
              clear={handleClearPopover}
              search={
                <ListSearch
                  className="table-search"
                  label="Filter by domain"
                  placeholder="Filter by domain (e.g. ads.example)"
                  value={qname}
                  onChange={(e) => {
                    const clean = e.target.value.trim() ? unfangDomain(e.target.value) : undefined;
                    updateFilters({ qname: clean, match: undefined }, { clearSearch: true, replace: true });
                  }}
                />
              }
            />
          </Pop>
          <button
            type="button"
            className="tool"
            title="Export matching queries"
            aria-label="Export matching queries"
            disabled={exporting || !validBounds}
            onClick={() => void handleExport()}
          >
            <Download size={16} />
          </button>
        </div>
      </div>

      <div className="filter-chips">{renderChips(allChips)}</div>

      <QueriesNotices
        validBounds={validBounds}
        totals={totals}
        totalsError={totalsQuery.error}
        onRetryTotals={() => void totalsQuery.refetch()}
        covNote={covNote}
        exportError={sessionKey ? exportError : ""}
        exportNotice={sessionKey ? exportNotice : null}
        onDismissExportNotice={() => setExportNotice(null)}
        staleFollow={staleFollowNotice}
      />

      {logsQuery.error && !usingFollowFallback && (
        <div className="log-gap" role="alert">
          <Note
            severity="critical"
            title={logsQuery.isFetchNextPageError ? "Could not load more queries" : "Could not load queries"}
          >
            <p>{errorMessage(logsQuery.error)}</p>
            <div className="live-banner-actions">
              <button
                type="button"
                className="action secondary"
                disabled={logsQuery.isFetching}
                onClick={() => {
                  if (logsQuery.isFetchNextPageError) {
                    if (following) onPauseFollow();
                    void logsQuery.fetchNextPage();
                  } else {
                    void logsQuery.refetch();
                  }
                }}
              >
                Retry
              </button>
            </div>
          </Note>
        </div>
      )}

      <div
        className="grid-scroll"
        ref={scrollFrame}
        onScroll={(e) => {
          if (following && e.currentTarget.scrollTop > 0) onPauseFollow();
        }}
      >
        <QueriesVolumeChart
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
              const clientLabel =
                (r.device ? deviceByMacEdge.get(`${r.edge}\0${r.device}`) : undefined) ??
                escapeControl(r.device || r.source_addr);
              return (
                <tr
                  key={r.id}
                  aria-selected={selectedId === r.id || undefined}
                  onClick={(event) => {
                    if (shouldSelectLiveRow(event)) selectRow(r.id);
                  }}
                >
                  <td>
                    <a className="row-link" {...rowLink(r.id)}>
                      <Globe size={16} />
                      <span>{displayText(r.qname, flagged)}</span>
                      <small>{escapeControl(r.qtype)}</small>
                    </a>
                  </td>
                  <td>
                    <State tone={decisionTone(r.decision)}>{names[r.decision] ?? escapeControl(r.decision)}</State>
                  </td>
                  <td className="col-secondary">{clientLabel}</td>
                  <td className="col-secondary">{edgeMap.get(r.edge) ?? escapeControl(r.edge)}</td>
                  <td>{relativeTime(r.ts, undefined, { inline: true })}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
        {!logsQuery.isPending && !logsQuery.error && validBounds && rows.length === 0 && (
          <p className="log-empty">No matching queries in this interval.</p>
        )}
        {logsQuery.isPending && validBounds && <p className="log-empty">Loading queries…</p>}
      </div>

      <footer className="live-pager">
        <output>
          Showing {fmt(rows.length)} {usingFollowFallback ? "stale " : ""}
          {rows.length === 1 ? "query" : "queries"}
          {!usingFollowFallback && logsQuery.hasNextPage ? " (more available)" : ""}
        </output>
        {!usingFollowFallback && logsQuery.hasNextPage && (
          <button
            type="button"
            className="action secondary"
            disabled={logsQuery.isFetching}
            onClick={() => {
              if (following) onPauseFollow();
              void logsQuery.fetchNextPage();
            }}
          >
            {logsQuery.isFetching ? "Loading…" : "Load more"}
          </button>
        )}
      </footer>
    </>
  );
}
