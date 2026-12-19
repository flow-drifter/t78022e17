import { useCallback, useEffect, useMemo, useState, type MouseEvent as ReactMouseEvent } from "react";
import { useInfiniteQuery, useQuery } from "@tanstack/react-query";
import { Download, Globe, Search } from "lucide-react";
import { errorMessage } from "@/api/errors";
import { client, saveBlob, unwrap } from "@/api/http";
import { useOpenAlerts } from "@/api/queries/alerts";
import { useEdges } from "@/api/queries/edges";
import { useEntities } from "@/api/queries/entities";
import { qk } from "@/api/queries/keys";
import type { Coverage, EdgeView, KnownDevice, LogRecord, LogTotals } from "@/api/types";
import { displayText, flaggedDomainsOf, unfangDomain } from "@/lib/defang";
import { escapeControl } from "@/lib/text";
import {
  DEFAULT_RANGE,
  RELATIVE_PRESETS,
  presetLabel,
  resolveRange,
  toUrlInstant,
  type RelativePreset,
} from "@/lib/time-range";
import { Choice, Note, State, type ChoiceOption } from "../../console/primitives";
import { cleanLiveFilters, fmt, names, type LinkProps, type LiveFilters } from "../../console/routes";
import { relativeTime, timestamp } from "../../console/time";

type DecisionFilter = "all" | "allow" | "block" | "rewrite" | "refused" | "servfail";
type MatchMode = "suffix" | "exact" | "substring";

const DECISIONS: DecisionFilter[] = ["all", "allow", "block", "rewrite", "refused", "servfail"];
const MATCHES: MatchMode[] = ["suffix", "exact", "substring"];
const MAX_EXPORT_PAGES = 10;
const RFC3339_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/;

interface LiveQueryFilters {
  from: string;
  to: string;
  edge?: string;
  device?: string;
  source_addr?: string;
  qname?: string;
  match?: MatchMode;
  decision?: Exclude<DecisionFilter, "all">;
  profile?: string;
  bundle?: string;
  would_block?: string;
}

function decisionTone(decision: string): string {
  if (decision === "block") return "red";
  if (decision === "allow") return "green";
  if (decision === "rewrite") return "blue";
  return "amber";
}

function isRfc3339Instant(value: string): boolean {
  return RFC3339_RE.test(value) && !Number.isNaN(Date.parse(value));
}

function isValidBounds(from: string, to: string): boolean {
  if (!isRfc3339Instant(from) || !isRfc3339Instant(to)) return false;
  return Date.parse(from) < Date.parse(to);
}

function defaultBounds(): { from: string; to: string } {
  const resolved = resolveRange(DEFAULT_RANGE, Date.now(), "utc");
  return {
    from: toUrlInstant(resolved.from),
    to: toUrlInstant(resolved.to),
  };
}

function parseDecisionParam(raw: string | undefined): DecisionFilter {
  return DECISIONS.includes(raw as DecisionFilter) ? (raw as DecisionFilter) : "all";
}

function parseMatchParam(raw: string | undefined): MatchMode {
  return MATCHES.includes(raw as MatchMode) ? (raw as MatchMode) : "suffix";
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
  const floorIso = !Number.isNaN(retainedMs) && retainedStr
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
    ...(f.source_addr ? { source_addr: f.source_addr } : {}),
    ...(f.qname ? { qname: f.qname, match: f.match ?? "suffix" } : {}),
    ...(f.decision ? { decision: f.decision } : {}),
    ...(f.profile ? { profile: f.profile } : {}),
    ...(f.bundle ? { bundle: f.bundle } : {}),
    ...(f.would_block ? { would_block: f.would_block } : {}),
    ...(cursor ? { cursor } : {}),
  };
}

function deviceOptions(devices: KnownDevice[] | undefined, active: string): ChoiceOption[] {
  const seen = new Set<string>();
  const rows: ChoiceOption[] = [{ value: "all", label: "All devices" }];
  for (const d of devices ?? []) {
    if (seen.has(d.id)) continue;
    seen.add(d.id);
    rows.push({ value: d.id, label: escapeControl(d.name || d.mac) });
  }
  if (active !== "all" && !seen.has(active)) {
    rows.push({ value: active, label: escapeControl(active) });
  }
  return rows;
}

function edgeOptions(edges: EdgeView[] | undefined, active: string): ChoiceOption[] {
  const rows: ChoiceOption[] = [{ value: "all", label: "All gateways" }];
  for (const e of edges ?? []) {
    if (e.id) rows.push({ value: e.id, label: escapeControl(e.name || e.id) });
  }
  if (active !== "all" && !rows.some((r) => r.value === active)) {
    rows.push({ value: active, label: escapeControl(active) });
  }
  return rows;
}

function bundleOptions(
  bundles: { id?: string; name?: string }[] | undefined,
  allLabel: string,
  active: string,
): ChoiceOption[] {
  const rows: ChoiceOption[] = [{ value: "all", label: allLabel }];
  for (const b of bundles ?? []) {
    if (b.id) rows.push({ value: b.id, label: escapeControl(b.name || b.id) });
  }
  if (active !== "all" && !rows.some((r) => r.value === active)) {
    rows.push({ value: active, label: escapeControl(active) });
  }
  return rows;
}

function TotalsSummaryBar({
  totals,
  isPending,
  error,
  onRetry,
}: {
  totals: LogTotals | undefined;
  isPending: boolean;
  error: unknown;
  onRetry: () => void;
}) {
  if (error) {
    return (
      <div className="log-gap" role="alert">
        <Note
          severity="warning"
          title="Could not load query totals"
          action={
            <button type="button" className="text-link" onClick={onRetry}>
              Retry
            </button>
          }
        >
          <p>{errorMessage(error)}</p>
        </Note>
      </div>
    );
  }
  if (isPending || !totals) return null;
  const parts = ["allow", "block", "rewrite", "refused", "servfail"]
    .map((k) => `${names[k] ?? k}: ${fmt(totals.by_decision[k] ?? 0)}`)
    .join(" · ");
  return (
    <div className="log-gap">
      <output aria-label="Query totals">
        <strong>{fmt(totals.total)}</strong> matching queries ({parts})
        {!totals.complete && <> · Counted newest partitions from {timestamp(totals.from)}</>}
      </output>
    </div>
  );
}

function QueriesToolbar({
  preset,
  from,
  to,
  edge,
  device,
  decision,
  wouldBlock,
  qname,
  match,
  sourceAddr,
  edges,
  devices,
  bundles,
  exporting,
  validBounds,
  onPresetChange,
  onFromChange,
  onToChange,
  onEdgeChange,
  onDeviceChange,
  onDecisionChange,
  onWouldBlockChange,
  onQnameChange,
  onMatchChange,
  onSourceAddrChange,
  onExport,
}: {
  preset: RelativePreset | "custom";
  from: string;
  to: string;
  edge: string;
  device: string;
  decision: DecisionFilter;
  wouldBlock: string;
  qname: string;
  match: MatchMode;
  sourceAddr: string;
  edges: EdgeView[] | undefined;
  devices: KnownDevice[] | undefined;
  bundles: { id?: string; name?: string }[] | undefined;
  exporting: boolean;
  validBounds: boolean;
  onPresetChange: (v: string) => void;
  onFromChange: (v: string) => void;
  onToChange: (v: string) => void;
  onEdgeChange: (v: string) => void;
  onDeviceChange: (v: string) => void;
  onDecisionChange: (v: DecisionFilter) => void;
  onWouldBlockChange: (v: string) => void;
  onQnameChange: (v: string) => void;
  onMatchChange: (v: MatchMode) => void;
  onSourceAddrChange: (v: string) => void;
  onExport: () => void;
}) {
  return (
    <div className="log-tools">
      <Choice
        label="Query range"
        value={preset}
        options={[
          ...RELATIVE_PRESETS.map((p) => ({ value: p, label: presetLabel(p) })),
          { value: "custom", label: "Custom UTC bounds" },
        ]}
        onChange={onPresetChange}
      />
      <label className="source-search">
        <span className="sr">From (UTC)</span>
        <input
          type="text"
          aria-label="From (UTC)"
          value={from}
          onChange={(e) => onFromChange(e.target.value)}
        />
      </label>
      <label className="source-search">
        <span className="sr">To (UTC)</span>
        <input
          type="text"
          aria-label="To (UTC)"
          value={to}
          onChange={(e) => onToChange(e.target.value)}
        />
      </label>
      <Choice label="Gateway" value={edge} options={edgeOptions(edges, edge)} onChange={onEdgeChange} />
      <Choice label="Device" value={device} options={deviceOptions(devices, device)} onChange={onDeviceChange} />
      <Choice
        label="Decision"
        value={decision}
        options={DECISIONS.map((d) => ({ value: d, label: d === "all" ? "All decisions" : (names[d] ?? d) }))}
        onChange={(v) => onDecisionChange(v as DecisionFilter)}
      />
      <Choice
        label="Trial would-block"
        value={wouldBlock}
        options={bundleOptions(bundles, "All queries (no trial filter)", wouldBlock)}
        onChange={onWouldBlockChange}
      />
      <label className="source-search">
        <Search />
        <input
          type="search"
          aria-label="Filter by domain"
          placeholder="Domain (e.g. ads.example)"
          value={qname}
          onChange={(e) => onQnameChange(e.target.value)}
        />
      </label>
      {qname.trim() !== "" && (
        <Choice
          label="Name match"
          value={match}
          options={[
            { value: "suffix", label: "Suffix" },
            { value: "exact", label: "Exact" },
            { value: "substring", label: "Contains" },
          ]}
          onChange={(v) => onMatchChange(v as MatchMode)}
        />
      )}
      <label className="source-search">
        <input
          type="search"
          aria-label="Source address"
          placeholder="Source IP"
          value={sourceAddr}
          onChange={(e) => onSourceAddrChange(e.target.value)}
        />
      </label>
      <button
        type="button"
        className="tool"
        title="Export matching queries"
        aria-label="Export matching queries"
        disabled={exporting || !validBounds}
        onClick={onExport}
      >
        <Download size={16} />
      </button>
    </div>
  );
}

function resolveActivePreset(
  hasDraft: boolean,
  pinnedPreset: { preset: RelativePreset; from: string; to: string } | null,
  routeFrom: string | undefined,
  routeTo: string | undefined,
  fallbackBounds: { from: string; to: string },
  defaultPreset: RelativePreset,
): RelativePreset | "custom" {
  if (hasDraft) return "custom";
  if (pinnedPreset && pinnedPreset.from === routeFrom && pinnedPreset.to === routeTo) {
    return pinnedPreset.preset;
  }
  if (!routeFrom && !routeTo) return defaultPreset;
  if (routeFrom === fallbackBounds.from && routeTo === fallbackBounds.to) return defaultPreset;
  return "custom";
}

function buildLiveQueryFilters(params: {
  from: string;
  to: string;
  edge: string;
  device: string;
  sourceAddr: string;
  normalizedQname: string | undefined;
  match: MatchMode;
  decision: DecisionFilter;
  profile: string;
  bundle: string;
  wouldBlock: string;
}): LiveQueryFilters {
  const out: LiveQueryFilters = { from: params.from, to: params.to };
  if (params.edge !== "all") out.edge = params.edge;
  if (params.device !== "all") out.device = params.device;
  const trimmedSource = params.sourceAddr.trim();
  if (trimmedSource) out.source_addr = trimmedSource;
  if (params.normalizedQname) {
    out.qname = params.normalizedQname;
    out.match = params.match;
  }
  if (params.decision !== "all") out.decision = params.decision;
  if (params.profile) out.profile = params.profile;
  if (params.bundle) out.bundle = params.bundle;
  if (params.wouldBlock !== "all") out.would_block = params.wouldBlock;
  return out;
}

function QueriesNotices({
  validBounds,
  profile,
  bundle,
  covNote,
  exportError,
  onClearScoped,
}: Readonly<{
  validBounds: boolean;
  profile: string;
  bundle: string;
  covNote: ReturnType<typeof coverageWarning>;
  exportError: string;
  onClearScoped: () => void;
}>) {
  const scopedParts = [
    profile ? `Profile: ${escapeControl(profile)}` : null,
    bundle ? `Bundle: ${escapeControl(bundle)}` : null,
  ].filter(Boolean);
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

      {scopedParts.length > 0 && (
        <div className="log-gap">
          <Note
            title="Active scoped filters"
            action={
              <button type="button" className="text-link" onClick={onClearScoped}>
                Clear
              </button>
            }
          >
            <p>{scopedParts.join(" · ")}</p>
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
    </>
  );
}

export function LiveQueriesPage({
  selectedId,
  search,
  filters,
  onRouteChange,
  rowLink,
  selectRow,
}: Readonly<{
  selectedId?: string;
  search: string;
  filters?: LiveFilters;
  onRouteChange: (patch: { search?: string; filters?: LiveFilters }) => void;
  rowLink: (id: string) => LinkProps;
  selectRow: (id: string) => void;
}>) {
  const defaultPreset: RelativePreset = DEFAULT_RANGE.kind === "relative" ? DEFAULT_RANGE.preset : "24h";
  const routeFrom = filters?.from;
  const routeTo = filters?.to;
  const hasRouteBounds = Boolean(routeFrom && routeTo);
  const [prevHasBounds, setPrevHasBounds] = useState(hasRouteBounds);
  const [fallbackBounds, setFallbackBounds] = useState(() => defaultBounds());
  if (hasRouteBounds !== prevHasBounds) {
    setPrevHasBounds(hasRouteBounds);
    if (!hasRouteBounds) {
      setFallbackBounds(defaultBounds());
    }
  }
  const [pinnedPreset, setPinnedPreset] = useState<{ preset: RelativePreset; from: string; to: string } | null>(null);
  // Keep draft inputs scoped to the active route bounds so external links clear stale partial edits.
  const [draftBounds, setDraftBounds] = useState<{
    routeFrom: string | undefined;
    routeTo: string | undefined;
    from: string;
    to: string;
  } | null>(null);
  const [exporting, setExporting] = useState(false);
  const [exportError, setExportError] = useState("");

  const activeDraft =
    draftBounds && draftBounds.routeFrom === routeFrom && draftBounds.routeTo === routeTo
      ? draftBounds
      : null;
  const preset = resolveActivePreset(
    activeDraft !== null,
    pinnedPreset,
    routeFrom,
    routeTo,
    fallbackBounds,
    defaultPreset,
  );
  const from = activeDraft?.from ?? routeFrom ?? fallbackBounds.from;
  const to = activeDraft?.to ?? routeTo ?? fallbackBounds.to;
  const edge = filters?.edge ?? "all";
  const device = filters?.device ?? "all";
  const sourceAddr = filters?.source_addr ?? "";
  const qname = filters?.qname ?? search;
  const match = parseMatchParam(filters?.match);
  const decision = parseDecisionParam(filters?.decision);
  const profile = filters?.profile ?? "";
  const bundle = filters?.bundle ?? "";
  const wouldBlock = filters?.would_block ?? "all";

  // Pin initial explicit UTC [from, to) into the URL once when missing so reload keeps exact bounds.
  useEffect(() => {
    if (routeFrom && routeTo) return;
    const next = cleanLiveFilters({
      ...filters,
      from: routeFrom ?? fallbackBounds.from,
      to: routeTo ?? fallbackBounds.to,
    });
    onRouteChange({ filters: next });
  }, [routeFrom, routeTo, filters, fallbackBounds.from, fallbackBounds.to, onRouteChange]);

  const validBounds = isValidBounds(from, to);

  function updateFilters(patch: Partial<LiveFilters>, clearSearch = false) {
    const merged: LiveFilters = {
      ...filters,
      from: routeFrom ?? fallbackBounds.from,
      to: routeTo ?? fallbackBounds.to,
      ...patch,
    };
    const next = cleanLiveFilters(merged);
    onRouteChange(clearSearch ? { search: "", filters: next } : { filters: next });
  }

  const handlePresetChange = useCallback(
    (value: string) => {
      if (value === "custom") {
        setPinnedPreset(null);
        return;
      }
      const p = value as RelativePreset;
      setDraftBounds(null);
      const resolved = resolveRange({ kind: "relative", preset: p }, Date.now(), "utc");
      const nextFrom = toUrlInstant(resolved.from);
      const nextTo = toUrlInstant(resolved.to);
      setPinnedPreset({ preset: p, from: nextFrom, to: nextTo });
      const next = cleanLiveFilters({ ...filters, from: nextFrom, to: nextTo });
      onRouteChange({ filters: next });
    },
    [filters, onRouteChange],
  );

  function handleBoundEdit(which: "from" | "to", value: string) {
    setPinnedPreset(null);
    const nextFrom = which === "from" ? value : from;
    const nextTo = which === "to" ? value : to;
    if (isValidBounds(nextFrom, nextTo)) {
      setDraftBounds(null);
      updateFilters({ from: nextFrom, to: nextTo });
    } else {
      setDraftBounds({ routeFrom, routeTo, from: nextFrom, to: nextTo });
    }
  }

  const normalizedQname = qname.trim() ? unfangDomain(qname.trim()) : undefined;
  const filter = useMemo<LiveQueryFilters>(
    () =>
      buildLiveQueryFilters({
        from,
        to,
        edge,
        device,
        sourceAddr,
        normalizedQname,
        match,
        decision,
        profile,
        bundle,
        wouldBlock,
      }),
    [from, to, edge, device, sourceAddr, normalizedQname, match, decision, profile, bundle, wouldBlock],
  );

  const coverageQuery = useQuery({
    queryKey: qk.coverage,
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/coverage", { signal })),
  });
  const edgesQuery = useEdges();
  const bundlesQuery = useEntities("bundles");
  const devicesQuery = useQuery({
    queryKey: qk.knownDevices,
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/unifi/known-devices", { signal })),
  });
  const openAlertsQuery = useOpenAlerts();

  const logsQuery = useInfiniteQuery({
    queryKey: qk.logs(filter),
    queryFn: ({ pageParam, signal }) =>
      unwrap(
        client.GET("/api/ui/v1/logs", {
          params: { query: { ...buildLogApiQuery(filter, pageParam), limit: 100 } },
          signal,
        }),
      ),
    initialPageParam: undefined as string | undefined,
    getNextPageParam: (last) => last.next_cursor ?? undefined,
    enabled: validBounds,
  });

  const totalsQuery = useQuery({
    queryKey: qk.logTotals(filter),
    queryFn: ({ signal }) =>
      unwrap(
        client.GET("/api/ui/v1/logs/totals", {
          params: { query: buildLogApiQuery(filter) },
          signal,
        }),
      ),
    enabled: validBounds,
  });

  const flagged = useMemo(() => flaggedDomainsOf(openAlertsQuery.data), [openAlertsQuery.data]);
  const rows: LogRecord[] = useMemo(
    () => logsQuery.data?.pages.flatMap((p) => p.items) ?? [],
    [logsQuery.data],
  );
  const edgeMap = useMemo(
    () => new Map((edgesQuery.data ?? []).map((e) => [e.id ?? "", escapeControl(e.name || e.id || "")])),
    [edgesQuery.data],
  );
  const deviceByMacEdge = useMemo(() => {
    const map = new Map<string, string>();
    for (const d of devicesQuery.data ?? []) {
      if (d.name) map.set(`${d.edge}\0${d.mac}`, escapeControl(d.name));
    }
    return map;
  }, [devicesQuery.data]);

  const covNote = coverageWarning(coverageQuery.data, from, to);

  async function handleExport() {
    if (!validBounds) return;
    setExportError("");
    setExporting(true);
    try {
      // Export matching records using the exact same filter (including explicit from/to and would_block).
      const collected: LogRecord[] = [];
      let cursor: string | undefined;
      let truncated = false;
      for (let page = 0; page < MAX_EXPORT_PAGES; page++) {
        const res = await unwrap(
          client.GET("/api/ui/v1/logs", {
            params: { query: { ...buildLogApiQuery(filter, cursor), limit: 500 } },
          }),
        );
        collected.push(...res.items);
        if (!res.next_cursor) break;
        cursor = res.next_cursor;
        if (page === MAX_EXPORT_PAGES - 1) truncated = true;
      }
      const payload = {
        exported_at: new Date().toISOString(),
        filter,
        totals: totalsQuery.data ?? null,
        truncated,
        items: collected,
      };
      const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" });
      saveBlob(blob, "picket-queries.json");
    } catch (e) {
      setExportError(errorMessage(e));
    } finally {
      setExporting(false);
    }
  }

  return (
    <>
      <QueriesToolbar
        preset={preset}
        from={from}
        to={to}
        edge={edge}
        device={device}
        decision={decision}
        wouldBlock={wouldBlock}
        qname={qname}
        match={match}
        sourceAddr={sourceAddr}
        edges={edgesQuery.data}
        devices={devicesQuery.data}
        bundles={bundlesQuery.data}
        exporting={exporting}
        validBounds={validBounds}
        onPresetChange={handlePresetChange}
        onFromChange={(v) => handleBoundEdit("from", v)}
        onToChange={(v) => handleBoundEdit("to", v)}
        onEdgeChange={(v) => updateFilters({ edge: v === "all" ? undefined : v })}
        onDeviceChange={(v) => updateFilters({ device: v === "all" ? undefined : v })}
        onDecisionChange={(v) => updateFilters({ decision: v === "all" ? undefined : v })}
        onWouldBlockChange={(v) => updateFilters({ would_block: v === "all" ? undefined : v })}
        onQnameChange={(v) => {
          const clean = v.trim() ? unfangDomain(v) : undefined;
          updateFilters({ qname: clean, match: clean ? match : undefined }, true);
        }}
        onMatchChange={(v) => updateFilters({ match: v })}
        onSourceAddrChange={(v) => updateFilters({ source_addr: v.trim() || undefined })}
        onExport={() => void handleExport()}
      />

      <QueriesNotices
        validBounds={validBounds}
        profile={profile}
        bundle={bundle}
        covNote={covNote}
        exportError={exportError}
        onClearScoped={() => updateFilters({ profile: undefined, bundle: undefined })}
      />

      {validBounds && (
        <TotalsSummaryBar
          totals={totalsQuery.data}
          isPending={totalsQuery.isPending}
          error={totalsQuery.error}
          onRetry={() => void totalsQuery.refetch()}
        />
      )}

      {logsQuery.error && (
        <div className="log-gap" role="alert">
          <Note severity="critical" title="Could not load queries">
            <p>{errorMessage(logsQuery.error)}</p>
            <div className="live-banner-actions">
              <button type="button" className="action secondary" onClick={() => void logsQuery.refetch()}>
                Retry
              </button>
            </div>
          </Note>
        </div>
      )}

      <div className="grid-scroll">
        <table aria-label="Queries" className="grid queries">
          <thead>
            <tr>
              <th>Domain</th>
              <th>Decision</th>
              <th>Client</th>
              <th>Gateway</th>
              <th>Time</th>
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
                  <td>{clientLabel}</td>
                  <td>{edgeMap.get(r.edge) ?? escapeControl(r.edge)}</td>
                  <td>{relativeTime(r.ts, undefined, { inline: true })}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
        {validBounds && !logsQuery.isLoading && !logsQuery.error && rows.length === 0 && (
          <p className="log-empty">No matching queries in this interval.</p>
        )}
        {logsQuery.isLoading && <p className="log-empty">Loading queries…</p>}
      </div>

      <footer className="live-pager">
        <output>
          Showing {fmt(rows.length)} {rows.length === 1 ? "query" : "queries"}
          {logsQuery.hasNextPage ? " (more available)" : ""}
        </output>
        {logsQuery.hasNextPage && (
          <button
            type="button"
            className="action secondary"
            disabled={logsQuery.isFetching}
            onClick={() => void logsQuery.fetchNextPage()}
          >
            {logsQuery.isFetching ? "Loading…" : "Load more"}
          </button>
        )}
      </footer>
    </>
  );
}
