import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Download } from "lucide-react";
import { ApiError, errorMessage } from "@/api/errors";
import { client, download, unwrap } from "@/api/http";
import { qk } from "@/api/queries/keys";
import { usePagedList } from "@/api/queries/paged";
import type { DiagPage, DiagSource, EdgeDiagPage } from "@/api/types";
import {
  PROCESSES,
  SEVERITIES,
  WINDOWS,
  WINDOW_SECONDS,
  type DiagWindow,
  type EdgeProcess,
  type Severity,
} from "@/features/diagnostics/search";
import { escapeControl } from "@/lib/text";
import { Choice, ListSearch, Note, State, Toggle, alertTone, type ChoiceOption } from "../../console/primitives";
import { fmt, type Go, type LiveFilters } from "../../console/routes";
import { capitalise } from "../../console/table";
import { nextTimeRowIndex, relativeTime, timestamp } from "../../console/time";

const LOG_TONE: Record<string, string> = {
  error: alertTone.critical,
  warn: alertTone.warning,
  info: alertTone.info,
  debug: "muted",
  trace: "muted",
};

interface GapNotice {
  code: string;
  severity?: "warning";
  title: string;
  body: string;
}

function extractGapCode(raw: unknown): string | null {
  if (!raw) return null;
  if (typeof raw === "string") return raw;
  if (typeof raw === "object" && "reason" in raw && typeof raw.reason === "string") {
    return raw.reason;
  }
  return "unknown";
}

function classifyGap(raw: unknown): GapNotice | null {
  const code = extractGapCode(raw);
  if (!code) return null;
  switch (code) {
    case "removed":
      return {
        code: "removed",
        severity: "warning",
        title: "Retention expiry",
        body: "Older diagnostic log entries in this interval were removed by the log retention policy.",
      };
    case "unreadable":
      return {
        code,
        severity: "warning",
        title: "Unreadable diagnostic file",
        body: "The gateway could not read a diagnostic file. Some entries may be missing.",
      };
    case "restarted":
      return {
        code: "restarted",
        title: "Process restarted",
        body: "Diagnostic entries from before the process restart are no longer available.",
      };
    case "dropped":
      return {
        code: "dropped",
        severity: "warning",
        title: "Dropped log entries",
        body: "Some diagnostic entries were dropped due to buffer or backlog limits.",
      };
    default:
      return {
        code,
        severity: "warning",
        title: "Missing log entries",
        body: `Some diagnostic entries are unavailable (${escapeControl(code)}).`,
      };
  }
}

function collectPageGaps(pages: readonly (DiagPage | EdgeDiagPage)[] | undefined): GapNotice[] {
  const seen = new Set<string>();
  const out: GapNotice[] = [];
  for (const page of pages ?? []) {
    const rawList: unknown[] = [];
    if ("gaps" in page && Array.isArray(page.gaps)) rawList.push(...page.gaps);
    if ("gap" in page && page.gap != null) rawList.push(page.gap);
    for (const raw of rawList) {
      const notice = classifyGap(raw);
      if (notice && !seen.has(notice.code)) {
        seen.add(notice.code);
        out.push(notice);
      }
    }
  }
  return out;
}

function formatSourceLabel(s: DiagSource): string {
  if (s.id === "core") return "Picket Core";
  const suffix = s.available ? "" : " (unavailable)";
  return `${escapeControl(s.name || s.id)}${suffix}`;
}

function sourceOptionsFor(sources: readonly DiagSource[], activeSource: string): ChoiceOption[] {
  const rows: ChoiceOption[] = sources.map((s) => ({
    value: s.id,
    label: formatSourceLabel(s),
  }));
  if (!rows.some((r) => r.value === "core")) {
    rows.unshift({ value: "core", label: "Picket Core" });
  }
  if (activeSource && !rows.some((r) => r.value === activeSource)) {
    rows.push({ value: activeSource, label: escapeControl(activeSource) });
  }
  return rows;
}

function isUnavailableApiError(error: unknown): boolean {
  return error instanceof ApiError && (error.status === 503 || error.status === 504);
}

function unavailableReason(error: unknown): string {
  if (error instanceof ApiError) {
    if (error.status === 503 && error.code === "offline") {
      return "The gateway is disconnected, so its diagnostic logs cannot be read right now.";
    }
    if (error.status === 503 && error.code === "busy") {
      return "Diagnostics are currently busy on this gateway. Retry shortly.";
    }
    if (error.status === 504 || error.code === "timed_out") {
      return "The gateway did not answer the diagnostic log request in time.";
    }
  }
  return errorMessage(error);
}

function DiagnosticsToolbar({
  source,
  sources,
  unavailable,
  processName,
  windowKey,
  severity,
  follow,
  term,
  exporting,
  onSourceChange,
  onProcessChange,
  onWindowChange,
  onSeverityChange,
  onFollowChange,
  onTermChange,
  onExport,
}: Readonly<{
  source: string;
  sources: DiagSource[];
  unavailable: boolean;
  processName: EdgeProcess;
  windowKey: DiagWindow;
  severity: Severity | "all";
  follow: boolean;
  term: string;
  exporting: boolean;
  onSourceChange: (next: string) => void;
  onProcessChange: (next: EdgeProcess) => void;
  onWindowChange: (next: DiagWindow) => void;
  onSeverityChange: (next: Severity | "all") => void;
  onFollowChange: (next: boolean) => void;
  onTermChange: (next: string) => void;
  onExport: () => void;
}>) {
  return (
    <div className="log-tools">
      <Choice
        label="Log source"
        value={source}
        options={sourceOptionsFor(sources, source)}
        onChange={onSourceChange}
      />
      {source !== "core" && (
        <Choice
          label="Gateway process"
          value={processName}
          options={PROCESSES.map((p) => ({ value: p, label: capitalise(p) }))}
          onChange={(next) => onProcessChange(next as EdgeProcess)}
        />
      )}
      <Choice
        label="Log range"
        value={windowKey}
        options={WINDOWS.map((w) => ({ value: w, label: "Last " + w }))}
        onChange={(next) => onWindowChange(next as DiagWindow)}
      />
      <Choice
        label="Minimum severity"
        value={severity}
        options={[
          { value: "all", label: "All severities" },
          ...SEVERITIES.map((s) => ({ value: s, label: capitalise(s) })),
        ]}
        onChange={(next) => onSeverityChange(next as Severity | "all")}
      />
      <Toggle label="Follow" value={follow} onChange={onFollowChange} />
      <ListSearch label="Search logs" value={term} onChange={(e) => onTermChange(e.target.value)} />
      <button
        type="button"
        className="tool"
        title="Download logs"
        aria-label="Download logs"
        disabled={exporting || unavailable}
        onClick={onExport}
      >
        <Download size={16} />
      </button>
    </div>
  );
}

function sourceBadge(
  source: string,
  selectedSource: DiagSource | undefined,
  sourcesPending: boolean,
  sourcesError: unknown,
  streamUnavailable: boolean,
): { tone: "green" | "amber"; label: string } {
  if (streamUnavailable) return { tone: "amber", label: "Unavailable" };
  if (source === "core") return { tone: "green", label: "Available" };
  if (selectedSource) {
    return selectedSource.available
      ? { tone: "green", label: "Available" }
      : { tone: "amber", label: "Unavailable" };
  }
  if (sourcesPending) return { tone: "amber", label: "Checking…" };
  if (sourcesError) return { tone: "amber", label: "Status unknown" };
  return { tone: "amber", label: "Unavailable" };
}

function gatewayStorageNoticeText(diagLog: NonNullable<DiagSource["diag_log"]>): string {
  let text = "Gateway diagnostic log reported lost entries.";
  if (diagLog.destination === "journal") {
    const reasonSuffix = diagLog.reason ? ` (${escapeControl(diagLog.reason)})` : "";
    text = `Gateway logs are currently writing to the journal instead of SSD${reasonSuffix}.`;
  }
  if ((diagLog.lost ?? 0) > 0) {
    return `${text} ${fmt(diagLog.lost ?? 0)} log lines were lost since start.`;
  }
  return text;
}

function SourceStatusStrip({
  source,
  selectedSource,
  sourcesPending,
  sourcesError,
  streamUnavailable,
  windowKey,
  from,
  onRetrySources,
}: Readonly<{
  source: string;
  selectedSource: DiagSource | undefined;
  sourcesPending: boolean;
  sourcesError: unknown;
  streamUnavailable: boolean;
  windowKey: DiagWindow;
  from: string;
  onRetrySources: () => void;
}>) {
  const label = source === "core" ? "Picket Core" : escapeControl(selectedSource?.name || source);
  const badge = sourceBadge(source, selectedSource, sourcesPending, sourcesError, streamUnavailable);
  const diagLog = selectedSource?.diag_log;

  return (
    <div className="log-gap">
      <output aria-label="Selected diagnostic scope">
        <strong>{label}</strong> · <State tone={badge.tone}>{badge.label}</State> · Interval: Last {windowKey} (from{" "}
        {timestamp(from)})
        {selectedSource?.last_seen && <> · Last seen {relativeTime(selectedSource.last_seen)}</>}
      </output>
      {sourcesError != null && (
        <Note
          severity="warning"
          title="Could not load diagnostic sources"
          action={
            <button type="button" className="text-link" onClick={onRetrySources}>
              Retry
            </button>
          }
        >
          <p>{errorMessage(sourcesError)}</p>
        </Note>
      )}
      {diagLog && (diagLog.destination === "journal" || (diagLog.lost ?? 0) > 0) && (
        <Note severity="warning" title="Gateway diagnostic storage notice">
          <p>{gatewayStorageNoticeText(diagLog)}</p>
        </Note>
      )}
    </div>
  );
}

type DiagRow = (DiagPage | EdgeDiagPage)["items"][number];

function pagerSummaryText(rowCount: number, hasNextPage: boolean): string {
  const noun = rowCount === 1 ? "entry" : "entries";
  const suffix = hasNextPage ? " (more available)" : "";
  return `Showing ${fmt(rowCount)} ${noun}${suffix}`;
}

function rowTargetOf(row: DiagRow): string | null {
  if ("target" in row && typeof row.target === "string" && row.target !== "") {
    return escapeControl(row.target);
  }
  return null;
}

function DiagnosticsLogTable({
  source,
  rows,
  gaps,
  error,
  isFetching,
  hasNextPage,
  onRetry,
  onLoadMore,
  go,
}: Readonly<{
  source: string;
  rows: DiagRow[];
  gaps: GapNotice[];
  error: unknown;
  isFetching: boolean;
  hasNextPage: boolean;
  onRetry: () => void;
  onLoadMore: () => void;
  go: Go;
}>) {
  const [activeTimeRow, setActiveTimeRow] = useState(0);
  const focusedTimeRow = rows.length > 0 ? Math.min(activeTimeRow, rows.length - 1) : 0;
  const isSourceUnavailable = isUnavailableApiError(error);

  return (
    <>
      {gaps.length > 0 && (
        <div className="log-gap" aria-live="polite">
          {gaps.map((g) => (
            <Note key={g.code} severity={g.severity} title={g.title}>
              <p>{g.body}</p>
            </Note>
          ))}
        </div>
      )}

      {error != null && (
        <div className="log-gap" role="alert">
          <Note
            severity="critical"
            title={isSourceUnavailable ? "Source unavailable" : "Could not load diagnostics"}
          >
            <p>{unavailableReason(error)}</p>
            <div className="live-banner-actions">
              <button type="button" className="action secondary" onClick={onRetry}>
                Retry
              </button>
              {source !== "core" && (
                <a className="action secondary" {...go.link("diagnostics", "core", source)}>
                  Search Core logs
                </a>
              )}
            </div>
          </Note>
        </div>
      )}

      <div className="grid-scroll">
        <table aria-label="Diagnostic logs" className="grid log-lines">
          <thead>
            <tr>
              <th scope="col">Date and time</th>
              <th scope="col">Severity</th>
              <th scope="col">Message</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((row, rowIndex) => {
              const target = rowTargetOf(row);
              return (
                <tr key={row.id}>
                  <td>
                    {timestamp(row.at, undefined, {
                      tabIndex: rowIndex === focusedTimeRow ? 0 : -1,
                      onFocus: () => setActiveTimeRow(rowIndex),
                      onKeyDown(event) {
                        const targetIndex = nextTimeRowIndex(event.key, rowIndex, rows.length);
                        if (targetIndex < 0 || targetIndex === rowIndex) return;
                        event.preventDefault();
                        setActiveTimeRow(targetIndex);
                        const buttons = event.currentTarget
                          .closest("tbody")
                          ?.querySelectorAll<HTMLButtonElement>(".time-trigger");
                        buttons?.[targetIndex]?.focus();
                      },
                    })}
                  </td>
                  <td className={LOG_TONE[row.severity] ?? "muted"}>{capitalise(row.severity)}</td>
                  <td>
                    {escapeControl(row.text)}
                    {target && <small>{target}</small>}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
        {!isFetching && error == null && rows.length === 0 && (
          <p className="log-empty">
            {hasNextPage
              ? "No matches in the newest scanned log slice. Load more to search older logs."
              : "No matching log entries."}
          </p>
        )}
        {isFetching && rows.length === 0 && <p className="log-empty">Loading diagnostic logs…</p>}
      </div>

      <footer className="live-pager">
        <output>{pagerSummaryText(rows.length, hasNextPage)}</output>
        {hasNextPage && (
          <button type="button" className="action secondary" disabled={isFetching} onClick={onLoadMore}>
            {isFetching ? "Loading…" : "Load more"}
          </button>
        )}
      </footer>
    </>
  );
}

interface DiagnosticsFilter {
  window: DiagWindow;
  from: string;
  severity: Severity | undefined;
  q: string | undefined;
  process?: EdgeProcess;
}

function fetchDiagnosticsPage(
  source: string,
  filter: DiagnosticsFilter,
  processName: EdgeProcess,
  from: string,
  cursor: string | undefined,
  signal: AbortSignal,
): Promise<DiagPage | EdgeDiagPage> {
  if (source === "core") {
    return unwrap(
      client.GET("/api/ui/v1/diagnostics/core", {
        params: {
          query: {
            from,
            limit: 100,
            ...(cursor ? { cursor } : {}),
            ...(filter.severity ? { severity: filter.severity } : {}),
            ...(filter.q ? { q: filter.q } : {}),
          },
        },
        signal,
      }),
    );
  }
  return unwrap(
    client.GET("/api/ui/v1/diagnostics/edges/{id}", {
      params: {
        path: { id: source },
        query: {
          from,
          limit: 100,
          process: processName,
          ...(cursor ? { cursor } : {}),
          ...(filter.severity ? { severity: filter.severity } : {}),
          ...(filter.q ? { q: filter.q } : {}),
        },
      },
      signal,
    }),
  );
}

function LiveDiagnosticsStream({
  source,
  filter,
  processName,
  follow,
  onFollowAdvance,
  onUnavailableChange,
  go,
}: Readonly<{
  source: string;
  filter: DiagnosticsFilter;
  processName: EdgeProcess;
  follow: boolean;
  onFollowAdvance: (from: string) => void;
  onUnavailableChange: (unavailable: boolean) => void;
  go: Go;
}>) {
  const followFromRef = useRef(filter.from);
  useEffect(() => {
    followFromRef.current = filter.from;
  }, [filter.from]);

  const fetchPage = useCallback(
    (cursor: string | undefined, signal: AbortSignal) => {
      let from = filter.from;
      if (follow) {
        if (cursor === undefined) {
          from = new Date(Date.now() - WINDOW_SECONDS[filter.window] * 1000).toISOString();
          followFromRef.current = from;
          onFollowAdvance(from);
        } else {
          from = followFromRef.current;
        }
      }
      return fetchDiagnosticsPage(source, filter, processName, from, cursor, signal);
    },
    [source, filter, processName, follow, onFollowAdvance],
  );

  const keepInWindow = useCallback(() => {
    const cutoff = Date.now() - WINDOW_SECONDS[filter.window] * 1000;
    return (row: DiagRow) => {
      const at = Date.parse(row.at);
      return Number.isNaN(at) || at >= cutoff;
    };
  }, [filter.window]);

  const queryFilter = useMemo(
    () => (follow ? { ...filter, from: "follow" } : filter),
    [filter, follow],
  );

  const list = usePagedList<DiagPage | EdgeDiagPage>({
    queryKey: qk.diagnostics(source, queryFilter),
    fetchPage,
    rowKey: (row) => row.id,
    keep: follow ? keepInWindow : undefined,
    interval: follow ? 5_000 : undefined,
  });

  const streamUnavailable = isUnavailableApiError(list.error);
  useEffect(() => {
    onUnavailableChange(streamUnavailable);
  }, [streamUnavailable, onUnavailableChange]);

  const rows = useMemo(() => list.data?.pages.flatMap((p) => p.items) ?? [], [list.data]);
  const gaps = useMemo(() => collectPageGaps(list.data?.pages), [list.data]);

  return (
    <DiagnosticsLogTable
      source={source}
      rows={rows}
      gaps={gaps}
      error={list.error}
      isFetching={list.isFetching}
      hasNextPage={list.hasNextPage}
      onRetry={() => void list.refetch()}
      onLoadMore={() => void list.fetchNextPage()}
      go={go}
    />
  );
}

async function exportDiagnosticsLogs(source: string, filter: DiagnosticsFilter, processName: EdgeProcess) {
  if (source === "core") {
    await download(
      "/diagnostics/core/export",
      { from: filter.from, severity: filter.severity, q: filter.q },
      "picket-core-logs.txt",
    );
    return;
  }
  await download(
    `/diagnostics/edges/${encodeURIComponent(source)}/export`,
    { from: filter.from, process: processName, severity: filter.severity, q: filter.q },
    `picket-${source}-${processName}-logs.txt`,
  );
}

function asDiagWindow(value: string | undefined): DiagWindow {
  return WINDOWS.includes(value as DiagWindow) ? (value as DiagWindow) : "24h";
}

function asDiagSeverity(value: string | undefined): Severity | "all" {
  return SEVERITIES.includes(value as Severity) ? (value as Severity) : "all";
}

function asDiagProcess(value: string | undefined): EdgeProcess {
  return PROCESSES.includes(value as EdgeProcess) ? (value as EdgeProcess) : "edge";
}

function windowStartIso(nowMs: number, win: DiagWindow): string {
  return new Date(nowMs - WINDOW_SECONDS[win] * 1000).toISOString();
}

function nextAnchorAfterFollow(followFrom: string | null, win: DiagWindow): number | null {
  if (!followFrom) return null;
  const parsed = Date.parse(followFrom);
  return Number.isNaN(parsed) ? null : parsed + WINDOW_SECONDS[win] * 1000;
}

function useScopedDiagnosticsExport(source: string) {
  const [state, setState] = useState<{ source: string; exporting: boolean; error: string } | null>(null);
  const seqRef = useRef(0);
  const activeSource = useRef(source);
  useEffect(() => {
    activeSource.current = source;
  }, [source]);

  const reset = useCallback(() => {
    seqRef.current += 1;
    setState(null);
  }, []);

  const run = useCallback(async (targetSource: string, filter: DiagnosticsFilter, processName: EdgeProcess) => {
    const seq = ++seqRef.current;
    setState({ source: targetSource, exporting: true, error: "" });
    try {
      await exportDiagnosticsLogs(targetSource, filter, processName);
      if (seqRef.current === seq && activeSource.current === targetSource) {
        setState({ source: targetSource, exporting: false, error: "" });
      }
    } catch (e) {
      if (seqRef.current === seq && activeSource.current === targetSource) {
        setState({ source: targetSource, exporting: false, error: errorMessage(e) });
      }
    }
  }, []);

  return {
    exporting: state?.source === source && state.exporting,
    exportError: state?.source === source ? state.error : "",
    reset,
    run,
  };
}

export function LiveDiagnosticsPage({
  source = "core",
  search,
  filters,
  onRouteChange,
  go,
}: Readonly<{
  source?: string;
  search: string;
  filters?: LiveFilters;
  onRouteChange: (patch: { search?: string; filters?: LiveFilters }) => void;
  go: Go;
}>) {
  const sourcesQuery = useQuery({
    queryKey: qk.diagSources,
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/diagnostics/sources", { signal })),
  });
  const sources = sourcesQuery.data ?? [];
  const selectedSource = sources.find((s) => s.id === source);
  const sourceOffline = source !== "core" && selectedSource !== undefined && !selectedSource.available;
  const awaitingSourceState = source !== "core" && sourcesQuery.isPending && selectedSource === undefined;

  const windowKey = asDiagWindow(filters?.window);
  const severity = asDiagSeverity(filters?.severity);
  const processName = asDiagProcess(filters?.process);
  const [anchorMs, setAnchorMs] = useState(() => Date.now());
  const windowFrom = useMemo(() => windowStartIso(anchorMs, windowKey), [anchorMs, windowKey]);
  const [follow, setFollow] = useState(false);
  const [followFrom, setFollowFrom] = useState<string | null>(null);
  const [streamUnavailable, setStreamUnavailable] = useState(false);
  const diagExport = useScopedDiagnosticsExport(source);

  const unavailable = sourceOffline || streamUnavailable;
  const effectiveFrom = follow && followFrom ? followFrom : windowFrom;

  function setFilterKey(key: "window" | "severity" | "process", value: string, defaultValue: string) {
    const next: LiveFilters = { ...filters };
    if (value === defaultValue) Reflect.deleteProperty(next, key);
    else next[key] = value;
    onRouteChange({ filters: Object.keys(next).length > 0 ? next : undefined });
  }

  const filter = useMemo<DiagnosticsFilter>(
    () => ({
      window: windowKey,
      from: windowFrom,
      severity: severity === "all" ? undefined : severity,
      q: search.trim() || undefined,
      ...(source !== "core" ? { process: processName } : {}),
    }),
    [windowKey, windowFrom, severity, search, source, processName],
  );

  function handleExport() {
    const exportFrom = follow ? windowStartIso(Date.now(), windowKey) : windowFrom;
    void diagExport.run(source, { ...filter, from: exportFrom }, processName);
  }

  function handleFollowChange(next: boolean) {
    if (next) {
      const now = Date.now();
      setAnchorMs(now);
      setFollowFrom(windowStartIso(now, windowKey));
    } else {
      const frozen = nextAnchorAfterFollow(followFrom, windowKey);
      if (frozen !== null) setAnchorMs(frozen);
      setFollowFrom(null);
    }
    setFollow(next);
  }

  return (
    <>
      <DiagnosticsToolbar
        source={source}
        sources={sources}
        unavailable={unavailable}
        processName={processName}
        windowKey={windowKey}
        severity={severity}
        follow={follow}
        term={search}
        exporting={diagExport.exporting}
        onSourceChange={(next) => {
          diagExport.reset();
          setStreamUnavailable(false);
          go("diagnostics", next, search, undefined, undefined, filters);
        }}
        onProcessChange={(next) => setFilterKey("process", next, "edge")}
        onWindowChange={(win) => {
          const now = Date.now();
          setAnchorMs(now);
          setFollowFrom(follow ? windowStartIso(now, win) : null);
          setFilterKey("window", win, "24h");
        }}
        onSeverityChange={(next) => setFilterKey("severity", next, "all")}
        onFollowChange={handleFollowChange}
        onTermChange={(next) => onRouteChange({ search: next })}
        onExport={handleExport}
      />

      <SourceStatusStrip
        source={source}
        selectedSource={selectedSource}
        sourcesPending={sourcesQuery.isPending}
        sourcesError={sourcesQuery.error}
        streamUnavailable={streamUnavailable}
        windowKey={windowKey}
        from={effectiveFrom}
        onRetrySources={() => void sourcesQuery.refetch()}
      />

      {diagExport.exportError && (
        <div className="log-gap" role="alert">
          <Note severity="warning" title="Could not export logs">
            <p>{diagExport.exportError}</p>
          </Note>
        </div>
      )}

      {sourceOffline && (
        <output className="log-gap">
          <Note severity="warning" title="Source unavailable">
            <p>
              Gateway logs are unavailable while disconnected. The selected source and interval remain visible so you
              can retry once it reconnects or inspect Core logs instead.
            </p>
            <div className="live-banner-actions">
              <button type="button" className="action secondary" onClick={() => void sourcesQuery.refetch()}>
                Check availability
              </button>
              <a className="action secondary" {...go.link("diagnostics", "core", source)}>
                Search Core logs
              </a>
            </div>
          </Note>
        </output>
      )}

      {!sourceOffline && awaitingSourceState && <p className="log-empty">Loading diagnostic sources…</p>}

      {!sourceOffline && !awaitingSourceState && (
        <LiveDiagnosticsStream
          source={source}
          filter={filter}
          processName={processName}
          follow={follow}
          onFollowAdvance={setFollowFrom}
          onUnavailableChange={setStreamUnavailable}
          go={go}
        />
      )}
    </>
  );
}
