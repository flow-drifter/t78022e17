import { useCallback, useEffect, useMemo, useRef, useState, type KeyboardEvent, type RefObject } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Clock3, Download } from "lucide-react";
import { ApiError, errorMessage } from "@/api/errors";
import { client, download, isDownloadCancelled, unwrap } from "@/api/http";
import { qk } from "@/api/queries/keys";
import { refreshPagedLists, usePagedList } from "@/api/queries/paged";
import { usePlugins } from "@/api/queries/plugins";
import type { DiagPage, DiagSource, EdgeDiagPage } from "@/api/types";
import {
  MAX_DIAG_QUERY_CHARS,
  PROCESSES,
  SEVERITIES,
  WINDOWS,
  WINDOW_SECONDS,
  diagWindowLabel,
  type DiagWindow,
  type EdgeProcess,
  type Severity,
} from "@/features/diagnostics/search";
import { diagLogWords } from "@/features/edges/facts";
import { formatBytes } from "@/lib/format";
import { LOG_AREAS, componentLabel, componentsIn, pluginComponent } from "@/lib/log-components";
import { moduleChoices, moduleLabel } from "@/lib/plugins";
import { escapeControl, escapeControlKeepLines } from "@/lib/text";
import { isComposingKey } from "../../console/keyboard";
import { Choice, ListSearch, Note, State, Toggle, alertTone, type ChoiceOption } from "../../console/primitives";
import {
  cleanLiveFilters,
  diagEdgeRouteId,
  diagSourceRouteId,
  fmt,
  parseDiagSourceId,
  type DiagSourceRef,
  type Go,
  type LiveFilters,
} from "../../console/routes";
import { capitalise, tablePane, toggle, type FilterGroup, type FilterKind } from "../../console/table";
import { nextTimeRowIndex, relativeTime, timestamp } from "../../console/time";
import { FilterChips, FilterMenu, type FilterChip } from "./filter-menu";
import { followRead } from "./follow-read";
import { ListCount, Loading } from "./loading";
import { NoteRetry, ReadErrorNote, useAlreadyShown } from "./read-note";
import { WaysOn, type WayOn } from "./ways-on";

const SEARCH_DEBOUNCE_MS = 300;

const LOG_TONE: Record<string, string> = {
  error: alertTone.critical,
  warn: alertTone.warning,
  info: alertTone.info,
  debug: "muted",
  trace: "muted",
};

const DEFAULT_PROCESS: EdgeProcess = "edge";

const SEVERITY_LABELS: Record<Severity, string> = {
  error: "Error only",
  warn: "Warn and above",
  info: "Info and above",
  debug: "Debug and above",
  trace: "Trace and above",
};

interface GapNotice {
  code: string;
  severity?: "warning";
  title: string;
  body: string;
}

type StreamStatusKind = "idle" | "ok" | "unavailable" | "busy" | "error";

interface ScopedStreamState {
  scope: string;
  kind: StreamStatusKind;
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

function formatEdgeSourceLabel(s: DiagSource): string {
  const suffix = s.available ? "" : " (unavailable)";
  return `${escapeControl(s.name || s.id)}${suffix}`;
}

function sourceOptionsFor(sources: readonly DiagSource[], activeRef: DiagSourceRef): ChoiceOption[] {
  const rows: ChoiceOption[] = [];
  let hasCore = false;
  for (const s of sources) {
    if (s.kind === "core") {
      if (!hasCore) {
        rows.push({ value: "core", label: "Picket Core" });
        hasCore = true;
      }
      continue;
    }
    rows.push({ value: diagEdgeRouteId(s.id), label: formatEdgeSourceLabel(s) });
  }
  if (!hasCore) {
    rows.unshift({ value: "core", label: "Picket Core" });
  }
  const activeValue = diagSourceRouteId(activeRef);
  if (activeRef.kind === "edge" && !rows.some((r) => r.value === activeValue)) {
    rows.push({ value: activeValue, label: escapeControl(activeRef.id) });
  }
  return rows;
}

function isBusyApiError(error: unknown): boolean {
  return error instanceof ApiError && error.status === 503 && error.code === "busy";
}

function isUnavailableApiError(error: unknown): boolean {
  if (!(error instanceof ApiError)) return false;
  if (error.status === 504 || error.code === "timed_out") return true;
  return error.status === 503 && error.code !== "busy";
}

function diagnosticErrorCopy(error: unknown, nextPage = false): {
  severity: "warning" | "critical";
  title: string;
  body: string;
} {
  if (isBusyApiError(error)) {
    return {
      severity: "warning",
      title: "Gateway diagnostics busy",
      body: "Another diagnostic scan is still running on this gateway. Wait a moment and retry.",
    };
  }
  if (error instanceof ApiError) {
    if (error.status === 503 && error.code === "offline") {
      return {
        severity: "critical",
        title: "Source unavailable",
        body: "The gateway is disconnected, so its diagnostic logs cannot be read right now.",
      };
    }
    if (error.status === 504 || error.code === "timed_out") {
      return {
        severity: "critical",
        title: "Source unavailable",
        body: "The gateway did not answer the diagnostic log request in time.",
      };
    }
  }
  return {
    severity: "critical",
    title: nextPage ? "Could not load older diagnostics" : "Could not load diagnostics",
    body: errorMessage(error),
  };
}

function unicodeCharCount(text: string): number {
  return Array.from(text).length;
}

function withoutFilterKey(filters: LiveFilters | undefined, key: keyof LiveFilters): LiveFilters | undefined {
  if (!filters || !Object.hasOwn(filters, key)) return filters;
  const next: LiveFilters = { ...filters };
  Reflect.deleteProperty(next, key);
  return Object.keys(next).length > 0 ? next : undefined;
}

function DiagnosticsToolbar({
  sourceRef,
  sources,
  downloadDisabled,
  windowKey,
  follow,
  term,
  queryTooLong,
  onSourceChange,
  onWindowChange,
  onFollowChange,
  onTermChange,
  onTermSubmit,
  onExport,
  ...filters
}: Readonly<DiagnosticsFiltersProps & {
  sourceRef: DiagSourceRef;
  sources: DiagSource[];
  downloadDisabled: boolean;
  windowKey: DiagWindow;
  follow: boolean;
  term: string;
  queryTooLong: boolean;
  onSourceChange: (next: string) => void;
  onWindowChange: (next: DiagWindow) => void;
  onFollowChange: (next: boolean) => void;
  onTermChange: (next: string) => void;
  onTermSubmit: () => void;
  onExport: () => void;
}>) {
  const { groups, selected, chips, onChange, clear } = useDiagnosticsFilters({ sourceRef, ...filters });
  const sourceValue = diagSourceRouteId(sourceRef);
  const searchPlaceholder =
    sourceRef.kind === "core" ? "Search messages or modules…" : "Search gateway messages…";

  function handleSearchKeyDown(e: KeyboardEvent<HTMLInputElement>) {
    if (e.key === "Enter" && !isComposingKey(e.nativeEvent)) {
      e.preventDefault();
      onTermSubmit();
    }
  }

  return (
    <>
      <div className="page-heading">
        <h1>Diagnostics</h1>
        <Toggle label="Follow" value={follow} onChange={onFollowChange} />
        <Choice
          small
          icon={Clock3}
          label="Log range"
          value={windowKey}
          options={WINDOWS.map((w) => ({ value: w, label: diagWindowLabel(w) }))}
          onChange={(next) => onWindowChange(next as DiagWindow)}
        />
      </div>
      <div className="log-tools">
        <Choice
          label="Log source"
          value={sourceValue}
          options={sourceOptionsFor(sources, sourceRef)}
          onChange={onSourceChange}
        />
        <ListSearch
          label="Search logs"
          value={term}
          placeholder={searchPlaceholder}
          aria-invalid={queryTooLong || undefined}
          onChange={(e) => onTermChange(e.target.value)}
          onKeyDown={handleSearchKeyDown}
        />
        <FilterMenu active={chips.length > 0} groups={groups} selected={selected} onChange={onChange} clear={clear} />
        <button
          type="button"
          className="tool"
          title="Download logs"
          aria-label="Download logs"
          disabled={downloadDisabled}
          onClick={onExport}
        >
          <Download size={16} />
        </button>
      </div>
      <FilterChips chips={chips} />
    </>
  );
}

/** How the plugins are called. One that isn't there any more has only its id. */
function usePluginLabel(): (module: string) => string {
  const plugins = usePlugins().data?.items;
  return useMemo(() => {
    const choices = moduleChoices((plugins ?? []).map((p) => ({ id: p.module, name: p.name, plugin: true })));
    const labels = new Map(choices.map(({ value, label }) => [value, label]));
    return (module) => labels.get(module) ?? escapeControl(moduleLabel(module, true));
  }, [plugins]);
}

interface DiagnosticsFiltersProps {
  sourceRef: DiagSourceRef;
  severity: Severity | "all";
  processName: EdgeProcess;
  components: string[];
  /** An empty value is the default one. */
  onFiltersChange: (patch: LiveFilters) => void;
}

/** What the log is narrowed to. `process` is a gateway's, and `component` is Core's: its parts and plugins. */
function useDiagnosticsFilters({ sourceRef, severity, processName, components, onFiltersChange }: Readonly<DiagnosticsFiltersProps>) {
  const plugins = usePlugins().data?.items ?? [];
  const pluginLabel = usePluginLabel();
  const option = (id: string, label: string) => ({ id, label, text: label });
  const severityGroup: FilterGroup = {
    kind: "severity",
    mode: "single",
    options: SEVERITIES.map((id) => option(id, SEVERITY_LABELS[id])),
  };
  const processGroup: FilterGroup = {
    kind: "process",
    mode: "single",
    // Core reads the log of one process at a time.
    initial: capitalise(DEFAULT_PROCESS),
    options: PROCESSES.filter((id) => id !== DEFAULT_PROCESS).map((id) => option(id, capitalise(id))),
  };
  // A chosen plugin can have been removed: its lines are still there.
  const ids = new Set([...Object.keys(LOG_AREAS), ...plugins.map((p) => pluginComponent(p.module)), ...components]);
  const componentGroup: FilterGroup = {
    kind: "component",
    options: [...ids].map((id) => option(id, componentLabel(id, pluginLabel))),
  };
  const groups = [severityGroup, sourceRef.kind === "edge" ? processGroup : componentGroup];
  const selected: Partial<Record<FilterKind, string[]>> = {
    severity: severity === "all" ? [] : [severity],
    process: processName === DEFAULT_PROCESS ? [] : [processName],
    component: components,
  };
  const onChange = (kind: FilterKind, id: string) =>
    onFiltersChange({ [kind]: kind === "component" && id ? toggle(components, id).join(",") : id });
  const chips = groups.flatMap(({ kind, options }) =>
    options
      .filter(({ id }) => selected[kind]?.includes(id))
      .map(({ id, text }): FilterChip => ({
        key: `${kind}:${id}`,
        label: `${capitalise(kind)}: ${text}`,
        ariaLabel: `Clear ${kind} filter ${text}`,
        onClear: () => onChange(kind, kind === "component" ? id : ""),
      })),
  );
  return { groups, selected, chips, onChange, clear: () => onFiltersChange({ severity: "", process: "", component: "" }) };
}

function sourceBadge(
  sourceRef: DiagSourceRef,
  selectedSource: DiagSource | undefined,
  sourcesPending: boolean,
  sourcesError: unknown,
  streamStatus: StreamStatusKind,
): { tone: "green" | "amber"; label: string } {
  if (streamStatus === "unavailable") return { tone: "amber", label: "Unavailable" };
  if (sourceRef.kind === "core") return { tone: "green", label: "Available" };
  if (selectedSource) {
    return selectedSource.available
      ? { tone: "green", label: "Available" }
      : { tone: "amber", label: "Unavailable" };
  }
  if (sourcesPending) return { tone: "amber", label: "Checking…" };
  if (sourcesError) {
    return streamStatus === "ok"
      ? { tone: "green", label: "Available" }
      : { tone: "amber", label: "Status unknown" };
  }
  return { tone: "amber", label: "Unavailable" };
}

function renderScopeInterval(windowKey: DiagWindow, from: string | undefined) {
  if (windowKey === "all") return "All kept";
  if (!from) return diagWindowLabel(windowKey);
  return (
    <>
      {diagWindowLabel(windowKey)} (from {timestamp(from)})
    </>
  );
}

function SourceStatusStrip({
  sourceRef,
  selectedSource,
  sourcesPending,
  sourcesError,
  streamStatus,
  windowKey,
  from,
  onRetrySources,
}: Readonly<{
  sourceRef: DiagSourceRef;
  selectedSource: DiagSource | undefined;
  sourcesPending: boolean;
  sourcesError: unknown;
  streamStatus: StreamStatusKind;
  windowKey: DiagWindow;
  from: string | undefined;
  onRetrySources: () => void;
}>) {
  const label = sourceRef.kind === "core" ? "Picket Core" : escapeControl(selectedSource?.name || sourceRef.id);
  const badge = sourceBadge(sourceRef, selectedSource, sourcesPending, sourcesError, streamStatus);
  const storage = diagLogWords(selectedSource?.diag_log);

  return (
    <div className="log-gap">
      <output aria-label="Selected diagnostic scope">
        <strong>{label}</strong> · <State tone={badge.tone}>{badge.label}</State> · Interval:{" "}
        {renderScopeInterval(windowKey, from)}
        {selectedSource?.last_seen && <> · Last seen {relativeTime(selectedSource.last_seen)}</>}
        {storage && storage.tone !== "attention" && <> · {escapeControl(storage.text)}</>}
      </output>
      <p className="muted">
        Exports include up to the last 72 hours of matching entries (max 10 MiB) and may contain local addresses,
        names, or file paths — review before sharing.
      </p>
      {sourcesError != null && (
        <ReadErrorNote
          title="Could not load diagnostic sources"
          error={sourcesError}
          onRetry={onRetrySources}
        />
      )}
      {storage?.tone === "attention" && (
        <Note severity="warning" title="Gateway diagnostic storage notice">
          <p>{escapeControl(storage.text)}</p>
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

function rowTargetOf(row: DiagRow, pluginLabel: (module: string) => string): string | null {
  if ("plugin" in row && row.plugin) return pluginLabel(row.plugin);
  if ("target" in row && typeof row.target === "string" && row.target !== "") {
    return escapeControl(row.target);
  }
  return null;
}

function DiagnosticsErrorActions({
  sourceRef,
  gatewayExists,
  go,
}: Readonly<{
  sourceRef: DiagSourceRef;
  gatewayExists: boolean;
  go: Go;
}>) {
  if (sourceRef.kind !== "edge") return null;
  return (
    <div className="live-banner-actions">
      {gatewayExists && (
        <a className="action secondary" {...go.link("unifi", sourceRef.id)}>
          Open gateway
        </a>
      )}
      <a className="action secondary" {...go.link("diagnostics", "core", sourceRef.id)}>
        Search Core logs
      </a>
    </div>
  );
}

function DiagnosticsLogRows({
  rows,
  focusedTimeRow,
  onSelectRow,
}: Readonly<{
  rows: DiagRow[];
  focusedTimeRow: number;
  onSelectRow: (index: number) => void;
}>) {
  const pluginLabel = usePluginLabel();
  return (
    <tbody>
      {rows.map((row, rowIndex) => {
        const target = rowTargetOf(row, pluginLabel);
        return (
          <tr key={row.id}>
            <td>
              {timestamp(row.at, undefined, {
                tabIndex: rowIndex === focusedTimeRow ? 0 : -1,
                onFocus: () => onSelectRow(rowIndex),
                onKeyDown(event) {
                  const targetIndex = nextTimeRowIndex(event.key, rowIndex, rows.length);
                  if (targetIndex < 0 || targetIndex === rowIndex) return;
                  event.preventDefault();
                  onSelectRow(targetIndex);
                  const buttons = event.currentTarget
                    .closest("tbody")
                    ?.querySelectorAll<HTMLButtonElement>(".time-trigger");
                  buttons?.[targetIndex]?.focus();
                },
              })}
            </td>
            <td className={LOG_TONE[row.severity] ?? "muted"}>{capitalise(row.severity)}</td>
            <td>
              {escapeControlKeepLines(row.text)}
              {target && <small>{target}</small>}
            </td>
          </tr>
        );
      })}
    </tbody>
  );
}

function DiagnosticsPagerFooter({
  sourceRef,
  gatewayExists,
  follow,
  initialLoading,
  firstReadFailed,
  rowCount,
  hasNextPage,
  isFetching,
  loadingMore,
  nextPageError,
  onLoadMore,
  go,
}: Readonly<{
  sourceRef: DiagSourceRef;
  gatewayExists: boolean;
  follow: boolean;
  initialLoading: boolean;
  firstReadFailed: boolean;
  rowCount: number;
  hasNextPage: boolean;
  isFetching: boolean;
  loadingMore: boolean;
  nextPageError: ReturnType<typeof diagnosticErrorCopy> | null;
  onLoadMore: () => void;
  go: Go;
}>) {
  return (
    // eslint-disable-next-line no-restricted-syntax -- its rows scroll with the live tail, which ListPage has no ref for
    <footer className="live-pager">
      {!firstReadFailed && <ListCount pending={initialLoading}>{pagerSummaryText(rowCount, hasNextPage)}</ListCount>}
      {nextPageError ? (
        <div className="log-gap" role="alert">
          <Note
            severity={nextPageError.severity}
            title={nextPageError.title}
            action={<NoteRetry retrying={isFetching} onRetry={onLoadMore} />}
          >
            <p>{nextPageError.body}</p>
            {follow && <p>Live updates pause until this older page is retried.</p>}
            <DiagnosticsErrorActions sourceRef={sourceRef} gatewayExists={gatewayExists} go={go} />
          </Note>
        </div>
      ) : (
        hasNextPage && (
          <button
            type="button"
            className="action secondary"
            disabled={isFetching}
            aria-busy={loadingMore}
            onClick={onLoadMore}
          >
            {loadingMore ? "Loading…" : "Load more"}
          </button>
        )
      )}
    </footer>
  );
}

function DiagnosticsLogTable({
  sourceRef,
  gatewayExists,
  follow,
  initialLoading,
  rows,
  gaps,
  error,
  isFetchNextPageError,
  isFetching,
  isPaused,
  loadingMore,
  hasNextPage,
  scrollRef,
  onRetry,
  onLoadMore,
  waysOn,
  go,
}: Readonly<{
  sourceRef: DiagSourceRef;
  gatewayExists: boolean;
  follow: boolean;
  initialLoading: boolean;
  rows: DiagRow[];
  gaps: GapNotice[];
  error: unknown;
  isFetchNextPageError: boolean;
  isFetching: boolean;
  isPaused: boolean;
  loadingMore: boolean;
  hasNextPage: boolean;
  scrollRef: RefObject<HTMLDivElement | null>;
  onRetry: () => void;
  onLoadMore: () => void;
  /** Offered while there are no rows. */
  waysOn: readonly (WayOn | false)[];
  go: Go;
}>) {
  const [activeTimeRow, setActiveTimeRow] = useState(0);
  const focusedTimeRow = rows.length > 0 ? Math.min(activeTimeRow, rows.length - 1) : 0;
  const errorCopy = useAlreadyShown(error) || error == null ? null : diagnosticErrorCopy(error, isFetchNextPageError);
  const firstReadFailed = error != null && !isFetchNextPageError;
  const topError = firstReadFailed ? errorCopy : null;
  const nextPageError = isFetchNextPageError ? errorCopy : null;
  const emptyMessage = hasNextPage
    ? "No matches in the newest scanned log slice. Load more to search older logs."
    : "No matching log entries.";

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

      {follow && isPaused && (
        <output className="log-gap">
          <Note severity="warning" title="Follow cannot refresh offline">
            <p>Follow resumes when the browser is back online.</p>
          </Note>
        </output>
      )}

      {topError && (
        <div className="log-gap" role="alert">
          <Note
            severity={topError.severity}
            title={topError.title}
            action={<NoteRetry retrying={isFetching} onRetry={onRetry} />}
          >
            <p>{topError.body}</p>
            <DiagnosticsErrorActions sourceRef={sourceRef} gatewayExists={gatewayExists} go={go} />
          </Note>
        </div>
      )}

      <div className="grid-scroll" ref={scrollRef}>
        <table aria-label="Diagnostic logs" className="grid log-lines">
          <thead>
            <tr>
              <th scope="col">Date and time</th>
              <th scope="col">Severity</th>
              <th scope="col">Message</th>
            </tr>
          </thead>
          <DiagnosticsLogRows rows={rows} focusedTimeRow={focusedTimeRow} onSelectRow={setActiveTimeRow} />
        </table>
        {!initialLoading && !firstReadFailed && rows.length === 0 && (
          <p className="log-empty">
            {emptyMessage} <WaysOn ways={waysOn} />
          </p>
        )}
        {initialLoading && <Loading layout="list">Loading diagnostic logs…</Loading>}
      </div>

      <DiagnosticsPagerFooter
        sourceRef={sourceRef}
        gatewayExists={gatewayExists}
        follow={follow}
        initialLoading={initialLoading}
        firstReadFailed={firstReadFailed && rows.length === 0}
        rowCount={rows.length}
        hasNextPage={hasNextPage}
        isFetching={isFetching}
        loadingMore={loadingMore}
        nextPageError={nextPageError}
        onLoadMore={onLoadMore}
        go={go}
      />
    </>
  );
}

interface DiagnosticsFilter {
  window: DiagWindow;
  severity: Severity | undefined;
  q: string | undefined;
  process?: EdgeProcess;
  /** Of Core's lines, separated by commas. */
  component?: string;
}

function windowStartIso(nowMs: number, win: DiagWindow): string | undefined {
  if (win === "all") return undefined;
  return new Date(nowMs - WINDOW_SECONDS[win] * 1000).toISOString();
}

function fetchDiagnosticsPage(
  sourceRef: DiagSourceRef,
  filter: DiagnosticsFilter,
  processName: EdgeProcess,
  from: string | undefined,
  cursor: string | undefined,
  signal: AbortSignal,
): Promise<DiagPage | EdgeDiagPage> {
  if (sourceRef.kind === "core") {
    return unwrap(
      client.GET("/api/ui/v1/diagnostics/core", {
        params: {
          query: {
            limit: 100,
            ...(from ? { from } : {}),
            ...(cursor ? { cursor } : {}),
            ...(filter.severity ? { severity: filter.severity } : {}),
            ...(filter.q ? { q: filter.q } : {}),
            ...(filter.component ? { component: filter.component } : {}),
          },
        },
        signal,
      }),
    );
  }
  return unwrap(
    client.GET("/api/ui/v1/diagnostics/edges/{id}", {
      params: {
        path: { id: sourceRef.id },
        query: {
          limit: 100,
          process: processName,
          ...(from ? { from } : {}),
          ...(cursor ? { cursor } : {}),
          ...(filter.severity ? { severity: filter.severity } : {}),
          ...(filter.q ? { q: filter.q } : {}),
        },
      },
      signal,
    }),
  );
}

function classifyStreamStatus(error: unknown, hasData: boolean): StreamStatusKind {
  if (isUnavailableApiError(error)) return "unavailable";
  if (isBusyApiError(error)) return "busy";
  if (error != null) return "error";
  if (hasData) return "ok";
  return "idle";
}

function initPinnedFrom(
  pinned: Map<string, string | undefined>,
  scopeKey: string,
  win: DiagWindow,
): string | undefined {
  if (win === "all") return undefined;
  if (pinned.has(scopeKey)) return pinned.get(scopeKey);
  const initialFrom = windowStartIso(Date.now(), win);
  pinned.set(scopeKey, initialFrom);
  return initialFrom;
}

function resolvePageFrom(
  pinned: Map<string, string | undefined>,
  scopeKey: string,
  win: DiagWindow,
  follow: boolean,
  cursor: string | undefined,
): { from: string | undefined; updated: boolean } {
  if (win === "all") return { from: undefined, updated: false };
  if (cursor !== undefined) return { from: pinned.get(scopeKey), updated: false };
  const from = follow ? windowStartIso(Date.now(), win) : (pinned.get(scopeKey) ?? windowStartIso(Date.now(), win));
  pinned.set(scopeKey, from);
  return { from, updated: true };
}

function buildKeepInWindow(win: DiagWindow): () => (row: DiagRow) => boolean {
  return () => {
    if (win === "all") return () => true;
    const cutoff = Date.now() - WINDOW_SECONDS[win] * 1000;
    return (row: DiagRow) => {
      const at = Date.parse(row.at);
      return Number.isNaN(at) || at >= cutoff;
    };
  };
}

function LiveDiagnosticsStream({
  sourceRef,
  gatewayExists,
  filter,
  processName,
  follow,
  onDisplayFromChange,
  onStreamStateChange,
  waysOn,
  go,
}: Readonly<{
  sourceRef: DiagSourceRef;
  gatewayExists: boolean;
  filter: DiagnosticsFilter;
  processName: EdgeProcess;
  follow: boolean;
  onDisplayFromChange: (from: string | undefined) => void;
  onStreamStateChange: (state: ScopedStreamState | null) => void;
  waysOn: readonly (WayOn | false)[];
  go: Go;
}>) {
  const qc = useQueryClient();
  const scrollRef = useRef<HTMLDivElement | null>(null);
  const pinnedFromRef = useRef<Map<string, string | undefined>>(new Map());
  const sourceScope = diagSourceRouteId(sourceRef);
  const queryKey = useMemo(
    () => qk.diagnostics(sourceRef.kind, sourceRef.id, filter),
    [sourceRef.kind, sourceRef.id, filter],
  );
  const scopeKey = useMemo(() => JSON.stringify(queryKey), [queryKey]);

  useEffect(() => {
    const pane = tablePane(scrollRef.current);
    if (pane) pane.scrollTop = 0;
    const pinned = pinnedFromRef.current;
    onDisplayFromChange(initPinnedFrom(pinned, scopeKey, filter.window));
    return () => {
      pinned.delete(scopeKey);
    };
  }, [scopeKey, filter.window, onDisplayFromChange]);

  const fetchPage = useCallback(
    (cursor: string | undefined, signal: AbortSignal) => {
      const { from, updated } = resolvePageFrom(pinnedFromRef.current, scopeKey, filter.window, follow, cursor);
      if (updated) onDisplayFromChange(from);
      const read = (readSignal: AbortSignal) => fetchDiagnosticsPage(sourceRef, filter, processName, from, cursor, readSignal);
      return follow ? followRead(signal, read) : read(signal);
    },
    [sourceRef, filter, processName, follow, scopeKey, onDisplayFromChange],
  );

  const keepInWindow = useMemo(() => buildKeepInWindow(filter.window), [filter.window]);

  const list = usePagedList<DiagPage | EdgeDiagPage>({
    queryKey,
    fetchPage,
    rowKey: (row) => row.id,
    keep: follow && filter.window !== "all" ? keepInWindow : undefined,
    interval: follow ? 5_000 : undefined,
  });

  const prevFollowRef = useRef(follow);
  useEffect(() => {
    const wasFollowing = prevFollowRef.current;
    prevFollowRef.current = follow;
    if (wasFollowing || !follow) return;
    const pane = tablePane(scrollRef.current);
    if (pane) pane.scrollTop = 0;
    // A read from before may take as long as it needs, and Follow would wait for it.
    void qc.cancelQueries({ queryKey, exact: true }).then(() => refreshPagedLists(qc, { queryKey, exact: true }));
  }, [follow, qc, queryKey]);

  const streamKind = classifyStreamStatus(list.error, list.data !== undefined);
  useEffect(() => {
    onStreamStateChange({ scope: sourceScope, kind: streamKind });
  }, [sourceScope, streamKind, onStreamStateChange]);

  useEffect(() => {
    return () => {
      onStreamStateChange(null);
    };
  }, [onStreamStateChange]);

  const rows = useMemo(() => list.data?.pages.flatMap((p) => p.items) ?? [], [list.data]);
  const gaps = useMemo(() => collectPageGaps(list.data?.pages), [list.data]);

  return (
    <DiagnosticsLogTable
      sourceRef={sourceRef}
      gatewayExists={gatewayExists}
      follow={follow}
      initialLoading={list.data === undefined && list.error == null}
      rows={rows}
      gaps={gaps}
      error={list.error}
      isFetchNextPageError={list.isFetchNextPageError}
      loadingMore={list.isFetchingNextPage}
      isPaused={list.isPaused}
      hasNextPage={list.hasNextPage}
      isFetching={list.isFetching}
      scrollRef={scrollRef}
      onRetry={() => {
        if (rows.length === 0) pinnedFromRef.current.delete(scopeKey);
        void list.refetch();
      }}
      onLoadMore={() => void list.fetchNextPage()}
      waysOn={waysOn}
      go={go}
    />
  );
}

async function exportDiagnosticsLogs(
  sourceRef: DiagSourceRef,
  from: string | undefined,
  filter: DiagnosticsFilter,
  processName: EdgeProcess,
  opts: { signal: AbortSignal; onProgress: (received: number, total: number | null) => void },
): Promise<{ name: string; bytes: number }> {
  const fallbackName =
    sourceRef.kind === "core"
      ? "picket-core-logs.txt"
      : `picket-${sourceRef.id}-${processName}-logs.txt`;
  let saved: { name: string; bytes: number } = { name: fallbackName, bytes: 0 };
  const downloadOpts = {
    ...opts,
    onSaved: (info: { name: string; bytes: number }) => {
      saved = info;
    },
  };
  if (sourceRef.kind === "core") {
    await download(
      "/diagnostics/core/export",
      { from, severity: filter.severity, q: filter.q, component: filter.component },
      fallbackName,
      downloadOpts,
    );
    return saved;
  }
  await download(
    `/diagnostics/edges/${encodeURIComponent(sourceRef.id)}/export`,
    { from, process: processName, severity: filter.severity, q: filter.q },
    fallbackName,
    downloadOpts,
  );
  return saved;
}

function asDiagWindow(value: string | undefined): DiagWindow {
  return WINDOWS.includes(value as DiagWindow) ? (value as DiagWindow) : "24h";
}

function asDiagSeverity(value: string | undefined): Severity | "all" {
  return SEVERITIES.includes(value as Severity) ? (value as Severity) : "all";
}

function asDiagProcess(value: string | undefined): EdgeProcess {
  return PROCESSES.includes(value as EdgeProcess) ? (value as EdgeProcess) : DEFAULT_PROCESS;
}

interface ExportFeedbackState {
  seq: number;
  scopeKey: string;
  phase: "preparing" | "done" | "error";
  received: number;
  total: number | null;
  fileName: string;
  bytes: number;
  error: string;
}

function makeExportState(
  seq: number,
  scopeKey: string,
  phase: ExportFeedbackState["phase"],
  extra: Partial<Omit<ExportFeedbackState, "seq" | "scopeKey" | "phase">> = {},
): ExportFeedbackState {
  return {
    seq,
    scopeKey,
    phase,
    received: extra.received ?? 0,
    total: extra.total ?? null,
    fileName: extra.fileName ?? "",
    bytes: extra.bytes ?? 0,
    error: extra.error ?? "",
  };
}

function useScopedDiagnosticsExport(scopeKey: string) {
  const [state, setState] = useState<ExportFeedbackState | null>(null);
  const seqRef = useRef(0);
  const ctrlRef = useRef<AbortController | null>(null);
  const ctrlScopeRef = useRef<string | null>(null);
  const activeScopeRef = useRef(scopeKey);

  const clearController = useCallback(() => {
    ctrlRef.current = null;
    ctrlScopeRef.current = null;
  }, []);

  const abortActive = useCallback(() => {
    seqRef.current += 1;
    ctrlRef.current?.abort();
    clearController();
  }, [clearController]);

  useEffect(() => {
    activeScopeRef.current = scopeKey;
    if (ctrlScopeRef.current !== null && ctrlScopeRef.current !== scopeKey) {
      abortActive();
    }
  }, [scopeKey, abortActive]);

  useEffect(() => abortActive, [abortActive]);

  const cancel = useCallback(() => {
    abortActive();
    setState(null);
  }, [abortActive]);

  const run = useCallback(
    async (
      targetScope: string,
      sourceRef: DiagSourceRef,
      from: string | undefined,
      filter: DiagnosticsFilter,
      processName: EdgeProcess,
    ) => {
      abortActive();
      const seq = seqRef.current;
      const ctrl = new AbortController();
      ctrl.signal.addEventListener(
        "abort",
        () => {
          setState((cur) => (cur?.phase === "preparing" && cur.seq === seq ? null : cur));
        },
        { once: true },
      );
      ctrlRef.current = ctrl;
      ctrlScopeRef.current = targetScope;
      activeScopeRef.current = targetScope;
      setState(makeExportState(seq, targetScope, "preparing"));
      const isCurrent = () => seqRef.current === seq && activeScopeRef.current === targetScope;
      try {
        const result = await exportDiagnosticsLogs(sourceRef, from, filter, processName, {
          signal: ctrl.signal,
          onProgress: (received, total) => {
            if (!isCurrent()) return;
            setState((cur) => (cur?.phase === "preparing" && cur.seq === seq ? { ...cur, received, total } : cur));
          },
        });
        if (!isCurrent() || ctrl.signal.aborted) return;
        clearController();
        setState(
          makeExportState(seq, targetScope, "done", {
            received: result.bytes,
            total: result.bytes,
            fileName: result.name,
            bytes: result.bytes,
          }),
        );
      } catch (e) {
        if (isDownloadCancelled(e, ctrl.signal) || !isCurrent()) return;
        clearController();
        setState(makeExportState(seq, targetScope, "error", { error: errorMessage(e) }));
      }
    },
    [abortActive, clearController],
  );

  const scoped = state?.scopeKey === scopeKey ? state : null;
  return {
    exporting: scoped?.phase === "preparing",
    feedback: scoped,
    cancel,
    run,
  };
}

function formatExportProgress(received: number, total: number | null): string {
  if (received <= 0) return "";
  if (total) return ` (${formatBytes(received)} / ${formatBytes(total)})`;
  return ` (${formatBytes(received)})`;
}

function ExportFeedbackBanner({
  feedback,
  onCancel,
  onRetry,
}: Readonly<{
  feedback: ExportFeedbackState | null;
  onCancel: () => void;
  onRetry: () => void;
}>) {
  if (!feedback) return null;
  if (feedback.phase === "preparing") {
    const progress = formatExportProgress(feedback.received, feedback.total);
    return (
      <div className="log-gap">
        <Note title="Preparing diagnostic export">
          <output aria-live="polite">
            Collecting matching log entries{progress}…
          </output>
          <div className="live-banner-actions">
            <button type="button" className="action secondary" onClick={onCancel}>
              Cancel download
            </button>
          </div>
        </Note>
      </div>
    );
  }
  if (feedback.phase === "done") {
    return (
      <div className="log-gap">
        <Note title="Export downloaded">
          <output aria-live="polite">
            Saved {escapeControl(feedback.fileName)} ({formatBytes(feedback.bytes)}). Review exported entries for local
            addresses, names, or paths before sharing.
          </output>
        </Note>
      </div>
    );
  }
  return (
    <div className="log-gap" role="alert">
      <Note
        severity="warning"
        title="Could not export logs"
        action={<NoteRetry label="Retry download" onRetry={onRetry} />}
      >
        <p>{feedback.error}</p>
      </Note>
    </div>
  );
}

function SourceAvailabilityNotices({
  sourceRef,
  queryTooLong,
  overLimitCount,
  sourceMissing,
  sourceOffline,
  awaitingSourceState,
  onRetrySources,
  go,
}: Readonly<{
  sourceRef: DiagSourceRef;
  queryTooLong: boolean;
  overLimitCount: number;
  sourceMissing: boolean;
  sourceOffline: boolean;
  awaitingSourceState: boolean;
  onRetrySources: () => void;
  go: Go;
}>) {
  return (
    <>
      {queryTooLong && (
        <div className="log-gap" role="alert">
          <Note severity="warning" title="Search query too long">
            <p>
              Diagnostic search queries are limited to {MAX_DIAG_QUERY_CHARS} characters (currently {overLimitCount}).
              Shorten the search text to read or export logs.
            </p>
          </Note>
        </div>
      )}

      {sourceMissing && (
        <output className="log-gap">
          <Note severity="warning" title="Gateway not found">
            <p>
              No gateway with ID <code>{escapeControl(sourceRef.id)}</code> exists in Core&apos;s diagnostic sources.
            </p>
            <div className="live-banner-actions">
              <button type="button" className="action secondary" onClick={onRetrySources}>
                Retry
              </button>
              <a className="action secondary" {...go.link("diagnostics", "core", sourceRef.id)}>
                Search Core logs
              </a>
            </div>
          </Note>
        </output>
      )}

      {sourceOffline && (
        <output className="log-gap">
          <Note severity="warning" title="Source unavailable">
            <p>
              Gateway logs are unavailable while disconnected. The selected source and interval remain visible so you
              can retry once it reconnects or inspect Core logs instead.
            </p>
            <div className="live-banner-actions">
              <button type="button" className="action secondary" onClick={onRetrySources}>
                Check availability
              </button>
              <a className="action secondary" {...go.link("unifi", sourceRef.id)}>
                Open gateway
              </a>
              <a className="action secondary" {...go.link("diagnostics", "core", sourceRef.id)}>
                Search Core logs
              </a>
            </div>
          </Note>
        </output>
      )}

      {!sourceOffline && !sourceMissing && awaitingSourceState && (
        <Loading layout="list">Loading diagnostic sources…</Loading>
      )}
    </>
  );
}

function exportScopeKeyFor(sourceValue: string, filter: DiagnosticsFilter): string {
  return JSON.stringify([sourceValue, filter.window, filter.severity ?? "", filter.q ?? "", filter.process ?? "", filter.component ?? ""]);
}

function exportFromFor(windowKey: DiagWindow, follow: boolean, displayFrom: string | undefined): string | undefined {
  if (windowKey === "all") return undefined;
  if (follow) return windowStartIso(Date.now(), windowKey);
  return displayFrom ?? windowStartIso(Date.now(), windowKey);
}

function useDebouncedDiagSearch(
  sourceValue: string,
  search: string,
  onRouteChange: (patch: { search?: string; filters?: LiveFilters }, replace?: boolean) => void,
) {
  const resetKey = `${sourceValue}\0${search}`;
  const [draftState, setDraftState] = useState<{ key: string; value: string } | null>(null);
  const draftSearch = draftState?.key === resetKey ? draftState.value : search;
  const debounceRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const cancel = useCallback(() => {
    if (debounceRef.current === null) return;
    clearTimeout(debounceRef.current);
    debounceRef.current = null;
  }, []);

  useEffect(() => {
    cancel();
  }, [resetKey, cancel]);

  useEffect(() => cancel, [cancel]);

  const draftChars = unicodeCharCount(draftSearch.trim());
  const committedChars = unicodeCharCount(search.trim());
  const queryTooLong = draftChars > MAX_DIAG_QUERY_CHARS || committedChars > MAX_DIAG_QUERY_CHARS;
  const overLimitCount = Math.max(draftChars, committedChars);

  const onChange = useCallback(
    (next: string) => {
      setDraftState({ key: resetKey, value: next });
      cancel();
      if (unicodeCharCount(next.trim()) > MAX_DIAG_QUERY_CHARS) return;
      if (next === "") {
        onRouteChange({ search: "" });
        return;
      }
      debounceRef.current = setTimeout(() => {
        debounceRef.current = null;
        onRouteChange({ search: next });
      }, SEARCH_DEBOUNCE_MS);
    },
    [resetKey, cancel, onRouteChange],
  );

  const onSubmit = useCallback(() => {
    cancel();
    if (unicodeCharCount(draftSearch.trim()) > MAX_DIAG_QUERY_CHARS) return;
    if (draftSearch !== search) onRouteChange({ search: draftSearch });
  }, [cancel, draftSearch, search, onRouteChange]);

  const clear = useCallback(() => {
    cancel();
    setDraftState(null);
  }, [cancel]);

  return { draftSearch, queryTooLong, overLimitCount, cancel, clear, onChange, onSubmit };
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
  onRouteChange: (patch: { search?: string; filters?: LiveFilters }, replace?: boolean) => void;
  go: Go;
}>) {
  const sourceRef = useMemo(() => parseDiagSourceId(source), [source]);
  const sourceValue = diagSourceRouteId(sourceRef);
  const sourcesQuery = useQuery({
    queryKey: qk.diagSources,
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/diagnostics/sources", { signal })),
  });
  const sources = sourcesQuery.data ?? [];
  const selectedSource = sources.find((s) => s.kind === sourceRef.kind && s.id === sourceRef.id);
  const isEdge = sourceRef.kind === "edge";
  const awaitingSourceState = isEdge && sourcesQuery.isPending && selectedSource === undefined;
  const sourceMissing = isEdge && sourcesQuery.isSuccess && selectedSource === undefined;
  const sourceOffline = isEdge && selectedSource !== undefined && !selectedSource.available;

  // `process` is a gateway's, and `component` is Core's.
  const strange = isEdge ? "component" : "process";
  useEffect(() => {
    if (filters?.[strange]) {
      onRouteChange({ filters: withoutFilterKey(filters, strange) }, true);
    }
  }, [strange, filters, onRouteChange]);

  const windowKey = asDiagWindow(filters?.window);
  const severity = asDiagSeverity(filters?.severity);
  const processName = asDiagProcess(filters?.process);
  const component = componentsIn(filters?.component).join(",");
  const [follow, setFollow] = useState(false);
  const [displayFrom, setDisplayFrom] = useState<string | undefined>(() => windowStartIso(Date.now(), windowKey));
  const [streamState, setStreamState] = useState<ScopedStreamState | null>(null);
  const diagSearch = useDebouncedDiagSearch(sourceValue, search, onRouteChange);

  const committedQuery = search.trim() || undefined;
  const filter = useMemo<DiagnosticsFilter>(
    () => ({
      window: windowKey,
      severity: severity === "all" ? undefined : severity,
      q: committedQuery,
      ...(sourceRef.kind === "edge" ? { process: processName } : { component: component || undefined }),
    }),
    [windowKey, severity, committedQuery, sourceRef.kind, processName, component],
  );

  const exportScopeKey = useMemo(() => exportScopeKeyFor(sourceValue, filter), [sourceValue, filter]);
  const diagExport = useScopedDiagnosticsExport(exportScopeKey);

  const streamStatus: StreamStatusKind = streamState?.scope === sourceValue ? streamState.kind : "idle";
  const downloadDisabled =
    diagExport.exporting ||
    sourceOffline ||
    sourceMissing ||
    awaitingSourceState ||
    streamStatus === "unavailable" ||
    diagSearch.queryTooLong;

  function changeFilters(patch: LiveFilters) {
    const nextFilters = cleanLiveFilters({ ...filters, ...patch });
    if (diagSearch.draftSearch !== search && !diagSearch.queryTooLong) {
      diagSearch.cancel();
      onRouteChange({ search: diagSearch.draftSearch, filters: nextFilters });
      return;
    }
    onRouteChange({ filters: nextFilters });
  }

  function handleExport() {
    if (diagSearch.queryTooLong) return;
    diagSearch.cancel();
    const activeSearch = diagSearch.draftSearch;
    if (activeSearch !== search) onRouteChange({ search: activeSearch });
    const exportFilter: DiagnosticsFilter = { ...filter, q: activeSearch.trim() || undefined };
    const exportFrom = exportFromFor(windowKey, follow, displayFrom);
    void diagExport.run(exportScopeKeyFor(sourceValue, exportFilter), sourceRef, exportFrom, exportFilter, processName);
  }

  function changeWindow(win: DiagWindow) {
    setDisplayFrom(windowStartIso(Date.now(), win));
    changeFilters({ window: win === "24h" ? "" : win });
  }

  const narrowed = severity !== "all" || processName !== DEFAULT_PROCESS || component !== "" || committedQuery !== undefined;
  const waysOn = [
    narrowed && {
      label: "Clear filters",
      go: () => {
        diagSearch.clear();
        onRouteChange(
          { search: "", filters: cleanLiveFilters({ ...filters, severity: "", process: "", component: "" }) },
          false,
        );
      },
    },
    windowKey !== "all" && { label: "Show all kept entries", go: () => changeWindow("all") },
  ];
  const canStream = !sourceOffline && !sourceMissing && !awaitingSourceState && !diagSearch.queryTooLong;

  return (
    <>
      <DiagnosticsToolbar
        sourceRef={sourceRef}
        sources={sources}
        downloadDisabled={downloadDisabled}
        processName={processName}
        windowKey={windowKey}
        severity={severity}
        follow={follow}
        term={diagSearch.draftSearch}
        queryTooLong={diagSearch.queryTooLong}
        onSourceChange={(nextValue) => {
          diagSearch.cancel();
          diagExport.cancel();
          setStreamState(null);
          const nextRef = parseDiagSourceId(nextValue);
          const nextFilters = withoutFilterKey(filters, nextRef.kind === "core" ? "process" : "component");
          const nextSearch = diagSearch.queryTooLong ? search : diagSearch.draftSearch;
          go("diagnostics", nextValue, nextSearch, undefined, undefined, nextFilters);
        }}
        onWindowChange={changeWindow}
        onFollowChange={setFollow}
        onTermChange={diagSearch.onChange}
        onTermSubmit={diagSearch.onSubmit}
        onExport={handleExport}
        components={componentsIn(component)}
        onFiltersChange={changeFilters}
      />

      <SourceStatusStrip
        sourceRef={sourceRef}
        selectedSource={selectedSource}
        sourcesPending={sourcesQuery.isPending}
        sourcesError={sourcesQuery.error}
        streamStatus={streamStatus}
        windowKey={windowKey}
        from={displayFrom}
        onRetrySources={() => void sourcesQuery.refetch()}
      />

      <ExportFeedbackBanner
        feedback={diagExport.feedback}
        onCancel={diagExport.cancel}
        onRetry={handleExport}
      />

      <SourceAvailabilityNotices
        sourceRef={sourceRef}
        queryTooLong={diagSearch.queryTooLong}
        overLimitCount={diagSearch.overLimitCount}
        sourceMissing={sourceMissing}
        sourceOffline={sourceOffline}
        awaitingSourceState={awaitingSourceState}
        onRetrySources={() => void sourcesQuery.refetch()}
        go={go}
      />

      {canStream && (
        <LiveDiagnosticsStream
          sourceRef={sourceRef}
          gatewayExists={selectedSource !== undefined}
          filter={filter}
          processName={processName}
          follow={follow}
          onDisplayFromChange={setDisplayFrom}
          onStreamStateChange={setStreamState}
          waysOn={waysOn}
          go={go}
        />
      )}
    </>
  );
}
