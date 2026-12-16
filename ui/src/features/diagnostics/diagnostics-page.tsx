import * as React from "react";
import { useNavigate, useSearch } from "@tanstack/react-router";
import { useQuery } from "@tanstack/react-query";
import { DownloadIcon, SearchIcon } from "lucide-react";
import { client, download, unwrap } from "@/api/http";
import type { components } from "@/api/schema";
import { usePagedList } from "@/api/queries/paged";
import { OutcomeNote, useOutcome } from "@/components/patterns/outcome";
import { Empty, Explain, Facts, PageHeader, Panel } from "@/components/patterns/page";
import { ErrorState, LoadingState, PagedListError, QueryView } from "@/components/patterns/states";
import { SafeText } from "@/components/patterns/text";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { StatusText } from "@/components/patterns/status";
import { formatTime } from "@/lib/format";
import { EdgeLink } from "@/features/edges/edge-link";
import { connectionWords, diagLogWords } from "@/features/edges/facts";
import { PROCESSES, SEVERITIES, WINDOWS, WINDOW_SECONDS, type DiagnosticsSearch, type EdgeProcess, type Severity } from "./search";

type Source = components["schemas"]["DiagSource"];
type Line = components["schemas"]["DiagRecord"] | components["schemas"]["EdgeDiagRecord"];
type Page = components["schemas"]["DiagPage"];
type EdgePage = components["schemas"]["EdgeDiagPage"];

const ANY = "__any__";
/** How often Follow reads the newest lines. */
export const FOLLOW_MS = 5_000;

const SEVERITY_WORD: Record<Severity, string> = {
  error: "Error",
  warn: "Warning",
  info: "Info",
  debug: "Debug",
  trace: "Trace",
};
const PROCESS_WORD: Record<EdgeProcess, string> = {
  edge: "picket-edge",
  helper: "picket-edge-helper",
  updater: "picket-edge-update",
};
const WINDOW_WORD = {
  "15m": "Last 15 minutes",
  "1h": "Last hour",
  "6h": "Last 6 hours",
  "24h": "Last 24 hours",
} as const;

const SEVERITY_BADGE = { error: "destructive", warn: "warning", info: "outline", debug: "outline", trace: "outline" } as const satisfies Record<Severity, string>;

function SeverityBadge({ severity }: Readonly<{ severity: Severity }>) {
  return <Badge variant={SEVERITY_BADGE[severity]}>{SEVERITY_WORD[severity]}</Badge>;
}

function Lines({ lines }: Readonly<{ lines: Line[] }>) {
  return (
    <ol aria-label="Diagnostic lines" className="divide-y rounded-md border">
      {lines.map((l) => (
        <li key={l.id} className="grid gap-1 px-3 py-2 sm:grid-cols-[auto_auto_1fr] sm:gap-3">
          <time dateTime={l.at} className="text-small whitespace-nowrap text-muted-foreground tabular-nums">
            {formatTime(l.at)}
          </time>
          <span>
            <SeverityBadge severity={l.severity} />
          </span>
          <span className="min-w-0">
            <SafeText mono multiline className="text-small">
              {l.text}
            </SafeText>
            {"target" in l && (
              <SafeText mono className="block text-caption text-muted-foreground">
                {l.target}
              </SafeText>
            )}
          </span>
        </li>
      ))}
    </ol>
  );
}

/** What core's last page says of missing lines, once no older page is left. */
function Gap({ pages, more }: Readonly<{ pages: Page[]; more: boolean }>) {
  const gap = more ? null : pages.at(-1)?.gap;
  if (gap === "dropped") return <Explain>Older lines were dropped: core keeps only its newest 8 MiB of diagnostics, and none from before it last started.</Explain>;
  if (gap === "restarted") return <Explain>Core restarted since these lines were read: the lines from before the restart are gone.</Explain>;
  return null;
}

/** The start of the chosen time window, now; none for all kept lines. */
function windowStart(search: DiagnosticsSearch): string | undefined {
  return search.window ? new Date(Date.now() - WINDOW_SECONDS[search.window] * 1000).toISOString() : undefined;
}

/** Export of a source's lines (`path`) with the page's filters, and what to check before sharing it. */
function Export({ path, search, extra, fallbackName }: Readonly<{ path: string; search: DiagnosticsSearch; extra?: Record<string, string>; fallbackName: string }>) {
  const action = useOutcome();
  const run = () =>
    void action.run({ doing: "Preparing the export…", done: "The export was downloaded", failed: "The export was not downloaded" }, () =>
      download(path, { ...extra, severity: search.severity, q: search.q, from: windowStart(search) }, fallbackName),
    );
  return (
    <div className="space-y-2">
      <div className="flex flex-wrap items-center gap-3">
        <Button type="button" variant="outline" onClick={run} disabled={action.busy}>
          <DownloadIcon /> Export
        </Button>
        <Explain>
          The lines these filters match from the last 72 hours, oldest first, as a text file of at most 10 MiB. Secrets and credentials are redacted, but LAN addresses, names and paths are not: review
          the file before sharing it.
        </Explain>
      </div>
      <OutcomeNote outcome={action.outcome} onDismiss={action.clear} />
    </div>
  );
}

/** A page of a source's lines, as both core and the edges give them. */
interface LinesPage {
  items: Line[];
  next_cursor?: string | null;
}

/**
 * A source's lines, read a page at a time (`read`, from the chosen window's start), with Follow,
 * Load older and what the loaded pages say of missing lines (`GapNote`).
 */
function PagedLines<P extends LinesPage>({
  search,
  queryKey,
  read,
  head,
  empty,
  GapNote,
}: Readonly<{
  search: DiagnosticsSearch;
  queryKey: readonly unknown[];
  read: (cursor: string | undefined, from: string | undefined, signal: AbortSignal) => Promise<P>;
  head?: React.ReactNode;
  empty: React.ReactNode;
  GapNote: React.ComponentType<{ pages: P[]; more: boolean }>;
}>) {
  const win = search.window;
  const q = usePagedList({
    queryKey: [...queryKey, win ?? null],
    // A window ends now, so each read, Follow's included, moves its start on.
    fetchPage: (cursor, signal) => read(cursor, windowStart(search), signal),
    rowKey: (l) => l.id,
    // A followed window moves on while older pages stay loaded: lines that left it go as each refresh lands.
    keep: win
      ? () => {
          const from = Date.now() - WINDOW_SECONDS[win] * 1000;
          return (l) => Date.parse(l.at) >= from;
        }
      : undefined,
    interval: search.follow === false ? undefined : FOLLOW_MS,
  });
  if (!q.data) return q.error ? <ErrorState error={q.error} onRetry={() => void q.refetch()} /> : <LoadingState rows={6} />;
  const lines = q.data.pages.flatMap((p) => p.items);
  return (
    <div className="space-y-3">
      {head}
      <PagedListError query={q} placement="top" what="older lines" />
      {lines.length ? <Lines lines={lines} /> : <Empty title="No lines match">{empty}</Empty>}
      <PagedListError query={q} placement="bottom" what="older lines" />
      <GapNote pages={q.data.pages} more={q.hasNextPage} />
      {q.hasNextPage && (
        <Button variant="outline" onClick={() => void q.fetchNextPage()} disabled={q.isFetching}>
          Load older
        </Button>
      )}
    </div>
  );
}

function CoreLines({ search }: Readonly<{ search: DiagnosticsSearch }>) {
  const query = { severity: search.severity, q: search.q };
  return (
    <PagedLines
      search={search}
      queryKey={["diagnostics", "core", query]}
      read={(cursor, from, signal) => unwrap(client.GET("/api/ui/v1/diagnostics/core", { params: { query: { ...query, from, cursor } }, signal }))}
      head={<Export path="/diagnostics/core/export" search={search} fallbackName="picket-core-diagnostics.txt" />}
      empty="Core keeps the lines it wrote since it last started. Change the filters to see more."
      GapNote={Gap}
    />
  );
}

const EDGE_GAP_WORDS: Record<NonNullable<EdgePage["gap"]>, string> = {
  dropped: "Older lines were dropped: the edge keeps only its newest 2 MiB of the lines it couldn't write to its SSD.",
  restarted: "The edge restarted since these lines were read: the lines it kept in memory from before are gone.",
  removed: "The edge's log file these lines came from was deleted by its retention: older lines are gone.",
};

/** What an edge's loaded pages say of missing lines: any page can, since a cursor's own can come with more. */
function EdgeGap({ pages }: Readonly<{ pages: EdgePage[]; more: boolean }>) {
  const gaps = [...new Set(pages.flatMap((p) => (p.gap ? [p.gap] : [])))];
  return gaps.map((g) => <Explain key={g}>{EDGE_GAP_WORDS[g]}</Explain>);
}

/** An edge's connection and where its lines go. */
function EdgeFacts({ source }: Readonly<{ source: Source }>) {
  const c = connectionWords(source.online, source.last_seen);
  const diag = diagLogWords(source.diag_log);
  return (
    <Facts
      items={[
        ["Connection", source.last_seen && !source.online ? `${c.word} · last seen ${formatTime(source.last_seen)}` : c.word],
        ["Stored", diag ? <StatusText tone={diag.tone}>{diag.text}</StatusText> : "Not reported"],
      ]}
    />
  );
}

/** A connected edge's lines, read from it a page at a time. */
function EdgeLines({ source, search }: Readonly<{ source: Source; search: DiagnosticsSearch }>) {
  const process = search.process ?? "edge";
  const query = { process, severity: search.severity, q: search.q };
  return (
    <PagedLines
      search={search}
      queryKey={["diagnostics", "edge", source.id, query]}
      read={(cursor, from, signal) =>
        unwrap(client.GET("/api/ui/v1/diagnostics/edges/{id}", { params: { path: { id: source.id }, query: { ...query, from, cursor } }, signal }))
      }
      head={<Export path={`/diagnostics/edges/${encodeURIComponent(source.id)}/export`} search={search} extra={{ process }} fallbackName={`${PROCESS_WORD[process]}-diagnostics.txt`} />}
      empty={`The edge is connected, but none of the lines ${PROCESS_WORD[process]} wrote that the edge still keeps match. Change the filters to see more.`}
      GapNote={EdgeGap}
    />
  );
}

function EdgeSource({ source, search }: Readonly<{ source: Source; search: DiagnosticsSearch }>) {
  if (source.available) {
    return (
      <div className="space-y-3">
        <EdgeFacts source={source} />
        <EdgeLines source={source} search={search} />
      </div>
    );
  }
  return (
    <Panel title={source.name} description="This edge isn't connected: its lines can be read only while it is.">
      <EdgeFacts source={source} />
      <p className="mt-3 text-small">
        Core keeps this edge's last heartbeat, its conditions and 72 hours of its events:{" "}
        <EdgeLink edge={source.id} className="font-medium underline underline-offset-2">
          open the edge
        </EdgeLink>
        .
      </p>
    </Panel>
  );
}

/** The chosen source's lines, or why there are none. */
function SourceLines({ source, search }: Readonly<{ source: Source | undefined; search: DiagnosticsSearch }>) {
  if (!source) return <Empty title="No such source">It may be an edge that was deleted.</Empty>;
  if (source.kind === "edge") return <EdgeSource source={source} search={search} />;
  return <CoreLines search={search} />;
}

function TextFilter({ value, apply }: Readonly<{ value: string | undefined; apply: (q: string | undefined) => void }>) {
  const [text, setText] = React.useState(value ?? "");
  return (
    <form
      role="search"
      className="flex items-end gap-2"
      onSubmit={(e) => {
        e.preventDefault();
        apply(text.trim() || undefined);
      }}
    >
      <div className="grid gap-1">
        <Label htmlFor="diag-q">Text</Label>
        <Input id="diag-q" value={text} maxLength={256} onChange={(e) => setText(e.target.value)} placeholder="In the line or its module" />
      </div>
      <Button type="submit" variant="outline" aria-label="Search lines">
        <SearchIcon />
      </Button>
    </form>
  );
}

export function DiagnosticsPage() {
  const search: DiagnosticsSearch = useSearch({ from: "/system/diagnostics" });
  const navigate = useNavigate({ from: "/system/diagnostics" });
  const set = (s: Partial<DiagnosticsSearch>) => void navigate({ search: { ...search, ...s }, replace: true });
  const sources = useQuery({
    queryKey: ["diagnostics", "sources"],
    refetchInterval: 30_000,
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/diagnostics/sources", { signal })),
  });
  const value = search.edge === undefined ? "core" : `edge:${search.edge}`;
  return (
    <div className="space-y-4">
      <PageHeader
        title="Diagnostics"
        crumbs={[{ label: "System", to: "/system" }, { label: "Diagnostics" }]}
        description="Picket's own diagnostic lines, newest first, redacted where they are written. DNS queries are in the Query Log."
      />
      <QueryView query={sources} what="The diagnostic sources">
        {(list) => {
          const source = list.find((s) => (search.edge === undefined ? s.kind === "core" : s.kind === "edge" && s.id === search.edge));
          return (
            <div className="space-y-4">
              <div className="flex flex-wrap items-end gap-3 text-small">
                <div className="grid gap-1">
                  <Label htmlFor="diag-source">Source</Label>
                  <Select
                    value={value}
                    onValueChange={(v) =>
                      set({
                        edge: v.startsWith("edge:") ? v.slice("edge:".length) : undefined,
                      })
                    }
                  >
                    <SelectTrigger id="diag-source" className="w-auto min-w-40">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {list.map((s) => (
                        <SelectItem key={`${s.kind}:${s.id}`} value={s.kind === "core" ? "core" : `edge:${s.id}`}>
                          {s.kind === "core" ? "Core" : `${s.name} · ${connectionWords(s.online, s.last_seen).word}`}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
                {source?.available && (
                  <>
                    {source.kind === "edge" && (
                      <div className="grid gap-1">
                        <Label htmlFor="diag-process">Process</Label>
                        <Select value={search.process ?? "edge"} onValueChange={(v) => set({ process: PROCESSES.find((p) => p === v && p !== "edge") })}>
                          <SelectTrigger id="diag-process" className="w-auto">
                            <SelectValue />
                          </SelectTrigger>
                          <SelectContent>
                            {PROCESSES.map((p) => (
                              <SelectItem key={p} value={p}>
                                {PROCESS_WORD[p]}
                              </SelectItem>
                            ))}
                          </SelectContent>
                        </Select>
                      </div>
                    )}
                    <div className="grid gap-1">
                      <Label htmlFor="diag-severity">Severity</Label>
                      <Select value={search.severity ?? ANY} onValueChange={(v) => set({ severity: SEVERITIES.find((s) => s === v) })}>
                        <SelectTrigger id="diag-severity" className="w-auto">
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          <SelectItem value={ANY}>Any</SelectItem>
                          {SEVERITIES.map((s) => (
                            <SelectItem key={s} value={s}>
                              {SEVERITY_WORD[s]} and worse
                            </SelectItem>
                          ))}
                        </SelectContent>
                      </Select>
                    </div>
                    <div className="grid gap-1">
                      <Label htmlFor="diag-window">Time</Label>
                      <Select value={search.window ?? ANY} onValueChange={(v) => set({ window: WINDOWS.find((w) => w === v) })}>
                        <SelectTrigger id="diag-window" className="w-auto">
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          <SelectItem value={ANY}>All kept</SelectItem>
                          {WINDOWS.map((w) => (
                            <SelectItem key={w} value={w}>
                              {WINDOW_WORD[w]}
                            </SelectItem>
                          ))}
                        </SelectContent>
                      </Select>
                    </div>
                    <TextFilter key={search.q ?? ""} value={search.q} apply={(q) => set({ q })} />
                    <div className="flex items-center gap-2 pb-2">
                      <Switch id="diag-follow" checked={search.follow !== false} onCheckedChange={(on) => set({ follow: on ? undefined : false })} />
                      <Label htmlFor="diag-follow">Follow</Label>
                    </div>
                  </>
                )}
              </div>
              <SourceLines source={source} search={search} />
            </div>
          );
        }}
      </QueryView>
    </div>
  );
}
