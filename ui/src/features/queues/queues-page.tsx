import { Link, useNavigate, useSearch } from "@tanstack/react-router";
import { useQuery } from "@tanstack/react-query";
import { client, unwrap } from "@/api/http";
import type { components } from "@/api/schema";
import type { Window } from "@/api/types";
import { CollectionTable, type Column } from "@/components/patterns/collection";
import { DetailSheet } from "@/components/patterns/detail-sheet";
import { Empty, Facts, PageHeader, Panel } from "@/components/patterns/page";
import { QueryView } from "@/components/patterns/states";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { formatNumber, formatSeconds, formatTime } from "@/lib/format";
import { label, QUEUE_DROP, QUEUE_STATE, QUEUE_WAIT } from "@/lib/terms";

type Row = components["schemas"]["QueueRow"];
type Detail = components["schemas"]["QueueDetail"];
type Job = components["schemas"]["QueueJob"];
const WINDOWS: Window[] = ["1h", "6h", "24h", "72h"];

function status(row: Row) {
  const state = row.status.waiting_reason ? label(QUEUE_WAIT, row.status.waiting_reason) : label(QUEUE_STATE, row.status.state);
  return row.sampled_at ? `${state} · sampled ${formatTime(row.sampled_at)}` : state;
}

/** A heavy job: its kind's name from core's queue registry (the kind if it has none) and its target. */
function job(j: Job) {
  return [j.name ?? j.kind, j.target].filter(Boolean).join(" · ");
}

function depth(row: Row, value: number) {
  return row.status.state === "sampling" || row.status.state === "unavailable" ? "—" : formatNumber(value);
}

function QueueFacts({ row }: { row: Detail }) {
  const reasons = Object.entries(row.dropped.by_reason);
  const running = row.heavy?.running;
  return (
    <div className="space-y-4">
      <Facts items={[
        ["Status", status(row)], ["Ready", depth(row, row.ready)], ["Delayed", depth(row, row.delayed)],
        ["In flight", depth(row, row.in_flight)], ["Oldest ready", formatSeconds(row.oldest_ready_s)],
        ["Items retrying", depth(row, row.retries)], ["Next retry", row.next_retry ? formatTime(row.next_retry) : row.status.state === "unavailable" || row.status.state === "sampling" ? "—" : "None scheduled"],
        ["Last wait time", row.wait_ms == null ? "—" : formatSeconds(row.wait_ms / 1000)],
        ["Last run time", row.run_ms == null ? "—" : formatSeconds(row.run_ms / 1000)],
      ]} />
      <Panel title="Dropped by reason" description={`Over the last ${formatSeconds(row.dropped.window_s)}.`}>
        {row.dropped.unavailable ? <p>Drop history unavailable.</p> : reasons.length ? <Facts items={reasons.map(([reason, count]) => [label(QUEUE_DROP, reason), formatNumber(count)])} /> : <p>No drops in this window.</p>}
      </Panel>
      {row.heavy && <Panel title="Heavy jobs">
        <Facts items={[
          ["Running job", running ? job(running) : "None"],
          ...(running ? [["Effective priority", `P${running.priority}`], ["Base priority", `P${running.base_priority}`]] as [string, string][] : []),
          ...(running?.phase ? [["Current phase", running.phase] as [string, string]] : []),
          ...(running ? [["Completed steps", formatNumber(running.completed_steps)] as [string, string]] : []),
        ]} />
        {row.heavy.waiting.length > 0 && <ol className="mt-3 space-y-1" aria-label="Waiting jobs by priority">
          {row.heavy.waiting.map((j, i) => <li key={i}>P{j.priority} · {job(j)} · {formatNumber(j.completed_steps)} steps completed{j.base_priority !== j.priority && ` · base P${j.base_priority}`}</li>)}
        </ol>}
        {row.heavy.waiting_total > row.heavy.waiting.length && <p className="mt-2">and {formatNumber(row.heavy.waiting_total - row.heavy.waiting.length)} more waiting</p>}
      </Panel>}
    </div>
  );
}

export function QueuesPage() {
  const search = useSearch({ from: "/system/queues" });
  const navigate = useNavigate({ from: "/system/queues" });
  const window = search.window ?? "24h";
  const id = search.record;
  const queues = useQuery({
    queryKey: ["queues", window], refetchInterval: 30_000,
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/queues", { params: { query: { window } }, signal })),
  });
  const detail = useQuery({
    queryKey: ["queue", id, window], enabled: id !== undefined, refetchInterval: 30_000,
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/queues/{id}", { params: { path: { id: id ?? "" }, query: { window } }, signal })),
  });
  const columns: Column<Row>[] = [
    { id: "queue", header: "Queue", priority: "primary", cell: (r) => <Link to="/system/queues" search={{ ...search, record: r.id }} resetScroll={false} data-queue={r.id} onClick={(e) => e.stopPropagation()} className="font-medium underline-offset-2 hover:underline">{r.name}</Link> },
    { id: "lane", header: "Lane", priority: "detail", cell: (r) => r.lane === "heavy" ? "Heavy" : "Light" },
    { id: "ready", align: "right", header: "Ready", priority: "detail", cell: (r) => depth(r, r.ready), sort: (a, b) => a.ready - b.ready },
    { id: "delayed", align: "right", header: "Delayed", priority: "detail", cell: (r) => depth(r, r.delayed) },
    { id: "in_flight", align: "right", header: "In flight", priority: "detail", cell: (r) => depth(r, r.in_flight) },
    { id: "oldest", align: "right", header: "Oldest ready", priority: "detail", from: "lg", cell: (r) => formatSeconds(r.oldest_ready_s) },
    { id: "status", header: "Status", priority: "status", cell: status },
    { id: "drops", align: "right", header: "Dropped", priority: "detail", cell: (r) => r.dropped.unavailable ? "—" : formatNumber(Object.values(r.dropped.by_reason).reduce((sum, n) => sum + n, 0)) },
  ];
  return (
    <div className="space-y-4">
      <PageHeader title="Queues" crumbs={[{ label: "System", to: "/system" }, { label: "Queues" }]} />
      <div className="flex items-center gap-2 text-small">
        <label htmlFor="drop-window">Drop window</label>
        <Select value={window} onValueChange={(value) => { const w = WINDOWS.find((v) => v === value); if (w) void navigate({ search: { ...search, window: w } }); }}>
          <SelectTrigger id="drop-window" className="w-auto"><SelectValue /></SelectTrigger>
          <SelectContent>{WINDOWS.map((w) => <SelectItem key={w} value={w}>{w === "1h" ? "1 hour" : w.slice(0, -1) + " hours"}</SelectItem>)}</SelectContent>
        </Select>
      </div>
      <QueryView query={queues}>{(rows) => <CollectionTable label="Background queues" columns={columns} rows={rows} rowKey={(r) => r.id}
        rowLabel={(r) => r.name} selectedRow={id} onRowClick={(r) => void navigate({ search: { ...search, record: r.id }, resetScroll: false })}
        empty={<Empty title="No queues registered" />} />}</QueryView>
      <DetailSheet open={id !== undefined} title={detail.data?.name ?? queues.data?.find((r) => r.id === id)?.name ?? "Queue detail"}
        description="Current work, retries and recent drops." onClose={() => void navigate({ search: { ...search, record: undefined }, replace: true, resetScroll: false })}
        returnFocus={() => document.querySelector<HTMLElement>(`[data-queue="${CSS.escape(id ?? "")}"]`)}>
        {id && <QueryView query={detail}>{(row) => <QueueFacts row={row} />}</QueryView>}
      </DetailSheet>
    </div>
  );
}
