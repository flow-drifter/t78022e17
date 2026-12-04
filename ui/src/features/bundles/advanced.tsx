// A bundle's diagnostics (DESIGN §3: last, under Advanced): the build's counts, the tiering dry
// run, the shards, the versions, and for a block bundle what its on-disk part answered.
import { MetricPanel } from "@/components/charts/metric-panel";
import { CollectionTable, type Column } from "@/components/patterns/collection";
import type { Investigation } from "@/components/patterns/investigation";
import { Empty, Explain, Facts, Panel } from "@/components/patterns/page";
import { PagedListError, QueryView } from "@/components/patterns/states";
import { StatusBadge } from "@/components/patterns/status";
import { JsonBlock, Mono, SafeText } from "@/components/patterns/text";
import { TimeAgo } from "@/components/patterns/time";
import { TimeRangeBar } from "@/components/patterns/time-range";
import { Button } from "@/components/ui/button";
import type { BundleDef, BundleDetail, VersionView } from "@/api/types";
import { formatBytes, formatNumber, formatPercent, formatTime } from "@/lib/format";
import { escapeControl } from "@/lib/text";
import { cn } from "@/lib/utils";
import { stat, useBundleVersions } from "./data";

/** The build's counts and sizes as core states them: short values in columns, a long one on a row of its own. */
export function StatsTable({ stats }: { stats: unknown }) {
  if (!stats || typeof stats !== "object") return <p className="text-small text-muted-foreground">The build stated none.</p>;
  const entries = Object.entries(stats as Record<string, unknown>);
  const text = (k: string, v: unknown) => (typeof v === "number" ? (/bytes/.test(k) ? formatBytes(v) : formatNumber(v)) : escapeControl(typeof v === "string" ? v : JSON.stringify(v)));
  const long = (k: string, v: unknown) => typeof v === "object" || text(k, v).length > 24;
  return (
    <dl className="grid grid-cols-1 gap-x-6 gap-y-1 text-small sm:grid-cols-2 lg:grid-cols-3" data-testid="bundle-stats">
      {entries.map(([k, v]) => (
        <div key={k} className={cn("flex min-w-0 gap-2 border-b py-1", long(k, v) ? "flex-col sm:col-span-2 lg:col-span-3" : "justify-between")}>
          <dt className="shrink-0 font-mono text-caption text-muted-foreground">{escapeControl(k)}</dt>
          <dd className={cn("min-w-0 text-caption tabular-nums break-all", long(k, v) ? "font-mono" : "text-right")}>{text(k, v)}</dd>
        </div>
      ))}
    </dl>
  );
}

/**
 * The tiering dry run (bundles.md §2 Tiering): before a split or tier change, how many of the
 * window's blocks would have come from entries the proposal puts on disk.
 */
function DryRun({ run }: { run: NonNullable<BundleDetail["dry_run"]> }) {
  const share = run.blocks && run.cold_blocks !== null && run.cold_blocks !== undefined ? run.cold_blocks / run.blocks : null;
  const tone = run.status === "done" ? "ok" : run.status === "failed" ? "critical" : "info";
  return (
    <Panel title="Tiering dry run" description="Before entries move between memory and disk, core replays the query log: how many of the blocks in that window would have come from entries the proposal puts on disk.">
      <div className="space-y-3" data-testid="dry-run">
        <Facts
          items={[
            ["State", <StatusBadge tone={tone}>{run.status === "done" ? "Complete" : run.status === "failed" ? "Failed" : escapeControl(run.status.replace(/_/g, " "))}</StatusBadge>],
            ["Blocks in the window", run.blocks === null || run.blocks === undefined ? "Not counted yet" : formatNumber(run.blocks)],
            ["From entries that would be on disk", run.cold_blocks === null || run.cold_blocks === undefined ? "Not counted yet" : `${formatNumber(run.cold_blocks)}${share !== null ? ` (${formatPercent(share)})` : ""}`],
            ["Window", run.window_from && run.window_to ? `${formatTime(run.window_from)} – ${formatTime(run.window_to)}` : "Not stated"],
            ["Started", formatTime(run.started_at)],
            ["Finished", run.finished_at ? formatTime(run.finished_at) : "Not yet"],
            ...(run.error ? ([["Error", <SafeText multiline>{run.error}</SafeText>]] as [string, React.ReactNode][]) : []),
          ]}
        />
        <div className="grid gap-3 md:grid-cols-2">
          <div className="min-w-0">
            <h4 className="mb-1 text-caption font-medium text-muted-foreground">Proposed</h4>
            <JsonBlock value={run.proposed} className="max-h-48" />
          </div>
          {run.detail !== undefined && run.detail !== null && (
            <div className="min-w-0">
              <h4 className="mb-1 text-caption font-medium text-muted-foreground">Per tier, and the most-blocked entries that would be on disk</h4>
              <JsonBlock value={run.detail} className="max-h-48" />
            </div>
          )}
        </div>
      </div>
    </Panel>
  );
}

type Shard = BundleDetail["shards"][number];
type IpShard = BundleDetail["ip_shards"][number];
const num = (n: number | null | undefined) => <span className="tabular-nums">{formatNumber(n)}</span>;

const SHARD_COLUMNS: Column<Shard>[] = [
  { id: "shard", header: "Shard", priority: "primary", cell: (s) => `${s.part} ${s.shard}` },
  { id: "keys", header: "Entries", priority: "status", align: "right", cell: (s) => num(s.keys) },
  { id: "deltas", header: "Changes since its base", priority: "detail", from: "md", align: "right", cell: (s) => num(s.deltas) },
  { id: "overlay", header: "Overlay entries", priority: "detail", from: "md", align: "right", cell: (s) => num(s.overlay_entries) },
  { id: "mem", header: "Memory", priority: "detail", align: "right", cell: (s) => formatBytes(s.mem_bytes) },
  { id: "disk", header: "Disk", priority: "detail", from: "md", align: "right", cell: (s) => formatBytes(s.disk_bytes) },
  { id: "base", header: "Base", priority: "detail", from: "lg", cell: (s) => <Mono>{(s.base ?? "").slice(0, 12)}</Mono> },
];

const IP_COLUMNS: Column<IpShard>[] = [
  { id: "shard", header: "IP shard", priority: "primary", cell: (s) => s.ip_shard },
  { id: "runs", header: "Ranges", priority: "status", align: "right", cell: (s) => num(s.runs) },
  { id: "deltas", header: "Changes since its base", priority: "detail", from: "md", align: "right", cell: (s) => num(s.deltas) },
  { id: "overlay", header: "Overlay entries", priority: "detail", from: "md", align: "right", cell: (s) => num(s.overlay_entries) },
  { id: "mem", header: "Memory", priority: "detail", align: "right", cell: (s) => formatBytes(s.mem_bytes) },
];

function Versions({ id }: { id: string }) {
  const q = useBundleVersions(id);
  return (
    <Panel title="Versions" description="Each build that changed the bundle is a version, newest first. Edges are told the current one; older ones stay while an edge may still ask for them.">
      <QueryView query={q} what="This bundle's versions" rows={4}>
        {(data) => {
          const items: VersionView[] = data.pages.flatMap((p) => p.items);
          if (items.length === 0) return <Empty title="No versions yet.">The bundle has not been built into one.</Empty>;
          return (
            <ul aria-label="Versions" className="divide-y rounded-md border">
              {items.map((v) => (
                <li key={v.head}>
                  <details className="group">
                    <summary className="flex min-h-9 cursor-pointer flex-wrap items-center gap-x-3 gap-y-1 px-3 py-2 text-body">
                      <Mono>{v.head.slice(0, 16)}</Mono>
                      {v.current && <StatusBadge tone="info">Current</StatusBadge>}
                      <span className="text-small text-muted-foreground">Published {formatTime(v.published_at)}</span>
                      <span className="text-small text-muted-foreground">
                        {formatNumber(stat(v.stats, "keys_added"))} added, {formatNumber(stat(v.stats, "keys_deleted"))} removed
                      </span>
                      <span className="text-small text-muted-foreground">
                        Last asked for <TimeAgo value={v.last_used_at} />
                      </span>
                    </summary>
                    <div className="border-t bg-muted/30 p-3">
                      <StatsTable stats={v.stats} />
                    </div>
                  </details>
                </li>
              ))}
            </ul>
          );
        }}
      </QueryView>
      {q.hasNextPage && (
        <Button className="mt-3" variant="outline" onClick={() => void q.fetchNextPage()} disabled={q.isFetching}>
          Load more versions
        </Button>
      )}
      <PagedListError query={q} placement="bottom" what="More versions" />
    </Panel>
  );
}

/** What the on-disk part of a block bundle answered, over the page's range (DESIGN §6.1). */
function OnDisk({ id, inv }: { id: string; inv: Investigation }) {
  return (
    <div className="space-y-3">
      <TimeRangeBar {...inv.bar} />
      <MetricPanel
        title="Answers from the on-disk part"
        description="Blocks answered from the on-disk part, queries whose on-disk check could not be read in time (core checks them afterwards), and disk page reads."
        series={[`cold.${id}.blocks`, `cold.${id}.unchecked`, `cold.${id}.page_reads`]}
        investigation={inv}
        specs={[
          { match: (l) => l.name.endsWith(".blocks"), label: "blocks from disk" },
          { match: (l) => l.name.endsWith(".unchecked"), label: "not checked in time" },
          { match: (l) => l.name.endsWith(".page_reads"), label: "page reads" },
        ]}
        note="Each feed's share of the blocks from disk is in the detail of the bundle's alert about them."
      />
      <MetricPanel
        title="Blocks an edge missed"
        description="Queries an edge could not check against the on-disk part in time that core then found should have been blocked, from the query log."
        series={["cold_missed_blocks"]}
        investigation={inv}
        transform={(ls) => ls.filter((l) => l.labels.bundle === id)}
        specs={[{ match: () => true, label: (l) => (l.edge ? `missed blocks · ${l.edge}` : "missed blocks") }]}
      />
    </div>
  );
}

export function BundleAdvanced({ bundle, d, inv }: { bundle: BundleDef; d: BundleDetail; inv: Investigation }) {
  const id = bundle.id ?? "";
  return (
    <div className="space-y-4">
      <Explain>Diagnostics of the build and of how edges hold the bundle. Nothing here needs attention unless an alert points to it.</Explain>
      <Panel title="The last build's counts and sizes" description={`Feed updates it read: ${Object.entries(d.feed_runs).map(([f, r]) => `${escapeControl(f)} #${r}`).join(", ") || "none"}.`}>
        <StatsTable stats={d.stats} />
      </Panel>
      {d.dry_run && <DryRun run={d.dry_run} />}
      {(bundle.purpose ?? "block") === "block" && <OnDisk id={id} inv={inv} />}
      <Panel title="Shards" description="The bundle is cut into shards so a small change sends a small file. Per shard: its entries, how far it is from its base, and its size." flush>
        <CollectionTable label="Shards" columns={SHARD_COLUMNS} rows={d.shards} rowKey={(s) => `${s.part}-${s.shard}`} rowLabel={(s) => `${s.part} ${s.shard}`} empty={<p className="p-4 text-body text-muted-foreground">No shards: the bundle holds no names.</p>} />
      </Panel>
      <Panel title="IP shards" description="Address ranges: IPv4 by first octet, IPv6 as one." flush>
        <CollectionTable label="IP shards" columns={IP_COLUMNS} rows={d.ip_shards} rowKey={(s) => s.ip_shard} rowLabel={(s) => s.ip_shard} empty={<p className="p-4 text-body text-muted-foreground">No IP shards: the bundle holds no addresses.</p>} />
      </Panel>
      <Versions id={id} />
    </div>
  );
}
