import * as React from "react";
import { Link, useNavigate, useParams } from "@tanstack/react-router";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { PlusIcon } from "lucide-react";
import { MetricPanel } from "@/components/charts/metric-panel";
import type { Boundary } from "@/components/charts/boundaries";
import { AttentionCallout } from "@/components/patterns/attention";
import { usePageDraftGuard } from "@/components/patterns/drafts";
import { useInvestigation } from "@/components/patterns/investigation";
import { OutcomeNote, useOutcome } from "@/components/patterns/outcome";
import { Empty, Explain, Facts, PageHeader, Panel } from "@/components/patterns/page";
import { PairBadge, PairBadges } from "@/components/patterns/pair-badge";
import { EdgeRolloutList } from "@/components/patterns/rollout";
import { ErrorState, LoadingState, QueryView, RefetchError } from "@/components/patterns/states";
import { StatusText } from "@/components/patterns/status";
import { ObjectTabs, tabPanelProps, useTab, type ObjectTab } from "@/components/patterns/tabs";
import { JsonBlock, Mono, SafeText } from "@/components/patterns/text";
import { TimeAgo } from "@/components/patterns/time";
import { TimeRangeBar } from "@/components/patterns/time-range";
import { AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent, AlertDialogDescription, AlertDialogFooter, AlertDialogHeader, AlertDialogTitle } from "@/components/ui/alert-dialog";
import { Button } from "@/components/ui/button";
import { ApiError } from "@/api/errors";
import { client, unwrap } from "@/api/http";
import { qk, useEdgeMutation, useEdgeStatus, useEdges, useEntities } from "@/api/queries";
import type { EdgeConfigHeldReason, EdgeStatusView, EdgeView } from "@/api/types";
import { formatBytes, formatNumber, formatPercent, formatSeconds, formatTime } from "@/lib/format";
import { EDGE_REQUEST, FW_SERVFAIL, LISTENER_PROTO, REQUEST_RETIRED, REQUEST_STATE, label, term } from "@/lib/terms";
import { escapeControl } from "@/lib/text";
import { ConfigRollout, configRollout, edgeVersions } from "@/features/rollout/rollout";
import { listenerOnEdge } from "@/features/listeners/checks";
import { FitNote, stateOf } from "@/features/listeners/on-edges";
import { CopyValue } from "@/features/network/copy";
import { useReadAgainWhenSilent } from "@/features/network/freshness";
import { InterfaceInventory, type ListenersQuery } from "@/features/network/interface-inventory";
import { cpuPercent, firewallFill, ratioPercent, spoolAge, swapBackingLabel } from "./charts";
import { conditionTone, conditionWords, conditionsOf, connectionWords, diagLogWords, eventWords, pendingRequest, releaseNextWords, releaseOf } from "./facts";
import { edgeFollowKey, type EdgeTab } from "./search";
import { EdgeSettings } from "./settings";
import { EdgeController } from "@/features/unifi/controller";

const TABS = [
  { id: "overview", label: "Overview" },
  { id: "access", label: "DNS access" },
  { id: "activity", label: "Its own queries" },
  { id: "traffic", label: "Traffic" },
  { id: "settings", label: "Settings" },
  { id: "unifi", label: "UniFi" },
  { id: "history", label: "History" },
  { id: "advanced", label: "Advanced" },
] as const satisfies readonly ObjectTab<EdgeTab>[];

/** Asks the edge to do something now. A request stays "waiting" until the edge reports it done. */
function EdgeActions({ edge, status }: { edge: EdgeView; status: EdgeStatusView | undefined }) {
  const id = edge.id ?? "";
  const out = useOutcome();
  const qc = useQueryClient();
  const update = useEdgeMutation((downgrade: boolean) => unwrap(client.POST("/api/ui/v1/edges/{id}/update", { params: { path: { id } }, body: downgrade ? { downgrade: true } : {} })));
  const flush = useEdgeMutation(() => unwrap(client.POST("/api/ui/v1/edges/{id}/flush", { params: { path: { id } }, body: {} })));
  const release = releaseOf(status);
  const waitingUpdate = pendingRequest(status, "install_now");
  const waitingFlush = pendingRequest(status, "flush_dns");
  // The downgrade being confirmed. `refused`: core answered an ordinary update with 409 because
  // the edge turned out to run a newer release than the page had read.
  const [asking, setAsking] = React.useState<{ refused: boolean } | null>(null);
  const install = () =>
    void out.run({ doing: "Asking the edge to install the update…", done: "Update requested. It shows as waiting until the edge reports it installed.", failed: "The update was not requested" }, async () => {
      try {
        return await update.mutateAsync(false);
      } catch (e) {
        // Core refuses an update that would install an older release than the edge runs, unless
        // it is asked for as a downgrade, with a code of its own (`409 would_downgrade`, #184).
        if (!(e instanceof ApiError) || e.status !== 409 || e.code !== "would_downgrade") throw e;
        // The status read again, so the confirmation shows the releases as they are now.
        void qc.invalidateQueries({ queryKey: qk.edgeStatus(id) });
        setAsking({ refused: true });
        throw new Error("The edge runs a newer release than the one core offers, so installing it is a downgrade. Nothing was requested: confirm the downgrade to ask for it.", { cause: e });
      }
    });
  const downgrade = () =>
    void out.run({ doing: "Asking the edge to install the older release…", done: "Downgrade requested. It shows as waiting until the edge reports it installed.", failed: "The downgrade was not requested" }, () => update.mutateAsync(true));
  return (
    <>
      {waitingUpdate ? (
        <Button variant="outline" disabled>
          Update waiting for the edge
        </Button>
      ) : release.next === "update" || release.next === "automatic" ? (
        <Button variant="outline" disabled={out.busy} onClick={install}>
          Install update {escapeControl(release.offered ?? "")}
        </Button>
      ) : release.next === "downgrade" ? (
        <Button variant="outline" disabled={out.busy} onClick={() => setAsking({ refused: false })}>
          Downgrade to {escapeControl(release.offered ?? "")}…
        </Button>
      ) : null}
      <AlertDialog open={asking !== null} onOpenChange={(o) => !o && setAsking(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              Downgrade {escapeControl(edge.name || id)} to {escapeControl(release.offered ?? "the offered release")}?
            </AlertDialogTitle>
            <AlertDialogDescription asChild>
              <div className="space-y-2" data-slot="downgrade-confirm">
                {asking?.refused && <p>Core did not request the update: the edge reported a newer release since this page last read it.</p>}
                <p>
                  This edge runs <SafeText mono>{release.running ?? "a release it has not reported"}</SafeText>. Core offers <SafeText mono>{release.offered ?? "none"}</SafeText>, which is older, so installing it is a
                  downgrade: it replaces the newer release on the edge.
                </p>
                <p>
                  Core never does this by itself. An edge is ahead of core after core was rolled back or the edge was updated alone; it keeps receiving its configuration meanwhile, and what only the newer release can do
                  stops working on the edge once the older one is installed.
                </p>
                <p>The request shows as waiting until the edge reports the release installed.</p>
              </div>
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction
              destructive
              onClick={() => {
                setAsking(null);
                downgrade();
              }}
            >
              Downgrade to {escapeControl(release.offered ?? "the offered release")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
      <Button
        variant="outline"
        disabled={out.busy || !!waitingFlush}
        onClick={() => void out.run({ doing: "Asking the edge to flush its answer cache…", done: "Flush requested. It shows as waiting until the edge reports it done.", failed: "The flush was not requested" }, () => flush.mutateAsync(undefined))}
      >
        {waitingFlush ? "Flush waiting for the edge" : "Flush answer cache"}
      </Button>
      <Button asChild variant="outline">
        <Link to="/system/diagnostics" search={{ edge: id }}>
          Diagnostics
        </Link>
      </Button>
      <OutcomeNote outcome={out.outcome} onDismiss={out.clear} className="basis-full" />
    </>
  );
}

/** What needs attention on this edge now: its open conditions, and what its configuration still lacks. */
function Attention({ status: s }: { status: EdgeStatusView }) {
  const open = conditionsOf(s.conditions);
  const missing = [
    s.missing_heads.length > 0 && `Bundles without a built version: ${s.missing_heads.map(escapeControl).join(", ")}.`,
    s.missing_verdict_sets.length > 0 && `Lookup providers without published verdicts: ${s.missing_verdict_sets.map(escapeControl).join(", ")}.`,
    s.missing_secrets.length > 0 && `Secrets without a value: ${s.missing_secrets.map(escapeControl).join(", ")}.`,
  ].filter((x): x is string => !!x);
  const releaseHold = s.config_held?.reason === "unsupported_release" ? s.config_held : null;
  if (open.length === 0 && missing.length === 0 && !releaseHold) return null;
  return (
    <div className="space-y-2" aria-label="What needs attention on this edge" role="group">
      {releaseHold && <AttentionCallout item={{ tone: "attention", title: "This edge needs a manual update", effect: releaseHold.message }} />}
      {open.map((c) => {
        const w = conditionWords(c);
        return (
          <AttentionCallout
            key={`${c.kind}:${c.key ?? ""}`}
            item={{
              tone: conditionTone(c.kind),
              title: w.title,
              effect: w.effect,
              next: [c.since ? `Open since ${formatTime(c.since)}.` : null, s.online ? null : "The edge is offline: this is what it last reported."].filter(Boolean).join(" ") || undefined,
              action:
                c.kind === "listener_failed" && c.key
                  ? {
                      label: "Open the listener",
                      link: (children, className) => (
                        <Link to="/listeners/$listenerId" params={{ listenerId: c.key ?? "" }} className={className}>
                          {children}
                        </Link>
                      ),
                    }
                  : undefined,
            }}
          />
        );
      })}
      {missing.length > 0 && (
        <AttentionCallout item={{ tone: "attention", title: "The edge's configuration names things core does not have yet", effect: missing.join(" "), next: "The edge runs without them until they exist." }} />
      )}
    </div>
  );
}

/**
 * How far the listener list is known: while it is unread, which listeners are assigned is not
 * known (never "none"); after a later read failed, what is shown is the last read.
 */
function listenersReadNote(listeners: ListenersQuery): React.ReactNode {
  if (listeners.data === undefined) {
    return listeners.error ? (
      <p className="text-small text-attention-foreground">Which listeners are assigned to this edge is not known: the listeners could not be read.</p>
    ) : (
      <p className="text-small text-muted-foreground">Checking which listeners are assigned to this edge…</p>
    );
  }
  return listeners.error ? <RefetchError what="the listeners" error={listeners.error} onRetry={() => void listeners.refetch()} className="mb-2" /> : null;
}

/** The listeners assigned to this edge, each with what the edge reports about it. */
function Listeners({ edge, status, listeners }: Readonly<{ edge: EdgeView; status: EdgeStatusView | undefined; listeners: ListenersQuery }>) {
  const id = edge.id ?? "";
  const mine = (listeners.data ?? []).filter((l) => (l.edges ?? []).includes(id));
  const rollout = configRollout({ edges: [edge], statuses: new Map(status ? [[id, status]] : []), loading: false, unread: [], error: null })[0];
  const add = (
    <Button asChild variant="outline" size="sm">
      <Link to="/new/listener" search={{ edge: id }}>
        <PlusIcon /> New listener on this edge
      </Link>
    </Button>
  );
  return (
    <Panel title="Listeners" description="The addresses on which this edge answers DNS queries, and whether it opened each." actions={add}>
      {listenersReadNote(listeners)}
      {listeners.data !== undefined && (mine.length === 0 ? (
        <p className="text-body text-muted-foreground">
          No other listener is assigned to this edge. Plain DNS is built in, on the port set under Settings. For DNS over TLS or HTTPS, assign one on its page under{" "}
          <Link to="/listeners" className="underline underline-offset-2">
            Listeners
          </Link>
          , or add a new one.
        </p>
      ) : (
        <ul aria-label="Listeners on this edge" aria-live="polite" className="divide-y rounded-md border text-body">
          {mine.map((l) => {
            const r = listenerOnEdge(l, edge, status, rollout);
            return (
              <li key={l.id} data-listener={l.id} data-state={r.state} className="space-y-0.5 px-3 py-2">
                <div className="flex flex-wrap items-center gap-x-3 gap-y-0.5">
                  <Link to="/listeners/$listenerId" params={{ listenerId: l.id ?? "" }} className="font-medium underline underline-offset-2">
                    <SafeText>{l.name || l.id}</SafeText>
                  </Link>
                  <span className="text-small text-muted-foreground">
                    {label(LISTENER_PROTO, l.proto)} on <Mono>{l.bind}</Mono>
                  </span>
                  <StatusText tone={stateOf(r).tone}>{stateOf(r).word}</StatusText>
                </div>
                <p className="text-small text-muted-foreground">
                  <SafeText>{r.detail}</SafeText>
                </p>
                <FitNote fit={r.fit} />
              </li>
            );
          })}
        </ul>
      ))}
    </Panel>
  );
}

/** Whether core hears from the edge now, since when, and from where. */
function ConnectionNow({ status: s }: Readonly<{ status: EdgeStatusView }>) {
  const c = connectionWords(s.online, s.last_seen);
  return (
    <Panel title="Connection now">
      <Facts
        items={[
          [
            "State",
            <StatusText tone={c.tone}>
              {c.word}
              {!s.online && s.last_seen ? " (no word from it for 90 seconds or more)" : ""}
            </StatusText>,
          ],
          ["Last heard from", s.last_seen ? <TimeAgo value={s.last_seen} /> : "Never"],
          [
            "Connected",
            s.session ? (
              <span>
                from <SafeText mono>{s.session.addr}</SafeText> since {formatTime(s.session.since)}
              </span>
            ) : (
              "Not connected"
            ),
          ],
          ["Starts since it last connected", s.hello ? String(s.hello.starts ?? 0) : "Not reported"],
        ]}
      />
    </Panel>
  );
}

function Overview({ edge, status: s, listeners }: Readonly<{ edge: EdgeView; status: EdgeStatusView; listeners: ListenersQuery }>) {
  const release = releaseOf(s);
  const { offered, running } = release;
  const releaseNext = releaseNextWords(release);
  const versions = edgeVersions(s);
  const diag = diagLogWords(s.diag_log);
  return (
    <div className="space-y-4">
      <div className="grid gap-4 lg:grid-cols-2">
        <ConnectionNow status={s} />
        <Panel title="Software and machine">
          <Facts
            items={[
              ["Picket version", running ? <SafeText mono>{running}</SafeText> : "Not reported"],
              [
                "Offered by core",
                offered ? (
                  <span>
                    <Mono>{offered}</Mono>
                    {releaseNext && <span className="text-small text-muted-foreground"> · {releaseNext}</span>}
                  </span>
                ) : (
                  "None"
                ),
              ],
              [
                "Last update",
                s.update?.version ? (
                  <span>
                    <StatusText tone={s.update.outcome === "ok" ? "ok" : "critical"}>{s.update.outcome === "ok" ? "Installed" : "Failed"}</StatusText> <SafeText mono>{s.update.version}</SafeText>
                    {s.update.stage && <> at the step &quot;{escapeControl(s.update.stage)}&quot;</>} <TimeAgo value={s.update.at} />
                  </span>
                ) : (
                  "None recorded"
                ),
              ],
              ["System", s.hello ? <SafeText>{[s.hello.os, s.hello.arch, s.hello.kernel ? `kernel ${s.hello.kernel}` : ""].filter(Boolean).join(" · ")}</SafeText> : "Not reported"],
              ...(s.hello?.firmware
                ? ([
                    [
                      "Firmware",
                      <span>
                        <SafeText>{s.hello.firmware}</SafeText>
                        {s.hello.firmware_changed_at && (
                          <span className="text-small text-muted-foreground">
                            {" "}
                            · changed <TimeAgo value={s.hello.firmware_changed_at} />
                          </span>
                        )}
                      </span>,
                    ],
                  ] as [React.ReactNode, React.ReactNode][])
                : []),
              ["Memory", s.hello?.mem_total ? formatBytes(s.hello.mem_total) : "Not reported"],
              ["Diagnostics", diag ? <StatusText tone={diag.tone}>{diag.text}</StatusText> : "Not reported"],
            ]}
          />
        </Panel>
      </div>
      <Listeners edge={edge} status={s} listeners={listeners} />
      <InterfaceInventory status={s} edge={edge} listeners={listeners} />
      <Panel title="Published and applied" description="Each version core published to this edge, and whether the edge reports running it.">
        <EdgeRolloutList edges={versions} label="Versions core published to this edge" empty="Core has not published anything to this edge yet." />
      </Panel>
    </div>
  );
}

const MIB = 1024 * 1024;

/**
 * The edge's own measurements over the page's time range. Core's metric reads take a preset
 * window ending now (API-NEEDS A-1), so the range bar offers those. A chart carries a reference
 * line only where the value is known here: the unit's memory limits, the spool's
 * configured size, a full firewall set. Alert boundaries come from core (API-NEEDS A-2).
 */
function Traffic({ edge }: { edge: EdgeView }) {
  const id = edge.id ?? "";
  const page = useInvestigation({ sources: ["metrics"], windowsOnly: true });
  // Every panel is this edge's: the page's edge scope is the edge itself.
  const inv = { ...page, edge: id };
  const memory: Boundary[] = [
    { kind: "limit", label: "Memory the unit is slowed at (MemoryHigh)", value: 640 * MIB },
    { kind: "limit", label: "Memory the unit is stopped at (MemoryMax)", value: 768 * MIB },
  ];
  const spool: Boundary[] = edge.logging?.spool_max_mib ? [{ kind: "limit", label: "Disk space for waiting log records (this edge's setting)", value: edge.logging.spool_max_mib * MIB }] : [];
  return (
    <div className="space-y-4">
      <TimeRangeBar {...page.bar} />
      <div className="grid gap-4 xl:grid-cols-2">
        <MetricPanel
          title="Rejected and refused queries"
          description="Rejected: no decision was made (unreadable, from another network, or over the device's limits). Refused: no profile admits the device. Internal errors: failures the edge caught; such a query gets a failure answer."
          series={["rejected", "refused", "panics"]}
          investigation={inv}
          specs={[
            { match: (l) => l.name === "rejected", label: "rejected" },
            { match: (l) => l.name === "refused", label: "refused" },
            { match: (l) => l.name === "panics", label: "internal errors" },
          ]}
        />
        <MetricPanel
          title="Firewall activity"
          description="Connections the destination firewall did not let through on enforcing networks, and those it would not have let through on monitoring networks. Also: answers sent before the firewall was confirmed open (late confirmations), queries that failed because it was not, by cause, and the repairs and differences it found."
          series={["fw.rejects", "fw.mon_rejects", "fw_ack_late", "fw_servfail", "fw_repairs", "fw_drift"]}
          investigation={inv}
          specs={[
            { match: (l) => l.name === "fw.rejects", label: "not let through (enforce)" },
            { match: (l) => l.name === "fw.mon_rejects", label: "would not be let through (monitor)" },
            { match: (l) => l.name === "fw_ack_late", label: "late confirmations" },
            { match: (l) => l.name === "fw_servfail", label: (l) => `failed queries: ${label(FW_SERVFAIL, l.labels.cause).toLowerCase()}` },
            { match: (l) => l.name === "fw_repairs", label: "rule repairs" },
            { match: (l) => l.name === "fw_drift", label: (l) => `differences: ${l.labels.kind ?? "?"}` },
          ]}
        />
        <MetricPanel
          title="Firewall set fill"
          description="How full the set of addresses the firewall lets through is. When it is full, new destinations may not be let through."
          series={["fw.entries", "fw.max"]}
          investigation={inv}
          transform={firewallFill}
          format={(v) => formatPercent(v, 0)}
          specs={[{ match: () => true, label: "entries ÷ set size" }]}
          boundaries={[{ kind: "limit", label: "The set is full", value: 1 }]}
        />
        <MetricPanel
          title="Memory"
          description="The memory of Picket's unit on the edge, of the edge process and of its firewall helper, and how much of the edge process's memory its bundle budget accounts for."
          series={["cgroup_mem.unit", "rss", "bundle_mem", "cgroup_mem.helper_rss"]}
          investigation={inv}
          format={formatBytes}
          boundaries={memory}
          specs={[
            { match: (l) => l.name === "cgroup_mem.unit", label: "unit" },
            { match: (l) => l.name === "rss", label: "edge process" },
            { match: (l) => l.name === "bundle_mem", label: "bundles (accounted)" },
            { match: (l) => l.name === "cgroup_mem.helper_rss", label: "firewall helper" },
          ]}
        />
        <MetricPanel
          title="Memory of the machine"
          description="What the whole machine has and has available, Picket or not, and the limit of Picket's unit where the edge has one (none: no line)."
          series={["mem_available", "host_mem_size", "cgroup_mem_limit"]}
          investigation={inv}
          format={formatBytes}
          specs={[
            { match: (l) => l.name === "mem_available", label: "available" },
            { match: (l) => l.name === "host_mem_size", label: "total" },
            { match: (l) => l.name === "cgroup_mem_limit", label: "unit's limit" },
          ]}
        />
        <MetricPanel
          title="Swap of the machine"
          description="Swap split by backing (disk versus compressed RAM in zram), with the physical memory zram holds where available, so spillover into zram or a missing disk swap device stands out."
          series={["host_swap_used", "host_swap_size", "host_zram_mem_used"]}
          investigation={inv}
          format={formatBytes}
          specs={[
            { match: (l) => l.name === "host_swap_used", label: (l) => swapBackingLabel(l, "used") },
            { match: (l) => l.name === "host_swap_size", label: (l) => swapBackingLabel(l, "size") },
            { match: (l) => l.name === "host_zram_mem_used", label: "zram RAM" },
          ]}
        />
        <MetricPanel
          title="Processor of the machine"
          description="How busy all of the machine's cores were, Picket or not (100 % is every core), from two readings in a row; a restart starts again rather than showing a spike."
          series={["host_cpu_busy_ratio"]}
          investigation={inv}
          transform={ratioPercent}
          format={(v) => `${formatNumber(v, 1)} %`}
          specs={[{ match: () => true, label: "busy" }]}
        />
        <MetricPanel
          title="Cores and throttling"
          description="The machine's processor cores, and the time the kernel held Picket's unit back for its processor limit (none where the unit has no limit)."
          series={["host_cpu_count", "cgroup_cpu_throttled_ms"]}
          investigation={inv}
          specs={[
            { match: (l) => l.name === "host_cpu_count", label: "cores" },
            { match: (l) => l.name === "cgroup_cpu_throttled_ms", label: "throttled ms" },
          ]}
        />
        <MetricPanel
          title="Processor"
          description="Processor time per second; 100 % is one core."
          series={["cpu_ms.edge", "cpu_ms.helper"]}
          investigation={inv}
          transform={cpuPercent}
          format={(v) => `${formatNumber(v, 1)} %`}
          specs={[
            { match: (l) => l.name === "cpu_ms.edge", label: "edge process" },
            { match: (l) => l.name === "cpu_ms.helper", label: "firewall helper" },
          ]}
        />
        <MetricPanel title="Log records waiting on disk" description="Query log records the edge holds because core has not taken them." series={["spool.bytes"]} investigation={inv} format={formatBytes} boundaries={spool} specs={[{ match: () => true, label: "waiting records" }]} />
        <MetricPanel title="Age of the oldest waiting record" series={["spool.oldest_ts"]} investigation={inv} transform={spoolAge} format={(v) => formatSeconds(v)} specs={[{ match: () => true, label: "oldest record" }]} />
        <MetricPanel
          title="Disk"
          description="Picket's files, the free space, the file system's size, the space it keeps for its own use and the free space Picket's log records and diagnostics leave, in the edge's data folder and on its SSD."
          series={["disk.data_dir.used", "disk.data_dir.free", "disk.data_dir.size", "disk.data_dir.reserved", "disk.data_dir.floor", "disk.ssd_dir.used", "disk.ssd_dir.free", "disk.ssd_dir.size", "disk.ssd_dir.reserved", "disk.ssd_dir.floor"]}
          investigation={inv}
          format={formatBytes}
          specs={[
            { match: (l) => l.name === "disk.data_dir.used", label: "data folder used" },
            { match: (l) => l.name === "disk.data_dir.free", label: "data folder free" },
            { match: (l) => l.name === "disk.data_dir.size", label: "data folder's file system" },
            { match: (l) => l.name === "disk.data_dir.reserved", label: "data folder reserved" },
            { match: (l) => l.name === "disk.data_dir.floor", label: "data folder floor" },
            { match: (l) => l.name === "disk.ssd_dir.used", label: "SSD used" },
            { match: (l) => l.name === "disk.ssd_dir.free", label: "SSD free" },
            { match: (l) => l.name === "disk.ssd_dir.size", label: "SSD's file system" },
            { match: (l) => l.name === "disk.ssd_dir.reserved", label: "SSD reserved" },
            { match: (l) => l.name === "disk.ssd_dir.floor", label: "SSD floor" },
          ]}
        />
        <MetricPanel
          title="Picket's files on the SSD"
          description="What Picket keeps on the edge's SSD: bundle files, log records waiting for core, verdict sets and the edge's diagnostics."
          series={["disk.ssd_dir.parts"]}
          investigation={inv}
          format={formatBytes}
          specs={[{ match: () => true, label: (l) => l.labels.part ?? "?" }]}
        />
        <MetricPanel
          title="Time to apply a version"
          description="How long the edge took to run what core published, by kind, with failed attempts. A version not applied yet counts with its age so far."
          series={["convergence_lag_s", "activations_failed"]}
          investigation={inv}
          specs={[
            { match: (l) => l.name === "convergence_lag_s", label: (l) => `time: ${l.labels.kind ?? "?"}` },
            { match: (l) => l.name === "activations_failed", label: (l) => `failed: ${l.labels.kind ?? "?"}` },
          ]}
        />
        <MetricPanel
          title="Refused TLS handshakes not tied to a device"
          description="Connections an encrypted listener refused for their TLS handshake (no TLS 1.3, or no signature algorithms) that the edge could not tie to a device. Those it could tie to one raise an alert."
          series={["tls_refused_unlogged"]}
          investigation={inv}
          specs={[{ match: () => true, label: "refusals" }]}
        />
      </div>
      <Explain>
        The Memory chart shows what the edge&apos;s bundle budget accounts for (bundles, accounted). The budgets set under Settings have no series of their own: their values aren&apos;t recorded over time. Reference lines are today&apos;s values, even where a chart shows the past.
      </Explain>
    </div>
  );
}

function History({ status: s }: { status: EdgeStatusView }) {
  const events = [...s.events].sort((a, b) => Date.parse(b.at) - Date.parse(a.at));
  return (
    <div className="space-y-4">
      <Panel title="What it was asked to do" description="A request waits until the edge reports it done. One that stops applying first, such as a flush of a lookup provider the edge no longer uses, is no longer sent.">
        {s.requests.length === 0 ? (
          <p className="text-body text-muted-foreground">Nothing was asked of this edge recently.</p>
        ) : (
          <ul aria-label="Requests to this edge" className="divide-y rounded-md border text-body">
            {s.requests.map((r) => (
              <li key={r.request_id} className="flex flex-wrap items-center gap-x-3 gap-y-0.5 px-3 py-1.5">
                <span className="font-medium">{label(EDGE_REQUEST, r.kind)}</span>
                {r.provider && <SafeText mono>{r.provider}</SafeText>}
                {r.version && <SafeText mono>{r.version}</SafeText>}
                <StatusText tone={r.state === "pending" ? "info" : r.state === "retired" ? "attention" : "ok"}>{label(REQUEST_STATE, r.state)}</StatusText>
                <span className="text-small text-muted-foreground">
                  asked <TimeAgo value={r.requested_at} />
                </span>
                {r.state === "retired" && r.retired_reason && (
                  <span className="basis-full text-small text-muted-foreground">
                    {term(REQUEST_RETIRED, r.retired_reason).label}. {term(REQUEST_RETIRED, r.retired_reason).help}
                  </span>
                )}
              </li>
            ))}
          </ul>
        )}
      </Panel>
      <Panel title="What happened" description="The last 72 hours: what the edge reported, and every condition that opened or cleared.">
        {events.length === 0 ? (
          <p className="text-body text-muted-foreground">The edge reported nothing in the last 72 hours.</p>
        ) : (
          <ol aria-label="Events of this edge" className="divide-y rounded-md border text-body">
            {events.map((e, i) => {
              const w = eventWords(e.kind, e.detail);
              return (
                <li key={`${e.at}:${i}`} data-kind={e.kind} className="grid gap-x-3 gap-y-0.5 px-3 py-1.5 sm:grid-cols-[11rem_1fr]">
                  <time dateTime={e.at} className="text-small text-muted-foreground tabular-nums">
                    {formatTime(e.at)}
                  </time>
                  <div className="min-w-0">
                    <span className="font-medium">{w.title}</span>
                    {w.text && (
                      <p className="text-small break-words text-muted-foreground">
                        <SafeText>{w.text}</SafeText>
                      </p>
                    )}
                  </div>
                </li>
              );
            })}
          </ol>
        )}
      </Panel>
    </div>
  );
}

/** Why core holds back the configuration an edge's settings give, in words: a newer one while the edge is served an older one, or its first one while it is served none. */
const HELD_TITLE = {
  over_budget: {
    newer: "A newer configuration does not fit this edge's memory budgets",
    first: "This edge's first configuration does not fit its memory budgets",
  },
  unsupported_release: {
    newer: "This edge needs a supported release to receive new policy",
    first: "This edge needs a supported release to receive its first policy",
  },
  missing_module: {
    newer: "A newer configuration needs a lookup module this edge does not have",
    first: "This edge's first configuration needs a lookup module the edge does not have",
  },
  too_large: {
    newer: "A newer configuration is larger than an edge accepts",
    first: "This edge's first configuration is larger than an edge accepts",
  },
  cannot_seal: {
    newer: "Core can't encrypt a newer configuration's secrets for this edge",
    first: "Core can't encrypt the secrets of this edge's first configuration",
  },
} satisfies Record<EdgeConfigHeldReason, { newer: string; first: string }>;

/** For diagnosis: the configuration core serves the edge, why a newer one waits, and the edge's reports as received. */
function Advanced({ edge, status }: { edge: EdgeView; status: EdgeStatusView | undefined }) {
  const id = edge.id ?? "";
  const config = useQuery({
    queryKey: qk.edgeConfig(id),
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/edges/{id}/config", { params: { path: { id } }, signal })),
  });
  return (
    <div className="space-y-4">
      <Panel title="Identity">
        <Facts
          items={[
            ["Id", <CopyValue value={id} label="Copy the edge's id" />],
            ["Key fingerprint", <CopyValue value={edge.key ?? ""} label="Copy the key fingerprint" />],
            ["Added", edge.created_at ? formatTime(edge.created_at) : "Not recorded"],
            ["Configuration core serves it", status?.config ? <CopyValue value={status.config} label="Copy the configuration's id" /> : "None yet"],
            ["Listener addresses its own configuration permits", status?.hello ? ((status.hello.allowed_binds ?? []).length > 0 ? <SafeText mono>{(status.hello.allowed_binds ?? []).join(", ")}</SafeText> : "None") : "Not reported yet"],
          ]}
        />
      </Panel>
      <Panel
        title="The configuration core serves it"
        description="Exactly what the edge is given: the configuration, and the manifest that names it with the bundle versions, release, secrets and requests sent beside it. Neither holds a secret's value: secrets go to the edge encrypted to its own key."
      >
        <QueryView query={config} what="The configuration" rows={6}>
          {(c) => (
            <div className="space-y-2">
              {c.held && (
                <AttentionCallout
                  item={{
                    tone: "attention",
                    title: HELD_TITLE[c.held.reason][c.id ? "newer" : "first"],
                    effect: c.held.message,
                    next: c.id ? "Core sends the newer configuration once this is resolved." : "Core sends it once this is resolved.",
                  }}
                />
              )}
              {c.kept_bundles.length > 0 && (
                <p className="text-body">
                  Its memory budgets keep {c.kept_bundles.length === 1 ? "this bundle" : "these bundles"} back:{" "}
                  {c.kept_bundles.map((k, i) => (
                    <React.Fragment key={k.bundle}>
                      {i > 0 && ", "}
                      <Mono>{k.bundle}</Mono> {k.kept ? "kept on the version it has" : "left out"}
                    </React.Fragment>
                  ))}
                  .
                </p>
              )}
              {c.id ? (
                <>
                  <p className="text-body">
                    Id <CopyValue value={c.id} label="Copy this configuration's id" />
                    {c.published_at && <span className="text-muted-foreground"> · published {formatTime(c.published_at)}</span>}
                  </p>
                  <JsonBlock value={c.config} className="max-h-[60vh]" />
                  {c.manifest_id && (
                    <p className="text-body">
                      Manifest <CopyValue value={c.manifest_id} label="Copy this manifest's id" />
                    </p>
                  )}
                  <JsonBlock value={c.manifest} className="max-h-[40vh]" />
                </>
              ) : (
                <Explain>Core serves this edge no configuration yet.</Explain>
              )}
            </div>
          )}
        </QueryView>
      </Panel>
      {status && (
        <Panel title="The edge's reports as received" description="Its last heartbeat, its interface report and what it says it holds, unprocessed.">
          {/* Core keeps the interface report apart from the stored heartbeat, so it is named here (#7). */}
          <JsonBlock value={{ heartbeat: status.heartbeat, interfaces: status.interfaces, have: status.have, versions: status.versions, hello: status.hello }} className="max-h-[60vh]" />
        </Panel>
      )}
    </div>
  );
}

/**
 * One edge (DESIGN §3 object page): who it is and whether it is connected, what needs attention
 * on it, then Overview (connection, its listeners, what it runs of what core published), Traffic
 * (its measurements over the shared range), Settings, UniFi (its own controller), History and Advanced.
 */
export function EdgePage({ gateway }: Readonly<{ gateway?: {
  name: string; details: React.ReactNode; access: React.ReactNode; activity: React.ReactNode; search: Record<string, unknown>;
} }>) {
  const { edgeId = "" } = useParams({ strict: false });
  const navigate = useNavigate();
  const edges = useEdges();
  const status = useEdgeStatus(edgeId);
  // Core sends no event when an edge stops counting as current: its status is read again then.
  useReadAgainWhenSilent([status.data]);
  const listeners = useEntities("listeners");
  const tabs = gateway ? TABS : TABS.filter(t => t.id !== "access" && t.id !== "activity");
  const tab = useTab(tabs);
  // The Settings form stays mounted, out of sight, while it holds a draft: another tab is not leaving.
  const guard = usePageDraftGuard({ staysOnPage: true });
  const [accessSeen, setAccessSeen] = React.useState(false);
  if (tab === "access" && !accessSeen) setAccessSeen(true);
  const [settingsSeen, setSettingsSeen] = React.useState(false);
  if (tab === "settings" && !settingsSeen) setSettingsSeen(true);
  const edge = edges.data?.find((e) => e.id === edgeId);
  if (edges.data === undefined) return edges.error ? <ErrorState error={edges.error} onRetry={() => void edges.refetch()} /> : <LoadingState rows={8} />;
  if (!edge) {
    return (
      <div className="space-y-4">
        <PageHeader title="Edge not found" crumbs={[{ label: "Edges", to: "/edges" }, { label: "Not found" }]} />
        <ErrorState error={new ApiError(404, "not_found", `There is no edge with the id ${escapeControl(edgeId)}. It may have been deleted.`)} />
        <Empty title="Go back to the edges.">
          <Link to="/edges" className="underline underline-offset-2">
            Edges
          </Link>
        </Empty>
      </div>
    );
  }
  const s = status.data;
  const c = connectionWords(s?.online ?? edge.status?.online, s?.last_seen ?? edge.status?.last_seen);
  return (
    <div className="space-y-4">
      {edges.error && <RefetchError error={edges.error} onRetry={() => void edges.refetch()} />}
      <PageHeader
        title={gateway ? <SafeText>{gateway.name}</SafeText> : <span>Edge <SafeText>{edge.name || edge.id}</SafeText></span>}
        crumbs={gateway
          ? [{ label: "UniFi Devices", to: "/unifi-devices", search: gateway.search }, { label: "Edge" }]
          : [{ label: "Edges", to: "/edges" }, { label: <SafeText>{edge.name || edge.id}</SafeText> }]}
        badges={
          <PairBadges label="This edge">
            {gateway && edge.name && edge.name !== gateway.name && <PairBadge k="Edge"><SafeText>{edge.name}</SafeText></PairBadge>}
            <PairBadge k="Connection" tone={c.tone}>
              {c.word}
            </PairBadge>
            {s?.hello?.edge_version && (
              <PairBadge k="Version" mono>
                {s.hello.edge_version}
              </PairBadge>
            )}
            <PairBadge k="Id" mono>
              {edge.id ?? ""}
            </PairBadge>
          </PairBadges>
        }
        actions={<EdgeActions key={edgeId} edge={edge} status={s} />}
      />
      <ConfigRollout followKey={edgeFollowKey(edgeId)} title="These settings' way to the edge" />
      {s && <Attention status={s} />}
      <ObjectTabs tabs={tabs} value={tab} label="Parts of this edge" />
      {guard.dirty && tab !== "settings" && (
        <p role="status" className="text-small text-attention-foreground">
          Settings has unsaved changes. They are kept while you look at another tab.
        </p>
      )}
      {tab === "overview" && (
        <div {...tabPanelProps("overview")} className="space-y-4 outline-none">
          {gateway?.details}
          <QueryView query={status} what="The edge's status" rows={6}>
            {(st) => <Overview edge={edge} status={st} listeners={listeners} />}
          </QueryView>
        </div>
      )}
      {(accessSeen || tab === "access") && (
        <div {...tabPanelProps("access")} hidden={tab !== "access"} className="outline-none">{gateway?.access}</div>
      )}
      {tab === "activity" && <div {...tabPanelProps("activity")} className="outline-none">{gateway?.activity}</div>}
      {tab === "traffic" && (
        <div {...tabPanelProps("traffic")} className="outline-none">
          <Traffic edge={edge} />
        </div>
      )}
      {(settingsSeen || tab === "settings") && (
        <div {...tabPanelProps("settings")} hidden={tab !== "settings"} className="outline-none">
          <EdgeSettings key={edge.id} edge={edge} guard={guard} onDeleted={() => void navigate({ to: "/edges" })} />
        </div>
      )}
      {tab === "unifi" && (
        <div {...tabPanelProps("unifi")} className="outline-none">
          <EdgeController edge={edge.id ?? edgeId} />
        </div>
      )}
      {tab === "history" && (
        <div {...tabPanelProps("history")} className="outline-none">
          <QueryView query={status} what="The edge's status" rows={6}>
            {(st) => <History status={st} />}
          </QueryView>
        </div>
      )}
      {tab === "advanced" && (
        <div {...tabPanelProps("advanced")} className="outline-none">
          <Advanced edge={edge} status={s} />
        </div>
      )}
    </div>
  );
}
