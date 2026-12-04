// A lookup provider's history (DESIGN §6.1, §6.7): what the edges and core asked it, how it
// answered, and how its verdicts are kept, all over the page's one time range.
import { MetricPanel } from "@/components/charts/metric-panel";
import type { Investigation } from "@/components/patterns/investigation";
import { Explain } from "@/components/patterns/page";
import { TimeRangeBar } from "@/components/patterns/time-range";
import type { ChartLine, LookupProviderDef } from "@/api/types";
import { formatBytes, formatNumber, formatPercent } from "@/lib/format";
import { forProvider, hitRatio } from "./data";

export function LookupActivity({ provider, inv }: { provider: LookupProviderDef; inv: Investigation }) {
  const id = provider.id ?? "";
  const s = (f: string) => `lookups.${id}.${f}`;
  const perEdge = (l: ChartLine) => (l.edge ? ` · ${l.edge}` : "");
  const mine = forProvider(id);
  const memory = provider.cache?.max_mib;
  // Core's own series are core's, whichever edge the page is scoped to.
  const core = { ...inv, edge: "all" };
  return (
    <div className="space-y-4">
      <TimeRangeBar {...inv.bar} />
      <h2 className="text-section font-semibold">On the edges</h2>
      <Explain>Lookups made before answering, from each edge's reports. Choose one edge above to see it alone.</Explain>
      <div className="grid gap-4 xl:grid-cols-2">
        <MetricPanel
          headingLevel={3}
          title="Calls, timeouts and errors"
          description="Late: the verdict came after the query was answered. Rejected: the provider refused the request."
          series={[s("calls"), s("timeouts"), s("errors"), s("late"), s("rejected")]}
          investigation={inv}
          specs={["calls", "timeouts", "errors", "late", "rejected"].map((f) => ({ match: (l: ChartLine) => l.name === s(f), label: (l: ChartLine) => `${f}${perEdge(l)}` }))}
        />
        <MetricPanel
          headingLevel={3}
          title="Time to answer"
          description="Half of the calls within the lower line, 99 % within the upper."
          series={[s("call_ms.p50"), s("call_ms.p99")]}
          investigation={inv}
          format={(v) => `${formatNumber(v, 1)} ms`}
          boundaries={provider.before_answer_timeout_ms ? [{ kind: "limit", label: "Time to wait before answering", value: provider.before_answer_timeout_ms }] : undefined}
          specs={[
            { match: (l) => l.name === s("call_ms.p50"), label: (l) => `half within${perEdge(l)}` },
            { match: (l) => l.name === s("call_ms.p99"), label: (l) => `99 % within${perEdge(l)}` },
          ]}
        />
        <MetricPanel
          headingLevel={3}
          title="Verdicts answered from memory"
          description="The share of lookups an edge answered from its in-memory verdicts without asking the provider."
          series={[s("cache_hits"), s("cache_misses")]}
          investigation={inv}
          transform={hitRatio(s("cache_hits"), s("cache_misses"))}
          format={(v) => formatPercent(v, 0)}
          specs={[{ match: () => true, label: (l) => `from memory${perEdge(l)}` }]}
        />
        <MetricPanel
          headingLevel={3}
          title="Verdicts answered from what core published"
          series={[s("set_hits"), s("cache_misses")]}
          investigation={inv}
          specs={[
            { match: (l) => l.name === s("set_hits"), label: (l) => `from core's verdicts${perEdge(l)}` },
            { match: (l) => l.name === s("cache_misses"), label: (l) => `not in memory${perEdge(l)}` },
          ]}
        />
        <MetricPanel
          headingLevel={3}
          title="Verdict memory used"
          series={[s("bytes")]}
          investigation={inv}
          format={(v) => formatBytes(v)}
          boundaries={memory ? [{ kind: "limit", label: "Verdict memory on an edge", value: memory * 1024 * 1024 }] : undefined}
          specs={[{ match: () => true, label: (l) => `memory${perEdge(l)}` }]}
        />
        <MetricPanel
          headingLevel={3}
          title="Verdicts in memory"
          description="Verdicts held, and those dropped to make room."
          series={[s("entries"), s("evictions")]}
          investigation={inv}
          specs={[
            { match: (l) => l.name === s("entries"), label: (l) => `held${perEdge(l)}` },
            { match: (l) => l.name === s("evictions"), label: (l) => `dropped for room${perEdge(l)}` },
          ]}
        />
        <MetricPanel
          headingLevel={3}
          title="Calls in flight"
          description="Calls an edge had sent and not yet had answered when it reported. Each edge holds at most the limit at once; past it, a lookup is not made."
          series={[s("inflight")]}
          investigation={inv}
          boundaries={provider.limits?.max_inflight ? [{ kind: "limit", label: "Calls in flight at once", value: provider.limits.max_inflight }] : undefined}
          specs={[{ match: () => true, label: (l) => `in flight${perEdge(l)}` }]}
        />
        <MetricPanel
          headingLevel={3}
          title="Breaker open, paused"
          description="1 while an edge is not asking the provider: its breaker is open after failures, or the provider asked it to pause."
          series={[s("breaker_open"), s("paused")]}
          investigation={inv}
          specs={[
            { match: (l) => l.name === s("breaker_open"), label: (l) => `breaker open${perEdge(l)}` },
            { match: (l) => l.name === s("paused"), label: (l) => `paused${perEdge(l)}` },
          ]}
        />
      </div>
      <h2 className="text-section font-semibold">On core</h2>
      <Explain>Core's lookups after answering, its retries and rechecks for this provider, and the verdicts it publishes to edges. Not limited to one edge.</Explain>
      <div className="grid gap-4 xl:grid-cols-2">
        <MetricPanel
          headingLevel={3}
          title="Core's calls"
          series={["lookup_calls", "lookup_timeouts", "lookup_errors", "lookup_rejected"]}
          investigation={core}
          transform={mine}
          specs={[
            { match: (l) => l.name === "lookup_calls", label: "calls" },
            { match: (l) => l.name === "lookup_timeouts", label: "timeouts" },
            { match: (l) => l.name === "lookup_errors", label: "errors" },
            { match: (l) => l.name === "lookup_rejected", label: "rejected" },
          ]}
        />
        <MetricPanel
          headingLevel={3}
          title="Core's time to answer"
          series={["lookup_call_ms.p50", "lookup_call_ms.p99"]}
          investigation={core}
          transform={mine}
          format={(v) => `${formatNumber(v, 1)} ms`}
          boundaries={provider.after_answer_timeout_ms ? [{ kind: "limit", label: "Time to wait after answering", value: provider.after_answer_timeout_ms }] : undefined}
          specs={[
            { match: (l) => l.name === "lookup_call_ms.p50", label: "half within" },
            { match: (l) => l.name === "lookup_call_ms.p99", label: "99 % within" },
          ]}
        />
        <MetricPanel headingLevel={3} title="Verdicts by result" series={["lookup_verdicts"]} investigation={core} transform={mine} kind="stacked" specs={[{ match: () => true, label: (l) => l.labels.result ?? "not stated" }]} />
        <MetricPanel
          headingLevel={3}
          title="Waiting and dropped"
          description="Names waiting on core to be asked about, and those dropped, by reason."
          series={["lookup_queue", "lookup_dropped"]}
          investigation={core}
          transform={mine}
          specs={[
            { match: (l) => l.name === "lookup_queue", label: "waiting" },
            { match: (l) => l.name === "lookup_dropped", label: (l) => `dropped: ${l.labels.reason ?? "not stated"}` },
          ]}
        />
        <MetricPanel
          headingLevel={3}
          title="Rechecks"
          description="Core's later checks of names already answered, and the ones that found a name had turned bad."
          series={["rechecks", "recheck_blocks"]}
          investigation={core}
          transform={mine}
          specs={[
            { match: (l) => l.name === "rechecks", label: (l) => `rechecks: ${l.labels.result ?? "not stated"}` },
            { match: (l) => l.name === "recheck_blocks", label: "found bad later" },
          ]}
        />
        <MetricPanel
          headingLevel={3}
          title="Verdicts published to edges"
          description="How many verdicts the published set holds, and what it costs an edge to hold it."
          series={["verdict_set_records", "verdict_set_overlay_bytes"]}
          investigation={core}
          transform={mine}
          specs={[
            { match: (l) => l.name === "verdict_set_records", label: "verdicts" },
            { match: (l) => l.name === "verdict_set_overlay_bytes", label: "bytes on an edge" },
          ]}
        />
        <MetricPanel
          headingLevel={3}
          title="Verdict-set publishes"
          description="Full sets and changes core published to the edges."
          series={["verdict_set_bases", "verdict_set_deltas"]}
          investigation={core}
          transform={mine}
          specs={[
            { match: (l) => l.name === "verdict_set_bases", label: "full sets" },
            { match: (l) => l.name === "verdict_set_deltas", label: "changes" },
          ]}
        />
        <MetricPanel
          headingLevel={3}
          title="Core's breaker and pause"
          series={["lookup_breaker_open", "lookup_paused"]}
          investigation={core}
          transform={mine}
          specs={[
            { match: (l) => l.name === "lookup_breaker_open", label: "breaker open" },
            { match: (l) => l.name === "lookup_paused", label: "paused" },
          ]}
        />
      </div>
    </div>
  );
}
