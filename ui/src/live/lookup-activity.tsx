import { useMemo, useState } from "react";
import { useEntities } from "@/api/queries/entities";
import { useFirstReading } from "@/api/queries/metrics";
import { useLogTotals } from "@/api/queries/telemetry";
import { valuesOf } from "@/features/profiles/model";
import { buildLookupHealth, lookupHealthSeries, metricsRangeParams, type LookupHealth } from "@/features/status/metrics";
import { ChartFilters } from "../../console/chart-filters";
import { ChartBars, type ChartPart, type ChartPoint } from "../../console/charts";
import { FactList, Section, type FactRow } from "../../console/primitives";
import { fmt, type Go } from "../../console/routes";
import { timestamp } from "../../console/time";
import { rangeLabel, tickTime, type TimeSpan } from "../../console/time-span";
import { useDecisions } from "../../console/view-state";
import { ChartLoading } from "./chart-loading";
import { DecisionSection } from "./edge-telemetry";
import { useRangeMetrics } from "./range-metrics";
import { useLastRead } from "./read-note";
import { PartialResultsNote, RangeErrorNote } from "./time-range";

const ENDINGS = [
  { id: "Answered", colour: "blue", bar: "blue-fill", key: "answered", help: "The provider answered in time." },
  { id: "Too late", colour: "amber", bar: "gold", key: "late", help: "The query no longer waited for this answer. It is kept for the next one." },
  { id: "Failed", colour: "violet", bar: "violet", key: "failed", help: "No answer, an error, or the provider refused the call. A call that a gateway had no route for isn’t counted." },
] as const;

const BLOCKED_HELP = "Names this provider blocked, also those blocked because it gave no verdict in time and is set to fail closed.";

/** What the log doesn't have of a provider's checks. */
function useUnlogged(providerId: string): FactRow[] {
  const profiles = (useEntities("profiles").data ?? [])
    .map((p) => valuesOf(p))
    .filter((p) => p.lookup_providers.some((l) => l.provider === providerId));
  const partly = profiles.filter((p) => p.query_log === "blocked_and_problems");
  const background = profiles.some((p) => p.lookup_providers.some((l) => l.provider === providerId && l.timing === "after_answer"));
  return [
    ...(partly.length > 0 ? [{ label: "Allowed queries not logged", value: partly.map((p) => p.name).join(", ") }] : []),
    ...(background ? [{ label: "Checks after the answer", value: "Only with request tracing" }] : []),
  ];
}

/** The logged queries that this provider checked, by what became of them. */
export function CheckedQueriesSection({
  providerId,
  range,
  onRangeChange,
  go,
}: Readonly<{ providerId: string; range: TimeSpan; onRangeChange: (next: TimeSpan) => void; go: Go }>) {
  const [selected, setSelected] = useDecisions();
  const scope = { lookup_provider: providerId };
  const query = useLogTotals({ ...metricsRangeParams(range), ...scope }, { keepPrevious: Boolean(range.hours) });
  const { data: totals, error } = useLastRead(query, range);
  const unlogged = useUnlogged(providerId);
  return (
    <DecisionSection
      title="Checked queries"
      subject="checked queries"
      summaryLabel="Logged queries this provider checked"
      empty="No checked queries logged"
      scope={scope}
      totals={totals}
      error={error}
      onRetry={() => void query.refetch()}
      range={range}
      onRangeChange={onRangeChange}
      selected={selected}
      onSelectedChange={setSelected}
      go={go}
      aside={<small title={BLOCKED_HELP}>{fmt(totals?.blocked_by_lookup ?? 0)} blocked by this provider</small>}
    >
      {unlogged.length > 0 && <FactList rows={unlogged} />}
    </DecisionSection>
  );
}

/** How the calls to a lookup provider ended and how long they took: those of Core and of all gateways. */
export function LookupHealthSection({
  providerId,
  range,
  onRangeChange,
}: Readonly<{ providerId: string; range: TimeSpan; onRangeChange: (next: TimeSpan) => void }>) {
  const series = useMemo(() => lookupHealthSeries(providerId), [providerId]);
  const { metricsQuery, chart, error, expired } = useRangeMetrics(series, range);
  const health = useMemo(() => chart && buildLookupHealth(chart, providerId, range), [chart, providerId, range]);
  const allExpired = expired.at(-1)?.end === range.to;
  return (
    <Section title="Provider health" action={<small>{rangeLabel(range)}</small>}>
      {Boolean(error) && !allExpired && (
        <RangeErrorNote
          error={error}
          title={`Could not ${health ? "refresh" : "load"} provider health`}
          inCard={!health}
          onRetry={() => void metricsQuery.refetch()}
          onResetRange={onRangeChange}
        />
      )}
      {!error && !health && <ChartLoading message="Loading provider health…" />}
      {health && !allExpired && (
        <>
          <PartialResultsNote range={chart?.range} />
          <HealthOverTime health={health} expired={expired} range={range} />
          <FactList
            rows={[
              { label: "Cache hit rate", value: bySender(health, ({ hitRate }) => hitRate !== null && `${hitRate.toFixed(1)}%`) },
              { label: "Median call time", value: bySender(health, ({ ms }) => ms !== null && `${ms.toFixed(1)} ms`) },
            ]}
          />
        </>
      )}
      {allExpired && <HealthBars points={expired} range={range} />}
    </Section>
  );
}

/** Core asks again what a gateway had no answer to, so a rate of both together would count that name twice. */
function bySender(health: LookupHealth, text: (sender: LookupHealth["core"]) => string | false): string {
  const [gateways, core] = [text(health.gateways), text(health.core)];
  return [gateways && `Gateways ${gateways}`, core && `Core ${core}`].filter(Boolean).join(" · ") || "—";
}

function HealthOverTime({ health, expired, range }: Readonly<{ health: LookupHealth; expired: readonly ChartPoint[]; range: TimeSpan }>) {
  const [selected, setSelected] = useState<string[]>([]);
  const shown = ENDINGS.filter(({ id }) => !selected.length || selected.includes(id));
  const recorded = health.points.some((p) => !p.missing);
  const points = health.points.map(({ time, end, missing, ...counts }): ChartPoint =>
    missing
      ? { time, end, total: null, parts: [] }
      : {
          time,
          end,
          total: shown.reduce((sum, { key }) => sum + counts[key], 0),
          parts: shown.map(({ bar, key, id }): ChartPart => [bar, counts[key], id]),
        },
  );
  return (
    <>
      <ChartFilters
        className="decision-figures figures lookup-figures"
        label="Filter by how the call ended"
        items={ENDINGS}
        selected={selected}
        onChange={setSelected}
      >
        {(id) => {
          const ending = ENDINGS.find((e) => e.id === id);
          return (
            ending && (
              <span title={ending.help}>
                <small>{id}</small>
                <strong>{recorded ? fmt(health[ending.key]) : "—"}</strong>
              </span>
            )
          );
        }}
      </ChartFilters>
      <HealthBars points={[...expired, ...points]} range={range} empty={selected.length ? "No matching calls" : undefined} />
    </>
  );
}

function HealthBars({ points, range, empty = "No finished calls" }: Readonly<{ points: readonly ChartPoint[]; range: TimeSpan; empty?: string }>) {
  const firstReading = useFirstReading();
  const tick = tickTime(range);
  const first = points[0]?.time ?? range.from;
  const end = points.at(-1)?.end ?? range.to;
  return (
    <>
      <ChartBars
        unit="Calls"
        className="short"
        firstReading={firstReading}
        summary={`Calls to this provider (${rangeLabel(range)})`}
        empty={empty}
        points={points}
      />
      <div className="ticks">
        <span>{timestamp(first, tick(first), { inline: true })}</span>
        <span>{timestamp(end, tick(end), { inline: true })}</span>
      </div>
    </>
  );
}
