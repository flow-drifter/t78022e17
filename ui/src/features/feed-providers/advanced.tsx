// A feed provider's Advanced tab (feed-scheduling.md §5, §6): how eagerly the learned schedule
// checks (`k`), what the weekly choice of it came to under the planning budget, and the backtest
// that replays the provider's history for other values.
import * as React from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { CollectionTable, type Column } from "@/components/patterns/collection";
import { Explain, Facts, Panel } from "@/components/patterns/page";
import { QueryView } from "@/components/patterns/states";
import { StatusText } from "@/components/patterns/status";
import { Mono } from "@/components/patterns/text";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { client, unwrap } from "@/api/http";
import { qk } from "@/api/queries";
import type { KChoiceRecord } from "@/api/types";
import { formatNumber, formatPercent, formatSeconds, formatTime } from "@/lib/format";
import { rangeProblem, rangeText } from "@/lib/openapi";
import { BACKTEST_DAYS, BACKTEST_K, useProviderStatus } from "./data";

/**
 * The last weekly `k` choice against the per-provider planning budget (feed-scheduling.md §5).
 * The budget is a planning figure for the replayed schedule, not a request quota: when it slows the
 * provider, or no `k` fits it, each feed's estimated change in its share caught within 2 minutes
 * (alone against beside its siblings, over the replay window) shows here.
 */
export function PlanningBudget({ choice }: { choice: KChoiceRecord }) {
  const c = choice.choice;
  const perDay = (v: number | null | undefined) => (v == null ? "not replayed" : formatNumber(v, 1));
  const verdict =
    c.budget === "within" ? (
      <>fits: {perDay(c.checks_per_day)} predicted checks a day of {formatNumber(choice.budget_per_day)}</>
    ) : c.budget === "slowed" ? (
      <StatusText tone="attention">
        slowed from k {c.preferred} to {c.k}: {perDay(c.preferred_checks_per_day)} → {perDay(c.checks_per_day)} predicted checks a day of {formatNumber(choice.budget_per_day)}
      </StatusText>
    ) : (
      <StatusText tone="attention">
        no k fits: k {c.k} predicts {perDay(c.checks_per_day)} checks a day of {formatNumber(choice.budget_per_day)}
      </StatusText>
    );
  return (
    <div className="space-y-1">
      <div>
        {verdict}{" "}
        <span className="text-muted-foreground">
          (replayed {formatTime(choice.window_start)} to {formatTime(choice.window_end)})
        </span>
      </div>
      {choice.feeds.length > 0 && (
        <ul aria-label="Estimated cost per feed" className="text-small text-muted-foreground">
          {choice.feeds.map((f) => (
            <li key={f.feed}>
              <Mono>{f.feed}</Mono>: {formatPercent(f.standalone_share_2min)} alone, {formatPercent(f.grouped_share_2min)} grouped ({f.change_points >= 0 ? "+" : ""}
              {formatNumber(f.change_points, 1)} points, {f.changes} changes)
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

function Schedule({ id }: { id: string }) {
  const q = useProviderStatus(id);
  return (
    <Panel
      title="How eagerly it checks"
      description="For a provider checked when a change is likely. k says how early before an expected change a check is made: a higher k checks more often and catches more changes within minutes. Picket chooses it once a week from the provider's own history."
    >
      <QueryView query={q} what="The provider's status" rows={2}>
        {(s) => (
          <Facts
            items={[
              ["k in use", s.k === null || s.k === undefined ? "Not chosen yet: it is chosen after a week of checks" : String(s.k)],
              ["Last weekly choice", s.k_choice ? <PlanningBudget choice={s.k_choice} /> : "None yet"],
            ]}
          />
        )}
      </QueryView>
      <Explain className="mt-3">The planning budget is the number of checks a day one provider is planned for. It only picks among the replayed schedules; it is not a limit on requests.</Explain>
    </Panel>
  );
}

interface BacktestRow {
  k: number;
  changes: number;
  caught_2min: number;
  share_2min: number;
  checks_per_day: number;
  median_delay_s: number;
  p90_delay_s: number;
}

const COLUMNS: Column<BacktestRow>[] = [
  { id: "k", header: "k", priority: "primary", cell: (r) => r.k },
  { id: "changes", header: "Changes", priority: "detail", from: "sm", align: "right", cell: (r) => formatNumber(r.changes) },
  { id: "caught", header: "Caught within 2 min", priority: "status", align: "right", cell: (r) => `${formatNumber(r.caught_2min)} (${formatPercent(r.share_2min)})` },
  { id: "checks", header: "Checks per day", priority: "detail", align: "right", cell: (r) => formatNumber(r.checks_per_day, 1) },
  { id: "median", header: "Half caught within", priority: "detail", from: "md", align: "right", cell: (r) => formatSeconds(r.median_delay_s) },
  { id: "p90", header: "90 % caught within", priority: "detail", from: "md", align: "right", cell: (r) => formatSeconds(r.p90_delay_s) },
];

/**
 * The backtest (feed-scheduling.md §6) over the last `days` of history (core's default 7, kept 60
 * days) for one `k`, or for each of 1, 2, 3 and 5 when left out. A value core would refuse (400),
 * or one the browser can't read as a number, is refused in the form, with the range, and nothing
 * is sent. Run always asks core (the history grows), one backtest at a time: core computes each in
 * full (one the page stops waiting for too), so Run is off, saying so, while the one shown is out.
 */
function Backtest({ id }: { id: string }) {
  const qc = useQueryClient();
  const [days, setDays] = React.useState("7");
  const [k, setK] = React.useState("");
  // The fields' `validity.badInput`, read on each input event: React's change event doesn't come
  // while the value stays "" ("-" typed into an empty field).
  const [daysUnreadable, setDaysUnreadable] = React.useState(false);
  const [kUnreadable, setKUnreadable] = React.useState(false);
  /** What the table shows: core's defaults until Run asks for other values. */
  const [asked, setAsked] = React.useState<{ days?: number; k?: number }>({});
  const daysProblem = rangeProblem(days, BACKTEST_DAYS, false, daysUnreadable);
  const kProblem = rangeProblem(k, BACKTEST_K, true, kUnreadable);
  const keyOf = (providerId: string, a: typeof asked) => [...qk.provider(providerId, "backtest"), a.days ?? null, a.k ?? null];
  const q = useQuery({
    queryKey: keyOf(id, asked),
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/feed-providers/{id}/backtest", { params: { path: { id }, query: asked }, signal })),
    // Read when shown and when Run asks; not on focus, nor on feed run events (api/events.ts).
    refetchOnWindowFocus: false,
  });
  const running = q.isFetching;
  const run = (e: React.SubmitEvent) => {
    e.preventDefault();
    if (daysProblem || kProblem || running) return;
    const next = { days: Number(days), k: k.trim() === "" ? undefined : Number(k) };
    // An answer kept for these values is stale: read again now if shown, else once it is.
    void qc.invalidateQueries({ queryKey: keyOf(id, next), exact: true });
    setAsked(next);
  };
  return (
    <Panel title="Backtest" description="The provider's recorded history replayed through the learned schedule with simulated checks, for each k: how many changes would have been caught quickly, and at what cost in checks.">
      <form className="mb-4 flex flex-wrap items-start gap-3" onSubmit={run} noValidate aria-label="Backtest settings">
        <div className="space-y-1">
          <Label htmlFor="backtest-days">Days</Label>
          <Input
            id="backtest-days"
            className="w-28"
            type="number"
            min={BACKTEST_DAYS.min}
            max={BACKTEST_DAYS.max}
            step={1}
            value={days}
            onChange={(e) => setDays(e.target.value)}
            onInput={(e) => setDaysUnreadable(e.currentTarget.validity.badInput)}
            aria-invalid={!!daysProblem || undefined}
            aria-describedby="backtest-days-help"
          />
          <p id="backtest-days-help" className={daysProblem ? "text-small text-critical-foreground" : "text-small text-muted-foreground"}>
            {daysProblem ?? `${rangeText(BACKTEST_DAYS)}: the history replayed.`}
          </p>
        </div>
        <div className="space-y-1">
          <Label htmlFor="backtest-k">k</Label>
          <Input
            id="backtest-k"
            className="w-28"
            type="number"
            min={BACKTEST_K.min}
            max={BACKTEST_K.max}
            step="any"
            value={k}
            placeholder="1, 2, 3, 5"
            onChange={(e) => setK(e.target.value)}
            onInput={(e) => setKUnreadable(e.currentTarget.validity.badInput)}
            aria-invalid={!!kProblem || undefined}
            aria-describedby="backtest-k-help"
          />
          <p id="backtest-k-help" className={kProblem ? "text-small text-critical-foreground" : "text-small text-muted-foreground"}>
            {kProblem ?? `${rangeText(BACKTEST_K)}; blank for each of 1, 2, 3 and 5.`}
          </p>
        </div>
        <Button type="submit" variant="outline" className="mt-5" disabled={!!daysProblem || !!kProblem || running}>
          {running ? "Running…" : "Run"}
        </Button>
      </form>
      <QueryView query={q} what="The backtest" rows={4} empty={<p className="text-body text-muted-foreground">Not enough history yet.</p>} isEmpty={(d) => d.length === 0}>
        {(rows) => <CollectionTable label="Backtest" columns={COLUMNS} rows={rows as BacktestRow[]} rowKey={(r) => String(r.k)} rowLabel={(r) => `k ${r.k}`} empty={null} />}
      </QueryView>
    </Panel>
  );
}

export function ProviderAdvanced({ id, dynamic }: { id: string; /** The provider is checked when a change is likely. */ dynamic: boolean }) {
  if (!dynamic)
    return (
      <Panel title="How eagerly it checks">
        <p className="text-body text-muted-foreground">This provider is checked on a schedule or by queue messages, so there is no learned schedule to tune or to replay.</p>
      </Panel>
    );
  return (
    <div className="space-y-4">
      <Schedule id={id} />
      <Backtest id={id} />
    </div>
  );
}
