// DNSSEC audit: what core's after-the-fact validation of logged answers found. It observes: an
// edge never validates and no reply changes; a failed validation raises an alert. Results, what
// waits to be checked, and the audit's activity over time.
import * as React from "react";
import { Link, useNavigate, useSearch } from "@tanstack/react-router";
import { useQuery } from "@tanstack/react-query";
import { CollectionTable, type Column } from "@/components/patterns/collection";
import { DetailSheet } from "@/components/patterns/detail-sheet";
import { useInvestigation } from "@/components/patterns/investigation";
import { Empty, Explain, Facts, PageHeader, Panel } from "@/components/patterns/page";
import { ErrorState, LoadingState, PagedListError, QueryView } from "@/components/patterns/states";
import { ModeBadge, StatusBadge, StatusText, type Tone } from "@/components/patterns/status";
import { Mono, SafeText } from "@/components/patterns/text";
import { TimeAgo } from "@/components/patterns/time";
import { TimeRangeBar } from "@/components/patterns/time-range";
import { MetricPanel } from "@/components/charts/metric-panel";
import { Button } from "@/components/ui/button";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { qk, useOpenAlerts, usePagedList, useSettings } from "@/api/queries";
import { client, unwrap } from "@/api/http";
import { useConnection } from "@/api/events";
import type { DnssecResult } from "@/api/types";
import { areaOfAlert } from "@/features/alerts/kinds";
import { kindSearch } from "@/features/alerts/search";
import { formatNumber, formatTime } from "@/lib/format";
import { escapeControl } from "@/lib/text";
import { OUTCOMES, type DnssecSearch, type Outcome } from "./search";

/**
 * How often open results read again while the event socket is down. While it is open, core's
 * `dnssec` event says when results were stored (api/events.ts), so they don't poll; they read once
 * more when it first opens (api/events.ts keptByEvents).
 */
export const DNSSEC_RESULTS_POLL = 60_000;

/**
 * How often the queue reads again while the event socket is down. While it is open, every change
 * to the queue sends an event (api/events.ts): `dnssec_queued` for checks queued, joined, retried,
 * waiting, cross-checks retried or ended, items dropped or stamped; `dnssec` for stored results.
 * It reads once more when the socket first opens (api/events.ts keptByEvents).
 */
export const DNSSEC_QUEUE_POLL = 60_000;

/** `GET dnssec/results?outcome&cursor&limit`: results in the retention window, newest first. */
function useDnssecResults(outcome: Outcome | undefined) {
  const live = useConnection() === "open";
  return usePagedList({
    queryKey: [...qk.dnssecResults, outcome ?? "all"],
    fetchPage: (cursor, signal) => unwrap(client.GET("/api/ui/v1/dnssec/results", { params: { query: { outcome, cursor, limit: 100 } }, signal })),
    rowKey: (r) => String(r.id),
    interval: live ? undefined : DNSSEC_RESULTS_POLL,
  });
}

/** Each outcome in words. The validator's own word stays beside it, for a search or a report. */
export const OUTCOME: Record<Outcome, { label: string; tone: Tone; help: string }> = {
  bogus: { label: "Failed validation", tone: "critical", help: "The answer is signed and the signatures do not check out (Bogus). A validating resolver would refuse it." },
  indeterminate: { label: "Could not be checked", tone: "attention", help: "The chain of keys could not be fetched or followed (Indeterminate)." },
  insecure: { label: "Not signed", tone: "neutral", help: "The zone is not signed, so there is nothing to validate (Insecure)." },
  secure: { label: "Valid", tone: "ok", help: "The signatures check out up to the root (Secure)." },
};

const outcomeOf = (o: string): { label: string; tone: Tone; help: string } =>
  (Object.hasOwn(OUTCOME, o) ? OUTCOME[o as Outcome] : undefined) ?? { label: o.replace(/_/g, " "), tone: "neutral", help: "" };

/** What was checked: a logged answer, core's own query, or an upstream failure. */
const KIND_TEXT: Record<string, { label: string; help: string }> = {
  answer: { label: "Logged answer", help: "A logged answer, validated as of the time the edge received it" },
  fallback: { label: "Core's own query", help: "Core's own query: the logged answer is unknown (cut short, missing, or a reply the edge made)" },
  servfail: { label: "Upstream failure", help: "An upstream SERVFAIL's query, checked once and never retried" },
};

const kindOf = (k: string | null | undefined) => (k && Object.hasOwn(KIND_TEXT, k) ? KIND_TEXT[k] : k ? { label: k, help: "" } : null);

const list = (v: string[]) => (v.length ? v.map(escapeControl).join(", ") : "none recorded");

const ALL = "all";

function Ede({ r }: { r: DnssecResult }) {
  if (r.ede === null || r.ede === undefined) return null;
  return (
    <span className="text-small text-muted-foreground" title="The extended DNS error a validating resolver would return (RFC 8914)">
      EDE {r.ede}
      {r.ede_text ? ` ${escapeControl(r.ede_text)}` : ""}
    </span>
  );
}

function ResultDetail({ r }: { r: DnssecResult }) {
  const o = outcomeOf(r.outcome);
  const kind = kindOf(r.kind);
  const items: [React.ReactNode, React.ReactNode][] = [
    [
      "Outcome",
      <span className="flex flex-wrap items-center gap-2">
        <StatusBadge tone={o.tone}>{escapeControl(o.label)}</StatusBadge> <Ede r={r} />
      </span>,
    ],
    ["Checked", formatTime(r.at)],
    ["As of", r.received_at ? `${formatTime(r.received_at)} (when the edge received the answer)` : "the time of core's own query"],
  ];
  if (kind) items.push(["What was checked", <span title={kind.help}>{escapeControl(kind.label)}</span>]);
  if (r.zone) items.push(["Zone where it broke", <SafeText mono>{r.zone}</SafeText>]);
  if (r.proof) items.push(["Why", <SafeText>{r.proof}</SafeText>]);
  items.push(
    ["Validator's upstream group", r.group ? <SafeText mono>{r.group}</SafeText> : "not recorded"],
    ["Answered for devices by", list(r.groups)],
    ["Edges", list(r.edges)],
    ["Clients", list(r.clients)],
  );
  return (
    <div className="space-y-4">
      <p className="text-body">{o.help}</p>
      <Facts items={items} />
      <div className="flex flex-wrap gap-x-4 gap-y-1 text-small">
        <Link to="/queries" search={{ name: r.name.replace(/\.$/, ""), match: "exact" }} className="underline underline-offset-2">
          Queries for this name
        </Link>
        {r.outcome === "bogus" && (
          <Link to="/alerts" search={kindSearch("dnssec_bogus")} className="underline underline-offset-2">
            Alerts about failed validation
          </Link>
        )}
      </div>
    </div>
  );
}

function Results() {
  const search: DnssecSearch = useSearch({ strict: false });
  const navigate = useNavigate();
  const shown = search.outcome ?? "bogus";
  const results = useDnssecResults(shown === ALL ? undefined : shown);
  const items = results.data?.pages.flatMap((p) => p.items) ?? [];
  const open = search.result ? items.find((r) => String(r.id) === search.result) : undefined;
  const set = (patch: Partial<DnssecSearch>, replace = false) => void navigate({ to: "/dnssec", search: { ...search, ...patch }, replace });
  const columns: Column<DnssecResult>[] = [
    {
      id: "name",
      header: "Name",
      priority: "primary",
      cell: (r) => (
        <span className="flex flex-col gap-0.5">
          <Link to="/dnssec" search={{ ...search, result: String(r.id) }} className="underline-offset-2 hover:underline" data-result={r.id} onClick={(e) => e.stopPropagation()}>
            <SafeText mono>{r.name}</SafeText> <span className="text-caption text-muted-foreground">{escapeControl(r.qtype)}</span>
          </Link>
          {r.zone && (
            <span className="text-caption text-muted-foreground">
              broke at <SafeText mono>{r.zone}</SafeText>
            </span>
          )}
          {r.proof && (
            <span className="text-caption text-muted-foreground">
              <SafeText>{r.proof}</SafeText>
            </span>
          )}
        </span>
      ),
    },
    {
      id: "outcome",
      header: "Outcome",
      priority: "status",
      cell: (r) => {
        const o = outcomeOf(r.outcome);
        return (
          <span className="flex flex-col items-start gap-0.5">
            <StatusBadge tone={o.tone} title={o.help}>
              {escapeControl(o.label)}
            </StatusBadge>
            <Ede r={r} />
          </span>
        );
      },
    },
    { id: "at", header: "Checked", priority: "detail", from: "sm", className: "text-small whitespace-nowrap", cell: (r) => <TimeAgo value={r.at} /> },
    { id: "kind", header: "What was checked", priority: "detail", from: "lg", className: "text-small", cell: (r) => kindOf(r.kind)?.label ?? "not recorded" },
    { id: "edges", header: "Edges", priority: "detail", from: "lg", className: "text-small", cell: (r) => list(r.edges) },
    { id: "clients", header: "Clients", priority: "detail", from: "xl", className: "text-small", cell: (r) => list(r.clients) },
  ];
  return (
    <Panel
      title="Results"
      description="One result per name and type checked, newest first, for as long as Settings, Retention keeps them. A result names at most 64 edges and 64 clients."
      actions={
        <Select value={shown} onValueChange={(v) => set({ outcome: v === "bogus" ? undefined : (v as DnssecSearch["outcome"]), result: undefined })}>
          <SelectTrigger size="sm" aria-label="Outcome" className="w-48">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {OUTCOMES.map((o) => (
              <SelectItem key={o} value={o}>
                {OUTCOME[o].label}
              </SelectItem>
            ))}
            <SelectItem value={ALL}>Every outcome</SelectItem>
          </SelectContent>
        </Select>
      }
    >
      {results.data === undefined ? (
        results.error ? (
          <ErrorState error={results.error} onRetry={() => void results.refetch()} />
        ) : (
          <LoadingState rows={4} />
        )
      ) : (
        <div className="panel-table-group space-y-3">
          <PagedListError query={results} placement="top" what="older results" />
          <CollectionTable
            label="DNSSEC results"
            columns={columns}
            rows={items}
            rowKey={(r) => String(r.id)}
            rowLabel={(r) => r.name}
            selectedRow={open ? String(open.id) : undefined}
            onRowClick={(r) => set({ result: String(r.id) })}
            empty={
              <Empty title={shown === ALL ? "No result is kept." : `No result is "${outcomeOf(shown).label}".`}>
                {shown === "bogus" ? "No checked answer failed validation in the time results are kept." : "None in the time results are kept."}
              </Empty>
            }
          />
          <PagedListError query={results} placement="bottom" what="older results" />
          {results.hasNextPage && (
            <Button variant="outline" onClick={() => void results.fetchNextPage()} disabled={results.isFetching}>
              Load older results
            </Button>
          )}
        </div>
      )}
      <DetailSheet
        open={search.result !== undefined}
        onClose={() => set({ result: undefined }, true)}
        title={open ? `${escapeControl(open.name)} ${escapeControl(open.qtype)}` : "DNSSEC result"}
        description="One validation result."
        returnFocus={() => document.querySelector<HTMLElement>(`[data-result="${CSS.escape(search.result ?? "")}"]`)}
      >
        {open ? <ResultDetail r={open} /> : <p className="text-body text-muted-foreground">This result is not among those loaded: it may be older, of another outcome, or no longer kept.</p>}
      </DetailSheet>
    </Panel>
  );
}

function Queue({ crosscheckOn }: { crosscheckOn: boolean }) {
  const live = useConnection() === "open";
  const queue = useQuery({
    queryKey: qk.dnssecQueue,
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/dnssec/queue", { signal })),
    refetchInterval: live ? false : DNSSEC_QUEUE_POLL,
  });
  type Item = NonNullable<typeof queue.data>["items"][number];
  const columns: Column<Item & { n: number }>[] = [
    {
      id: "name",
      header: "Name",
      priority: "primary",
      cell: (it) => (
        <>
          <SafeText mono>{it.qname}</SafeText> <span className="text-caption text-muted-foreground">{escapeControl(it.qtype)}</span>
        </>
      ),
    },
    { id: "next", header: "Next try", priority: "status", className: "text-small sm:whitespace-nowrap", cell: (it) => (it.next_at ? <TimeAgo value={it.next_at} /> : "when a listener is reachable") },
    { id: "kind", header: "What is checked", priority: "detail", from: "md", className: "text-small", cell: (it) => <span title={kindOf(it.kind)?.help}>{kindOf(it.kind)?.label}</span> },
    { id: "records", header: "Records", priority: "detail", from: "md", align: "right", className: "tabular-nums", cell: (it) => formatNumber(it.records) },
    { id: "attempts", header: "Attempts", priority: "detail", from: "md", align: "right", className: "tabular-nums", cell: (it) => it.attempts },
    { id: "asof", header: "As of", priority: "detail", from: "lg", className: "text-small whitespace-nowrap", cell: (it) => (it.received_at ? formatTime(it.received_at) : "now (core's own query)") },
    { id: "edges", header: "Edges", priority: "detail", from: "xl", className: "text-small", cell: (it) => list(it.edges) },
    { id: "clients", header: "Clients", priority: "detail", from: "xl", className: "text-small", cell: (it) => list(it.clients) },
  ];
  return (
    <Panel
      title="Waiting to be checked"
      description="Checks that need a network request (the chain of keys, or core's own query), earliest due first, paced by the requests-per-minute limit in Settings. While no edge's DoH listener is reachable they wait without using up attempts."
    >
      <QueryView query={queue} what="The DNSSEC queue" rows={4}>
        {(q) => (
          <div className="panel-table-group space-y-3">
            <p className="text-body text-muted-foreground">
              {formatNumber(q.depth)} queued{q.items.length < q.depth ? `; the first ${formatNumber(q.items.length)} shown` : ""}.
            </p>
            {q.items.length > 0 && <CollectionTable label="DNSSEC queue" columns={columns} rows={q.items.map((it, n) => ({ ...it, n }))} rowKey={(it) => String(it.n)} rowLabel={(it) => it.qname} />}
            {(q.crosscheck_depth > 0 || crosscheckOn) && (
              <div className="space-y-1 border-t pt-3">
                <h3 className="text-body font-medium">Cross-check queue: {formatNumber(q.crosscheck_depth)}</h3>
                <p className="text-small text-muted-foreground">Names whose answer is compared with other resolvers (Settings, Audits).</p>
                <ul className="space-y-1 text-body">
                  {q.crosscheck_items.map((c, i) => (
                    <li key={i} className="flex flex-wrap items-center gap-2">
                      <SafeText mono>{c.qname}</SafeText> <span className="text-small text-muted-foreground">{escapeControl(c.qtype)}</span>
                      <span className="text-small">{escapeControl(c.kind)}</span>
                      {c.attempts ? (
                        <span className="text-small">
                          {formatNumber(c.attempts)} failed {c.attempts === 1 ? "query" : "queries"}
                        </span>
                      ) : null}
                      <span className="text-small text-muted-foreground">
                        queued <TimeAgo value={c.queued_at} />, next <TimeAgo value={c.next_at} />
                      </span>
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </div>
        )}
      </QueryView>
    </Panel>
  );
}

/** The audit's activity over time. The range is this panel's: the results above are not cut by it. */
function Activity() {
  const inv = useInvestigation({ sources: ["metrics"], windowsOnly: true });
  return (
    <Panel title="Audit activity" description="How many checks were waiting over time. The range applies to this chart only: the results and the queue above are as they are now.">
      <div className="space-y-3">
        <TimeRangeBar {...inv.bar} />
        <MetricPanel headingLevel={3} title="Checks waiting" series={["queue_depth"]} investigation={inv} transform={(ls) => ls.filter((l) => l.labels.queue === "dnssec")} specs={[{ match: () => true, label: "DNSSEC checks waiting" }]} />
      </div>
    </Panel>
  );
}

export function DnssecPage() {
  const settings = useSettings();
  const alerts = useOpenAlerts();
  const d = settings.data?.settings.dnssec;
  const crosscheckOn = settings.data?.settings.crosscheck?.enabled === true;
  const off = d !== undefined && d.audit?.enabled === false;
  const bogus = (alerts.data ?? []).filter((a) => a.kind === "dnssec_bogus");
  const unavailable = (alerts.data ?? []).filter((a) => a.kind === "dnssec_unavailable");
  const disagrees = (alerts.data ?? []).filter((a) => a.kind === "upstream_disagrees");
  return (
    <div className="space-y-4">
      <PageHeader
        title="DNSSEC audit"
        badges={<ModeBadge mode="observing" />}
        description="Core checks the signatures of signed answers that edges logged, after the fact. It changes no reply: edges never validate, and a failed check raises an alert for you to act on."
      />
      <Panel
        title="Now"
        actions={
          <Link to="/settings" search={{ tab: "dnssec" } as never} className="text-small underline underline-offset-2">
            Audit settings
          </Link>
        }
      >
        {settings.data === undefined ? (
          settings.error ? (
            <StatusText tone="attention">The audit&apos;s settings could not be read, so it is not known whether it is on.</StatusText>
          ) : (
            <LoadingState rows={2} />
          )
        ) : (
          <div className="space-y-3">
            {off ? (
              <StatusText tone="attention">The audit is off: answers are not checked, and no DNSSEC alert can open. Results below are from before.</StatusText>
            ) : unavailable[0] ? (
              <StatusText tone="attention">
                The audit is on but cannot run:{" "}
                <Link to="/alerts/$alertId" params={{ alertId: String(unavailable[0].id) }} className="underline underline-offset-2">
                  <SafeText>{unavailable[0].title}</SafeText>
                </Link>
              </StatusText>
            ) : (
              <StatusText tone="ok">The audit is on.</StatusText>
            )}
            <Facts
              items={[
                [
                  "Failed validation, open alerts",
                  alerts.data === undefined ? (
                    alerts.error ? (
                      "could not be read"
                    ) : (
                      "reading…"
                    )
                  ) : bogus.length === 0 ? (
                    "None"
                  ) : (
                    <span className="flex flex-col gap-0.5">
                      {bogus.slice(0, 5).map((a) => (
                        <Link key={a.id} to="/alerts/$alertId" params={{ alertId: String(a.id) }} className="underline underline-offset-2">
                          <SafeText>{a.title}</SafeText>
                        </Link>
                      ))}
                      {bogus.length > 5 && bogus[0] && (
                        <Link to="/alerts" search={kindSearch("dnssec_bogus", areaOfAlert(bogus[0]))} className="text-small underline underline-offset-2">
                          All {formatNumber(bogus.length)}
                        </Link>
                      )}
                    </span>
                  ),
                ],
                [
                  "Answers that differ from other resolvers, open alerts",
                  alerts.data === undefined ? (
                    alerts.error ? (
                      "could not be read"
                    ) : (
                      "reading…"
                    )
                  ) : !disagrees[0] ? (
                    crosscheckOn ? (
                      "None"
                    ) : (
                      "None; the cross-check is off"
                    )
                  ) : (
                    <Link to="/alerts" search={kindSearch("upstream_disagrees", areaOfAlert(disagrees[0]))} className="underline underline-offset-2">
                      {formatNumber(disagrees.length)}
                    </Link>
                  ),
                ],
                ["Chains are fetched through", d?.listener ? <Mono>{escapeControl(d.listener)}</Mono> : "the first DoH listener on a connected edge"],
                ["From", d?.source_ips?.length ? <SafeText mono>{d.source_ips.join(", ")}</SafeText> : "core's own addresses"],
                ["Pace", `at most ${formatNumber(d?.max_per_minute ?? 120)} requests a minute; a name is checked again after ${escapeControl(d?.dedupe_window ?? "1d")}`],
              ]}
            />
          </div>
        )}
      </Panel>
      <Results />
      <Queue crosscheckOn={crosscheckOn} />
      <Activity />
      <Explain>One alert opens per zone where validation broke; its evidence keeps the validator&apos;s key answers (DNSKEY, DS), so the failure can be shown to the zone&apos;s operator.</Explain>
    </div>
  );
}
