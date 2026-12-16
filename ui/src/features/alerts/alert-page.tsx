import { DeviceHistory } from "@/features/unifi/history";
import { assignmentReason } from "@/features/unifi/reasons";
// One alert (an object page, DESIGN §3): what it means and where it comes from first, then what
// was found, the evidence, the history, and the record as core stored it last.
import * as React from "react";
import { Link, useNavigate, useParams } from "@tanstack/react-router";
import { useQuery } from "@tanstack/react-query";
import { CheckIcon, Trash2Icon, Undo2Icon } from "lucide-react";
import { Confirm } from "@/components/patterns/confirm";
import { OutcomeNote, useOutcome } from "@/components/patterns/outcome";
import { Facts, PageHeader, Panel } from "@/components/patterns/page";
import { PairBadge, PairBadges } from "@/components/patterns/pair-badge";
import { ErrorState, LoadingState, RefetchError } from "@/components/patterns/states";
import { JsonBlock, SafeText } from "@/components/patterns/text";
import { TimeAgo } from "@/components/patterns/time";
import { Button } from "@/components/ui/button";
import { qk, useAlertMutation } from "@/api/queries";
import { client, unwrap } from "@/api/http";
import type { Alert } from "@/api/types";
import { alertEffect } from "@/features/attention/attention";
import { DeviceLink, DeviceQueries } from "@/features/devices/link";
import { DeviceName } from "@/features/devices/names";
import { NameRuleButton } from "@/features/queries/name-rule";
import { formatNumber, formatTime } from "@/lib/format";
import { ALERT_AREA } from "@/lib/terms";
import { useEvidence } from "./evidence-data";
import { EvidencePanel, WireExamples } from "./evidence";
import { FixPanel } from "./fix";
import { leaveNote } from "./flash";
import { BlockedBy, ColdShare, NetworkCoverage, PublicSuffixes, TlsVersionRefused } from "./findings";
import { areaOfAlert, detailsOf, keepsEvidence, num, originOf, text, useKindCatalogue } from "./kinds";
import { areaSearch, kindSearch, requestScope } from "./search";
import { AlertStateBadge, SeverityBadge } from "./severity";
import { AlertSubjects } from "./subjects";

const link = "underline underline-offset-2";

/**
 * What a history row records, in words (alerts.rs, logs/ingest.rs): a raise, a raise while already
 * open, a raise after it was resolved, a resolve, a change of severity in place, and an edge's
 * own report that a condition began or ended (the alert opens and resolves from the edge's status,
 * not from these).
 */
const CHANGE: Record<string, string> = {
  raised: "Raised",
  repeated: "Raised again",
  reopened: "Raised again, after it was resolved",
  resolved: "Resolved",
  reopened_by_hand: "Reopened by hand",
  reclassified: "Severity changed",
  condition_appeared: "The edge reported the condition",
  condition_cleared: "The edge reported the condition gone",
};

/** The history rows core keeps per alert (alerts.rs `MAX_HISTORY`): past it, the first row and the newest stay. */
export const HISTORY_KEPT = 1000;

/**
 * Who asked for what, for an alert about a device's request: the device, its profile, the name,
 * and the request that last raised it, each a link (the details name them: `device`, `source_addr`,
 * `profile`, `name`, `domain`, `record`). `name` is the name asked for and `domain` the domain
 * core groups it under (ads.tracker.example under example.com): lists are checked by the name
 * asked for, so that is the name shown and checked; the domain is a row of its own when it differs.
 */
function assignmentFacts(d: ReturnType<typeof detailsOf>) {
  const items: [React.ReactNode, React.ReactNode][] = [];
  const assignment = text(d.assignment);
  const refusal = text(d.refusal);
  if (assignment) items.push(["Policy revision", <SafeText key="policy-revision" mono>{assignment}</SafeText>]);
  if (assignment || refusal) {
    const reason = refusal ?? text(d.selected);
    if (reason) items.push(["Assignment reason", <SafeText key="assignment-reason">{assignmentReason(reason)}</SafeText>]);
    if (text(d.network)) items.push(["Network ID", <SafeText key="network-id" mono>{text(d.network)}</SafeText>]);
    if (text(d.mac)) items.push(["Observed MAC address", <SafeText key="observed-mac-address" mono>{text(d.mac)}</SafeText>]);
  }
  return items;
}

function Request({ alert: a, deviceId }: Readonly<{ alert: Alert; deviceId: string | null }>) {
  const d = detailsOf(a);
  const device = text(d.device) ?? text(d.source_addr);
  const profile = text(d.profile);
  const domain = text(d.domain);
  const name = text(d.name) ?? domain;
  const plain = (n: string) => n.replace(/\.$/, "").toLowerCase();
  const under = name && domain && plain(domain) !== plain(name) ? domain : null;
  const record = text(d.record);
  const scope = requestScope(text(d.edge) ?? a.edge ?? undefined, text(d.answered_at) ?? undefined);
  if (!device && !profile && !name && !record) return null;
  const items: [React.ReactNode, React.ReactNode][] = [];
  if (scope.edge) items.push(["Edge", <SafeText key="edge">{scope.edge}</SafeText>]);
  if (scope.from) items.push(["Query time", formatTime(String(d.answered_at))]);
  items.push(...assignmentFacts(d));
  if (device)
    items.push([
      "Device",
      <span className="flex flex-wrap items-baseline gap-x-3">
        <DeviceLink id={deviceId} search={scope} className={link}>
          <DeviceName mac={device} edge={text(d.edge) ?? a.edge} />
        </DeviceLink>
        <DeviceQueries id={deviceId} address={text(d.source_addr)} search={scope} className={`text-small ${link}`}>
          {scope.from ? "View surrounding queries" : "Its queries"}
        </DeviceQueries>
      </span>,
    ]);
  if (profile)
    items.push([
      "Profile",
      <Link to="/profiles/$profileId" params={{ profileId: profile }} className={link}>
        <SafeText>{profile}</SafeText>
      </Link>,
    ]);
  if (name)
    items.push([
      "Name",
      <span className="flex flex-wrap items-baseline gap-x-3">
        <SafeText mono>{name}</SafeText>
        <Link to="/queries" search={{ ...scope, name, match: "suffix" }} className={`text-small ${link}`}>
          Queries for this name
        </Link>
        <Link to="/check" search={{ name, ...(profile ? { profile } : {}) }} className={`text-small ${link}`}>
          Check it against today&apos;s lists
        </Link>
      </span>,
    ]);
  if (under)
    items.push([
      "Domain",
      <span className="flex flex-wrap items-baseline gap-x-3">
        <SafeText mono>{under}</SafeText>
        <Link to="/queries" search={{ ...scope, name: under, match: "suffix" }} className={`text-small ${link}`}>
          Queries under this domain
        </Link>
      </span>,
    ]);
  if (record)
    items.push([
      "Request",
      <Link to="/queries/$recordId" params={{ recordId: record }} className={link}>
        The request that last raised this alert, explained
      </Link>,
    ]);
  return (
    <Panel title="Who asked for what" description="As of the latest time this alert was raised. The request's own page explains the decision; it is there for as long as the query log keeps it.">
      <Facts items={items} />
    </Panel>
  );
}

/**
 * What a provider's `category_answered` alert says about its own evidence (A-52): a profile that
 * does not log every query still has its answers checked, from names the edge sends for the
 * check alone. Those have no record to copy, so the list below is short or empty by design.
 */
function EvidenceGaps({ details }: { details: Record<string, unknown> }) {
  const retained = details.evidence_retained;
  const unrecorded = num(details.unrecorded_answers) ?? 0;
  if (retained !== false && unrecorded <= 0) return null;
  const answers = `${formatNumber(unrecorded)} ${unrecorded === 1 ? "answer" : "answers"}`;
  return (
    <div data-slot="evidence-not-retained" className="mb-3 rounded-md border border-attention/50 bg-attention-surface p-3 text-body">
      {retained === false ? (
        <>
          <p>
            <span className="font-medium">Evidence not retained.</span> No profile that alerts on this provider logs all queries, so core holds no record of the answers behind this alert{unrecorded > 0 ? ` (${answers} the latest time it was raised)` : ""}. Any
            copies below are of the few queries such a profile does log.
          </p>
          <p className="mt-1 text-muted-foreground">To keep evidence, set Query log to All queries on a profile that alerts on this provider.</p>
        </>
      ) : (
        <p>
          <span className="font-medium">Some evidence not retained.</span> {answers} behind the latest raise of this alert came from queries their profile does not log: {unrecorded === 1 ? "it has" : "they have"} no record, so no copy of{" "}
          {unrecorded === 1 ? "it" : "them"} is below.
        </p>
      )}
    </div>
  );
}

/** Empties the cached verdicts when the alert records a wrong verdict during this incident. */
function FlushVerdicts({ provider, onRun }: Readonly<{ provider: string; onRun: ReturnType<typeof useOutcome>["run"] }>) {
  return (
    <Button
      variant="outline"
      onClick={() =>
        void onRun(
          {
            doing: `Flushing the cached verdicts of ${provider}…`,
            done: (r) => `Cached verdicts of ${provider} flushed on every edge and core (cache generation ${r.cache_generation}).`,
            failed: `The cached verdicts of ${provider} were not flushed`,
          },
          () => unwrap(client.POST("/api/ui/v1/lookup-providers/{id}/flush", { params: { path: { id: provider } }, body: {} })),
        )
      }
    >
      Flush cached verdicts
    </Button>
  );
}

export function AlertDetailPage() {
  const { alertId = "" } = useParams({ strict: false });
  const id = Number(alertId);
  const navigate = useNavigate();
  const q = useQuery({
    queryKey: qk.alert(id),
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/alerts/{id}", { params: { path: { id } }, signal })),
    enabled: Number.isFinite(id),
  });
  const kind = q.data?.alert.kind;
  const kinds = useKindCatalogue();
  const kindView = kind ? kinds.of(kind) : undefined;
  // Core's catalogue says which kinds keep evidence: the evidence is asked for once it is read.
  // A kind it does not list, or a catalogue that cannot be read, is asked all the same.
  const keeps = !!q.data && !kinds.pending && keepsEvidence(kindView);
  const evidence = useEvidence(alertId, keeps);
  const { outcome, run, clear, busy } = useOutcome();
  const resolve = useAlertMutation(() => unwrap(client.POST("/api/ui/v1/alerts/{id}/resolve", { params: { path: { id } } })));
  const reopen = useAlertMutation(() => unwrap(client.POST("/api/ui/v1/alerts/{id}/reopen", { params: { path: { id } } })));
  const del = useAlertMutation(() => unwrap(client.DELETE("/api/ui/v1/alerts/{id}", { params: { path: { id } } })));
  const [note, setNoteState] = React.useState<{ text: string; at: number } | null>(null);
  const setNote = (text: string | null) => setNoteState(text === null ? null : { text, at: Date.now() });
  const acted = (text: string) => {
    clear();
    setNote(text);
  };
  if (q.data === undefined || kind === undefined) return q.error ? <ErrorState error={q.error} onRetry={() => void q.refetch()} /> : <LoadingState rows={8} />;
  const { alert: a, history, device_id: deviceId = null } = q.data;
  const details = detailsOf(a);
  const area = areaOfAlert(a);
  const origin = originOf(a);
  const effect = alertEffect(a.kind, area, a.details);
  const domain = text(details.domain) ?? text(details.name);
  const blockedName = a.kind === "category_blocked" ? (text(details.name) ?? text(details.domain)) : null;
  const flushProvider = a.kind === "lookup_self_test_failed" && details.flush ? text(details.provider) : null;
  return (
    <div className="space-y-4">
      {q.error && <RefetchError error={q.error} onRetry={() => void q.refetch()} />}
      <PageHeader
        crumbs={[{ label: "Alerts", to: "/alerts" }, { label: ALERT_AREA[area].label, to: "/alerts", search: areaSearch(area) }]}
        title={<SafeText>{a.title}</SafeText>}
        badges={
          <PairBadges label="About this alert">
            <SeverityBadge severity={a.severity} />
            <AlertStateBadge state={a.state} />
            <PairBadge k="Origin" to="/alerts" search={areaSearch(area)}>
              {origin.label}
            </PairBadge>
            <PairBadge k="Kind" to="/alerts" search={{ ...kindSearch(a.kind, area), state: "all" }}>
              {kinds.label(a.kind)}
            </PairBadge>
          </PairBadges>
        }
        actions={
          <>
            {a.kind === "category_answered" && domain && (
              <NameRuleButton
                size="default"
                action="block"
                name={domain}
                label="Add to manual block feed"
                onDone={acted}
              />
            )}
            {blockedName && (
              <NameRuleButton
                size="default"
                action="allow"
                name={blockedName}
                onDone={acted}
              />
            )}
            {flushProvider && <FlushVerdicts provider={flushProvider} onRun={run} />}
            {a.state === "open" && (
              <Button
                variant="outline"
                disabled={busy}
                onClick={() =>
                  void run({ doing: "Resolving the alert…", done: "Resolved. An alert about a condition that still holds is raised again.", failed: "The alert was not resolved" }, () => resolve.mutateAsync(undefined))
                }
              >
                <CheckIcon /> Resolve
              </Button>
            )}
            {a.resolved_by_hand && (
              <Button
                variant="outline"
                disabled={busy}
                onClick={() => void run({ doing: "Reopening the alert…", done: "Reopened. It counts as open again.", failed: "The alert was not reopened" }, () => reopen.mutateAsync(undefined))}
              >
                <Undo2Icon /> Reopen
              </Button>
            )}
            <Confirm
              title="Delete this alert?"
              description="Its history and its evidence go with it, for good. If its cause remains, a new alert is raised."
              destructive
              confirmLabel="Delete"
              onConfirm={() =>
                void run({ doing: "Deleting the alert…", done: "Deleted", failed: "The alert was not deleted" }, async () => {
                  await del.mutateAsync(undefined);
                  // The list says what was deleted: this page is gone with the alert.
                  leaveNote(`Deleted the alert “${a.title}” with its history and evidence.${a.state === "open" ? " If its cause remains it is raised again, as a new alert." : ""}`);
                  void navigate({ to: "/alerts", search: areaSearch(area) });
                })
              }
            >
              <Button variant="outline" className="text-critical-foreground" disabled={busy}>
                <Trash2Icon /> Delete
              </Button>
            </Confirm>
          </>
        }
      />
      <OutcomeNote outcome={outcome} onDismiss={clear} />
      {note && !outcome && <OutcomeNote outcome={{ state: "done", text: note.text, at: note.at }} onDismiss={() => setNote(null)} />}

      <Panel title="What this means">
        <div className="space-y-3">
          <div className="space-y-1 text-body">
            <p>{effect.effect}</p>
            {effect.next && <p className="text-muted-foreground">{effect.next}</p>}
            <p className="text-muted-foreground" data-slot="alert-origin">
              {/* Where core kept no copy of the requests, the page does not promise them below. */}
              {area === "traffic" && ((!!kindView && !kindView.keeps_evidence) || details.evidence_retained === false) ? "A device made a request that matched. Core kept no copy of the requests: Evidence below says why." : origin.request}
            </p>
          </div>
          <Facts
            items={[
              ["About", <AlertSubjects alert={a} />],
              ["Times raised", formatNumber(a.count)],
              [
                "First raised",
                <span>
                  {formatTime(a.first_seen)} <TimeAgo value={a.first_seen} className="text-small text-muted-foreground" />
                </span>,
              ],
              [
                "Last raised",
                <span>
                  {formatTime(a.last_seen)} <TimeAgo value={a.last_seen} className="text-small text-muted-foreground" />
                </span>,
              ],
            ]}
          />
        </div>
      </Panel>

      {/* Once core saw the cause clear there is nothing left to correct; one resolved by hand may still have its cause. */}
      {(a.state === "open" || a.resolved_by_hand) && <FixPanel alert={a} deviceId={deviceId} kind={kindView} onActed={acted} />}
      {area === "traffic" && <Request alert={a} deviceId={deviceId} />}
      {a.kind === "category_blocked" && <BlockedBy details={details} />}
      {a.kind === "bundle_cold_share" && <ColdShare details={details} />}
      {a.kind === "bundle_guardrail" && details.warning === "public_suffix" && <PublicSuffixes details={details} />}
      {q.data.device_context && <DeviceHistory context={q.data.device_context} alert />}
      <NetworkCoverage kind={a.kind} details={details} />
      {a.kind === "edge_tls_version_refused" && <TlsVersionRefused details={details} />}
      {a.kind === "wire_mismatch" && <WireExamples alert={a} evidence={evidence} />}
      {keeps ? (
        <EvidencePanel alert={a} evidence={evidence} note={<EvidenceGaps details={details} />} />
      ) : (
        kindView && (
          // The catalogue says this kind keeps none: said, so a missing evidence list is not read as a failure.
          <Panel title="Evidence">
            <p className="text-body" data-slot="evidence-not-retained">
              <span className="font-medium">Evidence not retained.</span>{" "}
              {kindView.from_query_records
                ? "Alerts of this kind are raised from query records, but keep no copy of them: the records are in the query log for as long as it keeps them."
                : "Alerts of this kind are not raised from query records, so there is no record to copy."}{" "}
              What core recorded each time is under History.
            </p>
          </Panel>
        )
      )}

      <Panel title="History" description="What happened to it, oldest first. One raise can stand for several requests or reports, so the rows can be fewer than the times raised.">
        {/* Rows are dropped only past the cap: fewer rows than `count` is no gap by itself (a raise can count several occurrences). */}
        {history.length >= HISTORY_KEPT && (
          <p className="mb-2 text-small text-muted-foreground">
            Core keeps {formatNumber(HISTORY_KEPT)} history rows for an alert: the first and the newest. Rows between them are no longer kept.
          </p>
        )}
        <ol className="max-h-96 space-y-2 overflow-y-auto text-body">
          {history.map((h, i) => (
            <React.Fragment key={i}>
              <li className="flex flex-col gap-1 border-l-2 pl-3">
                <span>
                  <strong>{Object.hasOwn(CHANGE, h.change) ? CHANGE[h.change] : <SafeText>{h.change}</SafeText>}</strong> <span className="text-muted-foreground">{formatTime(h.at)}</span>
                </span>
                {h.detail !== null && h.detail !== undefined && (
                  <details className="text-small">
                    <summary className="cursor-pointer text-muted-foreground">What core recorded then</summary>
                    <JsonBlock value={h.detail} className="mt-1 max-h-40" />
                  </details>
                )}
              </li>
              {i === 0 && history.length >= HISTORY_KEPT && <li className="border-l-2 border-dashed pl-3 text-small text-muted-foreground">Rows between these two are no longer kept.</li>}
            </React.Fragment>
          ))}
        </ol>
      </Panel>

      <Panel title="As core recorded it" description="The alert's details as data, for a report or a search. The fields are core's, shown as text.">
        <div className="space-y-3">
          <Facts
            items={[
              ["Alert", `#${a.id}`],
              ["Kind", <SafeText mono>{a.kind}</SafeText>],
              ["Counted as one alert by", <SafeText mono>{a.dedupe_key}</SafeText>],
            ]}
          />
          {details.truncated === true && <p className="text-small text-muted-foreground">Core did not keep this alert&apos;s details: they were too large.</p>}
          <JsonBlock value={a.details} />
        </div>
      </Panel>
    </div>
  );
}
