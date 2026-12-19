import { useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import {
  ArrowUpRight,
  Check,
  Layers,
  Radar,
  RotateCcw,
  Router,
  ScrollText,
  X,
} from "lucide-react";
import { errorMessage } from "@/api/errors";
import { client, request, unwrap } from "@/api/http";
import { useAlertMutation, useAlerts, type AlertFilter } from "@/api/queries/alerts";
import { useEdges } from "@/api/queries/edges";
import { qk } from "@/api/queries/keys";
import type { Alert, AlertDetail, EdgeView } from "@/api/types";
import { parseActivationDetails } from "@/lib/activation-details";
import { escapeControl } from "@/lib/text";
import {
  Action,
  ActionHint,
  AlertIcon,
  Choice,
  FactList,
  Identity,
  LinkRow,
  ListSearch,
  Note,
  Panels,
  QuickActions,
  Section,
  State,
  UnavailableAction,
  alertColour,
  type AlertSeverity,
  type FactRow,
} from "../../console/primitives";
import { fmt, type Go, type LinkProps, type LiveFilters, type SelectTab } from "../../console/routes";
import { capitalise, useListPage } from "../../console/table";
import { relativeTime, timestamp } from "../../console/time";
import { shouldSelectLiveRow } from "./helpers";
import { useLiveSession } from "./provider";
import { mapWriteError } from "./write-feedback";

function asSeverity(severity: string): AlertSeverity {
  if (severity === "critical" || severity === "warning" || severity === "info") return severity;
  return "info";
}

function edgeName(edges: EdgeView[] | undefined, edgeId: string | null | undefined): string {
  if (!edgeId) return "—";
  const found = edges?.find((e) => e.id === edgeId);
  return escapeControl(found?.name || edgeId);
}

function logsLinkArgs(edge: EdgeView | undefined, alert: Alert): Parameters<Go> {
  const edgeId = alert.edge ?? undefined;
  if (edgeId) {
    if (edge?.status?.online) return ["diagnostics", edgeId];
    return ["diagnostics", "core", edgeId];
  }
  return ["diagnostics", "core", alert.feed_provider || alert.feed || alert.bundle || ""];
}

function isResolvedByHand(detail: unknown): boolean {
  return Boolean(detail && typeof detail === "object" && "by" in detail && detail.by === "hand");
}

function historyEntryLabel(entry: AlertDetail["history"][number]): string {
  switch (entry.change) {
    case "resolved":
      return isResolvedByHand(entry.detail) ? "Resolved by hand" : "Cleared automatically";
    case "reopened_by_hand":
      return "Reopened by hand";
    case "reopened":
      return "Reopened";
    case "raised":
      return "Alert opened";
    case "repeated":
      return "Detected again";
    default:
      return escapeControl(entry.change);
  }
}

function activationResourceLabel(
  bundleId: string | undefined,
  lookupId: string | undefined,
  configId: string | undefined,
): string | undefined {
  if (bundleId) return `Bundle · ${escapeControl(bundleId)}`;
  if (lookupId) return `Lookup provider · ${escapeControl(lookupId)}`;
  if (configId) return `Configuration · ${escapeControl(configId.slice(0, 16))}`;
  return undefined;
}

function activationSummaryText(open: boolean, resolvedByHand: boolean): string {
  if (open) {
    return "Check the gateway diagnostics for the failed activation. This alert resolves automatically once the gateway confirms activation.";
  }
  return resolvedByHand
    ? "Resolved manually."
    : "The gateway confirmed activation and Core resolved this alert automatically.";
}

function alertStateLabel(open: boolean, resolvedByHand: boolean, short = false): string {
  if (open) return "Open";
  if (resolvedByHand) return "Resolved";
  return short ? "Cleared" : "Cleared automatically";
}

function buildActivationFacts(
  stage: string | undefined,
  part: string | undefined,
  resourceLabel: string | undefined,
  version: string | undefined,
  edgeId: string | undefined,
  edges: EdgeView[] | undefined,
): FactRow[] {
  const rows: FactRow[] = [];
  if (stage) rows.push({ label: "Stage", value: escapeControl(stage) });
  if (part) rows.push({ label: "Part", value: escapeControl(part) });
  if (resourceLabel) rows.push({ label: "Resource", value: resourceLabel });
  if (version) rows.push({ label: "Version", value: escapeControl(version.slice(0, 16)) });
  if (edgeId) rows.push({ label: "Gateway", value: edgeName(edges, edgeId) });
  return rows;
}

function keyedHistoryItems(entries: readonly AlertDetail["history"][number][]) {
  const counts = new Map<string, number>();
  return entries.map((entry) => {
    const base = `${entry.at}-${entry.change}`;
    const seen = counts.get(base) ?? 0;
    counts.set(base, seen + 1);
    return { entry, key: seen === 0 ? base : `${base}#${seen}` };
  });
}

function AlertHistoryPanel({ detail, edges, go }: { detail: AlertDetail; edges: EdgeView[] | undefined; go: Go }) {
  const { alert, history, history_dropped } = detail;
  const edge = edges?.find((e) => e.id === alert.edge);
  const reversed = useMemo(() => keyedHistoryItems([...history].reverse()), [history]);
  const { items, pager } = useListPage(reversed, "events", 8);

  return (
    <Section
      title="History"
      action={
        <a className="text-link" {...go.link(...logsLinkArgs(edge, alert))}>
          View logs <ArrowUpRight size={14} />
        </a>
      }
    >
      <FactList
        rows={[
          { label: "First seen", value: timestamp(alert.first_seen) },
          { label: "Last seen", value: relativeTime(alert.last_seen) },
          ...(alert.resolved_at ? [{ label: "Resolved at", value: timestamp(alert.resolved_at) }] : []),
          { label: "Occurrences", value: fmt(alert.count) },
          { label: "Area", value: capitalise(alert.area) },
          { label: "Type", value: alert.type === "security" ? "Security" : "Operational" },
        ]}
      />
      {history_dropped > 0 && (
        <p>{fmt(history_dropped)} older history entries were omitted between the first and newest events.</p>
      )}
      <div className="check-history">
        <ol>
          {items.map(({ entry, key }) => (
            <li key={key} className="row">
              <span>{historyEntryLabel(entry)}</span>
              {relativeTime(entry.at)}
            </li>
          ))}
        </ol>
        {pager}
      </div>
    </Section>
  );
}

function ActivationFailureSection({
  alert,
  edges,
  go,
}: {
  alert: Alert;
  edges: EdgeView[] | undefined;
  go: Go;
}) {
  const d = parseActivationDetails(alert.details);
  const edgeId = alert.edge ?? d.edge;
  const edge = edges?.find((e) => e.id === edgeId);
  const open = alert.state === "open";
  const target = d.target;
  const bundleId = alert.bundle ?? target?.bundle;
  const lookupId = target?.verdict_set;
  const configId = target?.config;
  const version = target?.head ?? configId;
  const resourceLabel = activationResourceLabel(bundleId, lookupId, configId);
  const facts = buildActivationFacts(d.stage, d.part, resourceLabel, version, edgeId, edges);
  const edgeOnline = Boolean(edge?.status?.online && edgeId);

  return (
    <>
      <Section
        title="Activation failure"
        action={
          <a className="text-link" {...go.link(...logsLinkArgs(edge, alert))}>
            View logs <ArrowUpRight size={14} />
          </a>
        }
      >
        {d.reason && <p>{escapeControl(d.reason)}</p>}
        <FactList rows={facts} />
        <p>{activationSummaryText(open, alert.resolved_by_hand)}</p>
      </Section>
      <Section title="Affected resources">
        {edgeId && (
          <LinkRow
            go={go}
            page="unifi"
            id={edgeId}
            label={edgeName(edges, edgeId)}
            meta={edge?.status?.online ? "Gateway · Online" : "Gateway · Offline"}
            icon={<Router size={16} />}
          />
        )}
        {bundleId && (
          <LinkRow
            go={go}
            page="bundles"
            id={bundleId}
            label={escapeControl(bundleId)}
            meta="Bundle"
            icon={<Layers size={16} />}
          />
        )}
        {lookupId && (
          <LinkRow
            go={go}
            page="lookups"
            id={lookupId}
            label={escapeControl(lookupId)}
            meta="Lookup provider"
            icon={<Radar size={16} />}
          />
        )}
        <LinkRow
          go={go}
          page="diagnostics"
          id={edgeOnline ? edgeId : "core"}
          search={edgeOnline ? "" : (edgeId ?? "")}
          label={edgeOnline ? `Gateway logs · ${edgeName(edges, edgeId)}` : "Search Core logs"}
          meta="Diagnostics"
          icon={<ScrollText size={16} />}
        />
      </Section>
    </>
  );
}

interface StructuredAlertDetails {
  rule?: string;
  family?: string;
  network?: string;
  reason?: string;
  name?: string;
  target?: string;
  device?: string;
  observed?: number;
  window_s?: number;
  detected_at?: string;
  verified_at?: string;
  unprotected_from?: string;
  protected_at?: string;
  uninterrupted_protection?: boolean;
  provider?: string;
  steps?: string | string[];
}

function asAlertDetails(details: unknown): StructuredAlertDetails {
  if (!details || typeof details !== "object" || Array.isArray(details)) return {};
  return details;
}

function alertStepsList(steps: string | string[] | undefined): string[] {
  if (Array.isArray(steps)) return steps.filter((s) => s.trim().length > 0);
  if (typeof steps === "string" && steps.trim().length > 0) return [steps];
  return [];
}

function AlertStepsSection({ steps }: Readonly<{ steps?: string | string[] }>) {
  const list = alertStepsList(steps);
  if (list.length === 0) return null;
  return (
    <Section title="Recorded steps">
      <ol>
        {list.map((step, i) => (
          <li key={`${i}:${step}`}>{escapeControl(step)}</li>
        ))}
      </ol>
    </Section>
  );
}

function DnsRedirectAlertSection({ alert }: { alert: Alert }) {
  const d = asAlertDetails(alert.details);
  const open = alert.state === "open";
  const familyLabel = d.family === "ipv6" ? "IPv6" : "IPv4";
  const from = d.unprotected_from ?? d.detected_at;
  const until = d.protected_at ?? d.verified_at;
  const deltaMs = from && until ? Date.parse(until) - Date.parse(from) : Number.NaN;
  const durationS = Number.isFinite(deltaMs) && deltaMs >= 0 ? Math.round(deltaMs / 1000) : null;
  const exposure =
    alert.kind === "dns_redirect_exposure" ||
    alert.type === "security" ||
    d.uninterrupted_protection === false ||
    Boolean(d.unprotected_from);
  const rows: FactRow[] = [
    { label: "Family", value: familyLabel },
    ...(d.network ? [{ label: "Network", value: escapeControl(d.network) }] : []),
    ...(from ? [{ label: exposure ? "Protection lost" : "Detection time", value: timestamp(from) }] : []),
    ...(until ? [{ label: exposure ? "Protection restored" : "Verification time", value: timestamp(until) }] : []),
  ];
  return (
    <>
      <Section title="Action taken">
        {d.rule && <code className="rule">{escapeControl(d.rule)}</code>}
        {exposure ? (
          <>
            <p>
              {durationS === null
                ? `Picket restored the ${familyLabel} DNS redirect without verified uninterrupted gateway firewall protection.`
                : `Picket restored the ${familyLabel} DNS redirect after ${fmt(durationS)} seconds without verified uninterrupted gateway firewall protection.`}
            </p>
            <p>DNS requests could have reached the gateway unfiltered during this interval.</p>
            <FactList rows={rows} />
            {open && <p>Review UniFi traffic logs for this interval before resolving this alert.</p>}
          </>
        ) : (
          <>
            <p>
              Picket recreated the missing UniFi rule and verified the redirect. The gateway firewall blocked direct DNS
              requests throughout the repair.
            </p>
            <FactList rows={rows} />
          </>
        )}
      </Section>
      <AlertStepsSection steps={d.steps} />
    </>
  );
}

function SpecificLiveAlertDetails({
  alert,
  edges,
  go,
}: {
  alert: Alert;
  edges: EdgeView[] | undefined;
  go: Go;
}) {
  const d = asAlertDetails(alert.details);
  const open = alert.state === "open";
  switch (alert.kind) {
    case "edge_activation_failed":
      return <ActivationFailureSection alert={alert} edges={edges} go={go} />;
    case "dns_redirect_repaired":
    case "dns_redirect_exposure":
      return (
        <>
          <DnsRedirectAlertSection alert={alert} />
          <GenericAlertSummary alert={alert} edges={edges} go={go} omitSteps />
        </>
      );
    case "network_cleanup_failed":
      return (
        <>
          <Section title="Network cleanup">
            {d.reason && <p>{escapeControl(d.reason)}</p>}
            {open && <p>Verify the gateway’s UniFi write permissions. Picket will retry cleanup automatically.</p>}
          </Section>
          <AlertStepsSection steps={d.steps} />
          <GenericAlertSummary alert={alert} edges={edges} go={go} omitSteps />
        </>
      );
    case "edge_fw_ack_late":
      return (
        <>
          <Section title="Firewall delay">
            <p>
              {d.observed != null ? `${fmt(d.observed)} late confirmations` : "Late firewall confirmations"}
              {d.window_s ? ` in ${fmt(Math.round(d.window_s / 60))} minutes.` : "."} DNS answered before the firewall
              confirmed access.
            </p>
          </Section>
          <GenericAlertSummary alert={alert} edges={edges} go={go} omitSteps />
        </>
      );
    case "temporary_allow_refused": {
      const targetName = d.name ?? d.target;
      return (
        <>
          <Section title="Temporary allow refused">
            <p>
              {targetName ? <code>{escapeControl(targetName)}</code> : "Temporary access request"}
              {d.reason ? ` · ${escapeControl(d.reason)}` : ""}
            </p>
            {d.device && <p>Device: {escapeControl(d.device)}</p>}
          </Section>
          <GenericAlertSummary alert={alert} edges={edges} go={go} omitSteps />
        </>
      );
    }
    case "guard_missing":
      return (
        <>
          <Section title="Picket Guard">
            <p>Picket Guard installation was confirmed absent on this gateway.</p>
          </Section>
          <GenericAlertSummary alert={alert} edges={edges} go={go} omitSteps />
        </>
      );
    default:
      return <GenericAlertSummary alert={alert} edges={edges} go={go} />;
  }
}

function GenericAlertSummary({
  alert,
  edges,
  go,
  omitSteps = false,
}: {
  alert: Alert;
  edges: EdgeView[] | undefined;
  go: Go;
  omitSteps?: boolean;
}) {
  const edge = edges?.find((e) => e.id === alert.edge);
  const d = asAlertDetails(alert.details);
  const providerId = typeof d.provider === "string" ? d.provider : undefined;
  const isCrosscheckPaused = alert.kind === "crosscheck_paused";
  const rows: FactRow[] = [
    { label: "Kind", value: escapeControl(alert.kind) },
    { label: "Area", value: capitalise(alert.area) },
    { label: "Occurrences", value: fmt(alert.count) },
    { label: "First seen", value: timestamp(alert.first_seen) },
    { label: "Last seen", value: relativeTime(alert.last_seen) },
  ];
  if (alert.edge) rows.push({ label: "Gateway", value: edgeName(edges, alert.edge) });
  if (alert.bundle) rows.push({ label: "Bundle", value: escapeControl(alert.bundle) });
  if (alert.feed) rows.push({ label: "Feed", value: escapeControl(alert.feed) });

  return (
    <>
      <Section
        title="Alert summary"
        action={
          <a className="text-link" {...go.link(...logsLinkArgs(edge, alert))}>
            View logs <ArrowUpRight size={14} />
          </a>
        }
      >
        <FactList rows={rows} />
      </Section>
      {!omitSteps && <AlertStepsSection steps={d.steps} />}
      {(alert.edge || alert.bundle || providerId || isCrosscheckPaused) && (
        <Section title="Related items">
          {alert.edge && (
            <LinkRow
              go={go}
              page="unifi"
              id={alert.edge}
              label={edgeName(edges, alert.edge)}
              meta="Gateway"
              icon={<Router size={16} />}
            />
          )}
          {alert.bundle && (
            <LinkRow
              go={go}
              page="bundles"
              id={alert.bundle}
              label={escapeControl(alert.bundle)}
              meta="Bundle"
              icon={<Layers size={16} />}
            />
          )}
          {providerId && (
            <LinkRow
              go={go}
              page="lookups"
              id={providerId}
              label={escapeControl(providerId)}
              meta="Lookup provider"
              icon={<Radar size={16} />}
            />
          )}
          {isCrosscheckPaused && (
            <LinkRow
              go={go}
              page="settings"
              label="Independent DNS check settings"
              meta="Settings"
              icon={<ScrollText size={16} />}
            />
          )}
        </Section>
      )}
    </>
  );
}

function AlertStateAction({
  alert,
  busy,
  onAction,
}: {
  alert: Alert;
  busy: boolean;
  onAction: (kind: "resolve" | "reopen", id: number) => void;
}) {
  if (alert.state === "open") {
    return (
      <ActionHint hint="Mark this alert as resolved. It can return if the cause continues.">
        <button
          type="button"
          className="action secondary"
          disabled={busy}
          onClick={() => onAction("resolve", alert.id)}
        >
          <Check /> Resolve
        </button>
      </ActionHint>
    );
  }
  if (alert.resolved_by_hand) {
    return (
      <ActionHint hint="Move this alert back to the open list for further investigation.">
        <button
          type="button"
          className="action secondary"
          disabled={busy}
          onClick={() => onAction("reopen", alert.id)}
        >
          <RotateCcw /> Reopen
        </button>
      </ActionHint>
    );
  }
  return (
    <UnavailableAction reason="Only alerts resolved by hand can be reopened.">
      <RotateCcw /> Reopen
    </UnavailableAction>
  );
}

function AlertInspectorBody({
  validId,
  detail,
  isPending,
  isError,
  error,
  onRetry,
  edges,
  actionError,
  busy,
  onAction,
  tab,
  setTab,
  go,
}: {
  validId: boolean;
  detail: AlertDetail | undefined;
  isPending: boolean;
  isError: boolean;
  error: unknown;
  onRetry: () => void;
  edges: EdgeView[] | undefined;
  actionError: string;
  busy: boolean;
  onAction: (kind: "resolve" | "reopen" | "delete", id: number) => Promise<void>;
  tab: string;
  setTab: SelectTab;
  go: Go;
}) {
  if (!validId) {
    return (
      <div className="tab-body">
        <Note severity="warning" title="Invalid alert ID">
          <p>Alert IDs must be positive integers.</p>
        </Note>
      </div>
    );
  }
  if (isPending) {
    return (
      <div className="tab-body">
        <p>Loading alert details…</p>
      </div>
    );
  }
  if (!detail) {
    return (
      <div className="tab-body">
        <Note severity="critical" title="Could not load alert">
          <p>{errorMessage(error)}</p>
          <div className="live-banner-actions">
            <button type="button" className="action secondary" onClick={onRetry}>
              Retry
            </button>
          </div>
        </Note>
      </div>
    );
  }
  const a = detail.alert;
  const sev = asSeverity(a.severity);
  const open = a.state === "open";

  const overview = (
    <>
      {isError && (
        <Note
          severity="warning"
          title="Could not refresh alert"
          action={
            <button type="button" className="text-link" onClick={onRetry}>
              Retry
            </button>
          }
        >
          <p>{errorMessage(error)}</p>
        </Note>
      )}
      <Identity
        icon={
          <div className={"emblem " + alertColour({ severity: sev, state: a.state })}>
            <AlertIcon severity={sev} state={a.state} />
          </div>
        }
        title={escapeControl(a.title)}
      >
        <State tone={open ? "amber" : "green"}>{alertStateLabel(open, a.resolved_by_hand)}</State> · {a.severity} ·{" "}
        {relativeTime(a.last_seen)}
      </Identity>

      {actionError && (
        <div role="alert">
          <Note severity="warning" title="Action failed">
            <p>{actionError}</p>
          </Note>
        </div>
      )}

      <SpecificLiveAlertDetails alert={a} edges={edges} go={go} />

      <QuickActions>
        <AlertStateAction alert={a} busy={busy} onAction={(kind, id) => void onAction(kind, id)} />
      </QuickActions>

      <div className="delete-row">
        <Action
          danger
          label="Delete"
          title="Delete this alert?"
          submit="Delete alert"
          apply={() => onAction("delete", a.id)}
        >
          <p>{escapeControl(a.title)}</p>
          <p>Its history and evidence will be removed. The cause can still trigger another alert.</p>
        </Action>
      </div>
    </>
  );

  const historyPanel = <AlertHistoryPanel key="history" detail={detail} edges={edges} go={go} />;
  return (
    <Panels
      tab={tab}
      setTab={setTab}
      items={[
        { label: "Overview", content: overview },
        { label: "History", content: historyPanel },
      ]}
    />
  );
}

export function LiveAlertInspector({
  alertId,
  tab,
  setTab,
  go,
  dismiss,
}: {
  alertId: string;
  tab: string;
  setTab: SelectTab;
  go: Go;
  dismiss: () => void;
}) {
  const { notify } = useLiveSession();
  const edgesQuery = useEdges();
  const numericId = Number(alertId);
  const validId = Number.isSafeInteger(numericId) && numericId > 0;

  const detailQuery = useQuery({
    queryKey: qk.alert(numericId),
    queryFn: ({ signal }) =>
      unwrap(client.GET("/api/ui/v1/alerts/{id}", { params: { path: { id: numericId } }, signal })),
    enabled: validId,
  });

  const [actionError, setActionError] = useState("");

  const resolveMutation = useAlertMutation((id: number) =>
    request("POST", `/alerts/${id}/resolve`, { body: {} }),
  );
  const reopenMutation = useAlertMutation((id: number) =>
    request("POST", `/alerts/${id}/reopen`, { body: {} }),
  );
  const deleteMutation = useAlertMutation((id: number) =>
    request("DELETE", `/alerts/${id}`),
  );

  const busy = resolveMutation.isPending || reopenMutation.isPending || deleteMutation.isPending;

  async function runAction(kind: "resolve" | "reopen" | "delete", id: number) {
    setActionError("");
    try {
      if (kind === "resolve") {
        await resolveMutation.mutateAsync(id);
        notify("Alert resolved");
      } else if (kind === "reopen") {
        await reopenMutation.mutateAsync(id);
        notify("Alert reopened");
      } else {
        await deleteMutation.mutateAsync(id);
        go("alerts");
        notify("Alert deleted");
      }
    } catch (e) {
      const msg = mapWriteError(e).message;
      setActionError(msg);
      if (kind === "delete") throw new Error(msg, { cause: e });
    }
  }

  return (
    <>
      <div className="panel-head">
        <strong>Alert details</strong>
        <button type="button" className="icon" aria-label="Close details" onClick={dismiss}>
          <X />
        </button>
      </div>
      <div className="panel-body">
        <AlertInspectorBody
          validId={validId}
          detail={detailQuery.data}
          isPending={detailQuery.isPending}
          isError={detailQuery.isError}
          error={detailQuery.error}
          onRetry={() => void detailQuery.refetch()}
          edges={edgesQuery.data}
          actionError={actionError}
          busy={busy}
          onAction={runAction}
          tab={tab}
          setTab={setTab}
          go={go}
        />
      </div>
    </>
  );
}

function matchesAlertSearch(alert: Alert, needle: string): boolean {
  if (!needle) return true;
  return [String(alert.id), alert.title, alert.kind, alert.edge, alert.bundle, alert.feed, alert.area, alert.severity]
    .filter((v): v is string => typeof v === "string")
    .some((v) => v.toLowerCase().includes(needle));
}

function asAlertState(value: string | undefined): "all" | "open" | "resolved" {
  if (value === "open" || value === "resolved") return value;
  return "all";
}

function asAlertSeverityFilter(value: string | undefined): "all" | AlertSeverity {
  if (value === "critical" || value === "warning" || value === "info") return value;
  return "all";
}

function asAlertAreaFilter(value: string | undefined): "all" | "health" | "lists" | "traffic" {
  if (value === "health" || value === "lists" || value === "traffic") return value;
  return "all";
}

function AlertsFilterBar({
  stateFilter,
  severityFilter,
  areaFilter,
  search,
  onStateChange,
  onSeverityChange,
  onAreaChange,
  onSearchChange,
}: {
  stateFilter: "all" | "open" | "resolved";
  severityFilter: "all" | AlertSeverity;
  areaFilter: "all" | "health" | "lists" | "traffic";
  search: string;
  onStateChange: (v: "all" | "open" | "resolved") => void;
  onSeverityChange: (v: "all" | AlertSeverity) => void;
  onAreaChange: (v: "all" | "health" | "lists" | "traffic") => void;
  onSearchChange: (v: string) => void;
}) {
  return (
    <div className="log-tools">
      <Choice
        label="Alert state"
        value={stateFilter}
        options={[
          { value: "all", label: "All states" },
          { value: "open", label: "Open" },
          { value: "resolved", label: "Resolved" },
        ]}
        onChange={(v) => onStateChange(v as "all" | "open" | "resolved")}
      />
      <Choice
        label="Alert severity"
        value={severityFilter}
        options={[
          { value: "all", label: "All severities" },
          { value: "critical", label: "Critical" },
          { value: "warning", label: "Warning" },
          { value: "info", label: "Info" },
        ]}
        onChange={(v) => onSeverityChange(v as "all" | AlertSeverity)}
      />
      <Choice
        label="Alert area"
        value={areaFilter}
        options={[
          { value: "all", label: "All areas" },
          { value: "health", label: "Health" },
          { value: "lists", label: "Lists" },
          { value: "traffic", label: "Traffic" },
        ]}
        onChange={(v) => onAreaChange(v as "all" | "health" | "lists" | "traffic")}
      />
      <ListSearch label="Filter loaded alerts" value={search} onChange={(e) => onSearchChange(e.target.value)} />
    </div>
  );
}

export function LiveAlertsPage({
  selectedId,
  rowLink,
  selectRow,
  search,
  filters,
  onRouteChange,
}: Readonly<{
  selectedId?: string;
  rowLink: (id: string) => LinkProps;
  selectRow: (id: string) => void;
  search: string;
  filters?: LiveFilters;
  onRouteChange: (patch: { search?: string; filters?: LiveFilters }) => void;
}>) {
  const stateFilter = asAlertState(filters?.state);
  const severityFilter = asAlertSeverityFilter(filters?.severity);
  const areaFilter = asAlertAreaFilter(filters?.area);

  function setFilterKey(key: "state" | "severity" | "area", value: string) {
    const next: LiveFilters = { ...filters };
    if (value === "all") Reflect.deleteProperty(next, key);
    else next[key] = value;
    onRouteChange({ filters: Object.keys(next).length > 0 ? next : undefined });
  }

  const filter = useMemo<AlertFilter>(
    () => ({
      ...(stateFilter !== "all" ? { state: stateFilter } : {}),
      ...(severityFilter !== "all" ? { severity: severityFilter } : {}),
      ...(areaFilter !== "all" ? { area: areaFilter } : {}),
    }),
    [stateFilter, severityFilter, areaFilter],
  );

  const alertsQuery = useAlerts(filter);
  const edgesQuery = useEdges();

  const allItems = useMemo(() => alertsQuery.data?.pages.flatMap((p) => p.items) ?? [], [alertsQuery.data]);
  const needle = search.trim().toLowerCase();
  const visible = useMemo(() => allItems.filter((a) => matchesAlertSearch(a, needle)), [allItems, needle]);

  const emptyMessage = allItems.length > 0 ? "No matching alerts in loaded pages." : "No alerts.";
  const pagerSuffix = alertsQuery.hasNextPage ? " (more available)" : "";
  const alertNoun = visible.length === 1 ? "alert" : "alerts";

  return (
    <>
      <AlertsFilterBar
        stateFilter={stateFilter}
        severityFilter={severityFilter}
        areaFilter={areaFilter}
        search={search}
        onStateChange={(v) => setFilterKey("state", v)}
        onSeverityChange={(v) => setFilterKey("severity", v)}
        onAreaChange={(v) => setFilterKey("area", v)}
        onSearchChange={(next) => onRouteChange({ search: next })}
      />

      {alertsQuery.error && (
        <div className="log-gap" role="alert">
          <Note severity="critical" title="Could not load alerts">
            <p>{errorMessage(alertsQuery.error)}</p>
            <div className="live-banner-actions">
              <button type="button" className="action secondary" onClick={() => void alertsQuery.refetch()}>
                Retry
              </button>
            </div>
          </Note>
        </div>
      )}

      <div className="grid-scroll">
        <table aria-label="Alerts" className="grid alerts">
          <thead>
            <tr>
              <th>Alert</th>
              <th>State</th>
              <th>Gateway</th>
              <th>Last seen</th>
            </tr>
          </thead>
          <tbody>
            {visible.map((a) => {
              const sev = asSeverity(a.severity);
              const id = String(a.id);
              return (
                <tr
                  key={a.id}
                  aria-selected={selectedId === id || undefined}
                  onClick={(e) => {
                    if (shouldSelectLiveRow(e)) selectRow(id);
                  }}
                >
                  <td>
                    <a className="row-link" {...rowLink(id)}>
                      <AlertIcon severity={sev} state={a.state} size={16} />
                      <span>{escapeControl(a.title)}</span>
                    </a>
                  </td>
                  <td>
                    <State tone={a.state === "open" ? "amber" : "green"}>
                      {alertStateLabel(a.state === "open", a.resolved_by_hand, true)}
                    </State>
                  </td>
                  <td>{edgeName(edgesQuery.data, a.edge)}</td>
                  <td>{relativeTime(a.last_seen, undefined, { inline: true })}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
        {!alertsQuery.isPending && !alertsQuery.error && visible.length === 0 && (
          <p className="log-empty">{emptyMessage}</p>
        )}
        {alertsQuery.isPending && <p className="log-empty">Loading alerts…</p>}
      </div>

      <footer className="live-pager">
        <output>
          Showing {fmt(visible.length)} {alertNoun}
          {pagerSuffix}
        </output>
        {alertsQuery.hasNextPage && (
          <button
            type="button"
            className="action secondary"
            disabled={alertsQuery.isFetching}
            onClick={() => void alertsQuery.fetchNextPage()}
          >
            {alertsQuery.isFetching ? "Loading…" : "Load more"}
          </button>
        )}
      </footer>
    </>
  );
}
