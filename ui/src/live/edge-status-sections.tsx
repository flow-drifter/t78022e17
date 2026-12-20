import { useRef, useState } from "react";
import { AlertTriangle, ArrowUpRight, Layers, Radar, RefreshCw } from "lucide-react";
import { useFlushEdgeCache } from "@/api/queries/edges";
import type { ActivationFailure, Alert, EdgeStatusView } from "@/api/types";
import {
  conditionsOf,
  conditionTone,
  conditionWords,
  diagLogWords,
  eventWords,
  pendingRequest,
} from "@/features/edges/facts";
import {
  collectUnlinkedEdgeAlerts,
  extractHeartbeatOperationalStats,
  findMatchingConditionAlert,
  formatBytesCompact,
  latestRequestOfKind,
  summarizeEdgeRollout,
  summarizeReleaseGuidance,
  type ActiveBundleSummary,
  type EdgeRolloutSummary,
  type HeartbeatOperationalStats,
  type ReleaseGuidance,
  type RolloutExceptionItem,
} from "@/features/edges/rollout";
import { REQUEST_RETIRED, alertKindLabel, label } from "@/lib/terms";
import { escapeControl } from "@/lib/text";
import { Action, FactList, LinkRow, Note, QuickActions, Section, State, type FactRow } from "../../console/primitives";
import { fmt, type Go } from "../../console/routes";
import { relativeTime, timestamp } from "../../console/time";
import { useLiveSession } from "./provider";
import { mapWriteError } from "./write-feedback";

function rolloutItemTone(state: RolloutExceptionItem["state"], mixed: boolean): string {
  if (state === "failed") return "red";
  if (state === "applied" && !mixed) return "green";
  if (state === "unconfirmed") return "gray";
  return "amber";
}

function formatOfferedValue(guidance: ReleaseGuidance): string {
  if (guidance.unsupportedRelease) return "Withdrawn (gateway release unsupported)";
  if (!guidance.release.offered) return "None offered";
  const offered = escapeControl(guidance.release.offered);
  return guidance.nextText ? `${offered} (${guidance.nextText})` : offered;
}

function formatActivationValue(rollout: EdgeRolloutSummary): string {
  if (!rollout.hasReported && !rollout.activationLabel) return "Waiting for first report";
  if (!rollout.activationLabel) return "—";
  const parts = [rollout.activationLabel];
  if (rollout.activationSteps) {
    parts.push(`step ${fmt(rollout.activationSteps.done)}/${fmt(rollout.activationSteps.total)}`);
  }
  if (rollout.activationState === "applied" && rollout.notLoaded.length > 0) {
    parts.push(`${fmt(rollout.notLoaded.length)} part${rollout.notLoaded.length === 1 ? "" : "s"} not loaded`);
  }
  return parts.join(" · ");
}

function formatRunningRelease(guidance: ReleaseGuidance, hasReported: boolean): string {
  if (guidance.release.running) return escapeControl(guidance.release.running);
  return hasReported ? "—" : "Not reported yet";
}

function buildStatusRows(
  edgeId: string,
  guidance: ReleaseGuidance,
  rollout: EdgeRolloutSummary,
): FactRow[] {
  const runningValue = formatRunningRelease(guidance, rollout.hasReported);
  const servedValue = rollout.servedConfig
    ? `${escapeControl(rollout.servedConfig)}${rollout.servedRevision != null ? ` (rev ${fmt(rollout.servedRevision)})` : ""}`
    : "—";
  let activeValue = "—";
  if (rollout.activeConfig) {
    activeValue = rollout.configMismatch
      ? `${escapeControl(rollout.activeConfig)} (behind served)`
      : escapeControl(rollout.activeConfig);
  } else if (!rollout.hasReported) {
    activeValue = "Not reported yet";
  }

  const rows: FactRow[] = [
    { label: "Gateway ID", value: escapeControl(edgeId) },
    { label: "Running release", value: runningValue },
    { label: "Offered release", value: formatOfferedValue(guidance) },
    { label: "Core serves config", value: <code>{servedValue}</code> },
    { label: "Gateway active config", value: rollout.activeConfig ? <code>{activeValue}</code> : activeValue },
    { label: "Activation", value: formatActivationValue(rollout) },
  ];
  if (guidance.installRequest?.state === "applied") {
    const ver = guidance.installRequest.version ? ` ${escapeControl(guidance.installRequest.version)}` : "";
    rows.push({
      label: "Last update request",
      value: (
        <>
          Applied{ver} ({relativeTime(guidance.installRequest.requested_at)})
        </>
      ),
    });
  }
  if (guidance.lastUpdate?.outcome === "ok") {
    const ver = guidance.lastUpdate.version ? escapeControl(guidance.lastUpdate.version) : "release";
    rows.push({
      label: "Last software update",
      value: (
        <>
          Installed {ver}
          {guidance.lastUpdate.at ? <> ({relativeTime(guidance.lastUpdate.at)})</> : null}
        </>
      ),
    });
  }
  return rows;
}

function ReleaseNotes({
  guidance,
  online,
}: Readonly<{
  guidance: ReleaseGuidance;
  online: boolean;
}>) {
  const req = guidance.installRequest;
  const failedUpdate = guidance.lastUpdate?.outcome === "failed" ? guidance.lastUpdate : null;
  return (
    <>
      {guidance.guidanceTitle && guidance.guidanceDetail && (
        <Note
          severity={guidance.unsupportedRelease || guidance.release.next === "downgrade" ? "warning" : undefined}
          title={guidance.guidanceTitle}
        >
          <p>{guidance.guidanceDetail}</p>
        </Note>
      )}
      {req && (req.pending || req.state === "pending") && (
        <Note title="Gateway update request pending">
          <p>
            Update{req.version ? ` to ${escapeControl(req.version)}` : ""} requested {relativeTime(req.requested_at)}.
            {online
              ? " Waiting for the gateway to acknowledge and stage the release."
              : " The gateway is offline and will check the request when it reconnects."}
          </p>
        </Note>
      )}
      {req && req.state === "retired" && (
        <Note severity="warning" title="Gateway update request retired">
          <p>
            The update request{req.version ? ` for ${escapeControl(req.version)}` : ""} stopped applying
            {req.retired_at ? <> ({relativeTime(req.retired_at)})</> : null}.
            {guidance.retiredInstallReason ? ` ${guidance.retiredInstallReason}.` : ""}
          </p>
        </Note>
      )}
      {failedUpdate && (
        <Note severity="warning" title="Last software update failed">
          <p>
            Version {escapeControl(failedUpdate.version || "unknown")} failed
            {failedUpdate.stage ? ` at stage “${escapeControl(failedUpdate.stage)}”` : ""}
            {failedUpdate.at ? <> ({timestamp(failedUpdate.at)})</> : null}. The gateway kept its previous release.
          </p>
        </Note>
      )}
    </>
  );
}

function ActiveBundleRowValue(item: ActiveBundleSummary): string {
  const extras: string[] = [];
  if (item.previous) extras.push(`previous kept: ${escapeControl(item.previous)}`);
  if (item.transition.length > 0) extras.push(`transition: ${item.transition.map(escapeControl).join(", ")}`);
  return extras.length > 0 ? `${escapeControl(item.active)} · ${extras.join(" · ")}` : escapeControl(item.active);
}

function RolloutExceptionList({ items }: Readonly<{ items: readonly RolloutExceptionItem[] }>) {
  if (items.length === 0) return null;
  return (
    <div className="status-queues">
      {items.map((item) => {
        const versionLine = item.applied
          ? `published ${item.published} · active ${item.applied}`
          : `published ${item.published} · not active`;
        return (
          <div className="live-card" key={`${item.kind}:${item.target}`}>
            <div className="row">
              <strong>{escapeControl(item.label)}</strong>
              <State tone={rolloutItemTone(item.state, item.mixed)}>
                {item.mixed ? `${item.state} (mixed)` : item.state}
              </State>
            </div>
            <p>
              <code>{escapeControl(versionLine)}</code>
              {item.pendingSince ? <> · waiting since {relativeTime(item.pendingSince)}</> : null}
            </p>
            {item.reasonLabel && (
              <p>
                {escapeControl(item.reasonLabel)}
                {item.reasonHelp ? ` — ${escapeControl(item.reasonHelp)}` : ""}
              </p>
            )}
            {item.detail && <p>{escapeControl(item.detail)}</p>}
          </div>
        );
      })}
    </div>
  );
}

function EdgeActivationFailureNote({ failure, go }: Readonly<{ failure: ActivationFailure; go: Go }>) {
  const rows: FactRow[] = [];
  if (failure.component) rows.push({ label: "Component", value: escapeControl(failure.component) });
  if (failure.id) rows.push({ label: "Resource", value: escapeControl(failure.id) });
  if (failure.stage) rows.push({ label: "Stage", value: escapeControl(failure.stage) });
  if (failure.part) rows.push({ label: "Part", value: escapeControl(failure.part) });
  if (failure.head) rows.push({ label: "Version", value: escapeControl(failure.head.slice(0, 16)) });
  if (failure.attempts != null) rows.push({ label: "Attempts", value: fmt(failure.attempts) });
  if (failure.retry_at) rows.push({ label: "Next retry", value: timestamp(failure.retry_at) });

  return (
    <Section title="Activation failure">
      {failure.reason && <p>{escapeControl(failure.reason)}</p>}
      <FactList rows={rows} />
      {failure.component === "bundle" && failure.id && (
        <LinkRow
          go={go}
          page="bundles"
          id={failure.id}
          label={escapeControl(failure.id)}
          meta="Bundle"
          icon={<Layers size={16} />}
        />
      )}
      {failure.component === "verdict_set" && failure.id && (
        <LinkRow
          go={go}
          page="lookups"
          id={failure.id}
          label={escapeControl(failure.id)}
          meta="Lookup provider"
          icon={<Radar size={16} />}
        />
      )}
    </Section>
  );
}

function RolloutAlertsAndExceptions({
  rollout,
  go,
}: Readonly<{
  rollout: EdgeRolloutSummary;
  go: Go;
}>) {
  return (
    <>
      {rollout.configHeld && (
        <Note severity="warning" title={`Newer configuration held back · ${rollout.configHeld.reasonLabel}`}>
          <p>{escapeControl(rollout.configHeld.message)}</p>
          <p>
            {rollout.servedConfig
              ? `Core continues serving configuration ${escapeControl(rollout.servedConfig)}`
              : "No earlier configuration is served yet"}
            {rollout.activeConfig ? `; gateway active version is ${escapeControl(rollout.activeConfig)}.` : "."}
          </p>
        </Note>
      )}
      {rollout.revertingDetail && (
        <Note severity="warning" title="Reverting failed activation">
          <p>
            Reverting {escapeControl(rollout.revertingDetail.subject)} back to its previous working state while
            filtering continues.
            {rollout.revertingDetail.reason ? ` Cause: ${escapeControl(rollout.revertingDetail.reason)}.` : ""}
          </p>
        </Note>
      )}
      {rollout.recoveryUnavailable && (
        <Note
          severity="critical"
          title="Recovery unavailable"
          action={
            rollout.recoveryUnavailable.alertId != null ? (
              <a className="text-link" {...go.link("alerts", String(rollout.recoveryUnavailable.alertId))}>
                Open alert <ArrowUpRight size={14} />
              </a>
            ) : undefined
          }
        >
          <p>
            The gateway could not restore its previous rules after a failed activation
            {rollout.recoveryUnavailable.target ? ` (${escapeControl(rollout.recoveryUnavailable.target)})` : ""}.
            {rollout.recoveryUnavailable.reason ? ` Reason: ${escapeControl(rollout.recoveryUnavailable.reason)}.` : ""}
            {rollout.recoveryUnavailable.tries != null
              ? ` Recorded attempts: ${fmt(rollout.recoveryUnavailable.tries)}.`
              : ""}
          </p>
        </Note>
      )}
      {rollout.notLoaded.length > 0 && (
        <Note severity="warning" title="Parts not loaded on gateway">
          <p>
            {rollout.activationState === "applied"
              ? "The gateway reports the configuration applied, but these on-disk parts are not loaded:"
              : "These parts named by the running configuration are not loaded:"}
          </p>
          <ul>
            {rollout.notLoaded.map((entry) => (
              <li key={`${entry.component}:${entry.id}`}>{escapeControl(entry.label)}</li>
            ))}
          </ul>
        </Note>
      )}
      {rollout.dependencyGaps.length > 0 && (
        <Note severity="warning" title="Missing or unavailable dependencies">
          <ul>
            {rollout.dependencyGaps.map((gap) => (
              <li key={gap.kind}>
                <strong>{escapeControl(gap.label)}</strong>
                {gap.items.length > 0 ? `: ${gap.items.map(escapeControl).join(", ")}` : ""} — {escapeControl(gap.detail)}
              </li>
            ))}
          </ul>
        </Note>
      )}
      <RolloutExceptionList items={rollout.exceptions} />
    </>
  );
}

function rolloutHeaderSummary(
  rollout: EdgeRolloutSummary,
  hasReported: boolean,
  online: boolean,
): { summaryText: string; badgeTone: string; badgeLabel: string } {
  if (rollout.isHealthy) {
    return {
      summaryText: "All published configuration, bundles, verdict sets, and secrets are active on this gateway.",
      badgeTone: "green",
      badgeLabel: "Up to date",
    };
  }
  if (!hasReported) {
    return {
      summaryText: "Waiting for this gateway’s first report before confirming active versions.",
      badgeTone: "gray",
      badgeLabel: "Awaiting report",
    };
  }
  if (rollout.recoveryUnavailable || rollout.rolloutState === "failed" || rollout.activationState === "blocked") {
    return {
      summaryText: "Configuration or rollout requires attention; inspect the exceptions below.",
      badgeTone: "red",
      badgeLabel: rollout.activationState === "blocked" ? "Blocked" : "Failed",
    };
  }
  if (!online) {
    return {
      summaryText: "Gateway is offline; showing the last reported configuration and rollout versions.",
      badgeTone: "gray",
      badgeLabel: "Unconfirmed (offline)",
    };
  }
  return {
    summaryText: "Configuration or rollout requires attention; inspect the exceptions below.",
    badgeTone: "amber",
    badgeLabel: "Attention",
  };
}

export function EdgeStatusAndRolloutSections({
  edgeId,
  online,
  hasReported,
  status,
  openAlerts,
  go,
}: Readonly<{
  edgeId: string;
  online: boolean;
  hasReported: boolean;
  status: EdgeStatusView;
  openAlerts: readonly Alert[] | undefined;
  go: Go;
}>) {
  const guidance = summarizeReleaseGuidance(status, edgeId);
  const rollout = summarizeEdgeRollout(status, hasReported, openAlerts);
  const statusRows = buildStatusRows(edgeId, guidance, rollout);
  const { summaryText: rolloutSummaryText, badgeTone: rolloutBadgeTone, badgeLabel: rolloutBadgeLabel } =
    rolloutHeaderSummary(rollout, hasReported, online);

  const showRolloutDetails = rollout.activeBundles.length > 0 || rollout.allItems.length > 0;

  return (
    <>
      <Section
        title="Status"
        action={
          <a className="text-link" {...go.link("diagnostics", online ? edgeId : "core", online ? "" : edgeId)}>
            View logs <ArrowUpRight size={14} />
          </a>
        }
      >
        <FactList rows={statusRows} />
        <ReleaseNotes guidance={guidance} online={online} />
      </Section>

      {status.activation?.failure && <EdgeActivationFailureNote failure={status.activation.failure} go={go} />}

      <Section title="Configuration & rollout" action={<State tone={rolloutBadgeTone}>{rolloutBadgeLabel}</State>}>
        <p>{rolloutSummaryText}</p>
        <RolloutAlertsAndExceptions rollout={rollout} go={go} />
        {showRolloutDetails && (
          <details open={rollout.activeBundles.some((b) => b.mixed || b.previous !== null)}>
            <summary>Rollout details &amp; active bundle versions</summary>
            {rollout.activeBundles.length > 0 && (
              <>
                <h4>Active bundle versions on gateway</h4>
                <FactList
                  rows={rollout.activeBundles.map((b) => ({
                    label: escapeControl(b.bundle),
                    value: <code>{ActiveBundleRowValue(b)}</code>,
                  }))}
                />
              </>
            )}
            {rollout.allItems.length > 0 && (
              <>
                <h4>Published vs active items</h4>
                <FactList
                  rows={rollout.allItems.map((item) => ({
                    label: escapeControl(item.label),
                    value: (
                      <>
                        <State tone={rolloutItemTone(item.state, item.mixed)}>
                          {item.mixed ? `${item.state} (mixed)` : item.state}
                        </State>{" "}
                        <code>
                          {escapeControl(
                            item.applied ? `${item.published} (active ${item.applied})` : `${item.published} (not active)`,
                          )}
                        </code>
                      </>
                    ),
                  }))}
                />
              </>
            )}
          </details>
        )}
      </Section>
    </>
  );
}

const EVENTS_PAGE_SIZE = 10;

function diagLogBadgeTone(tone: "ok" | "neutral" | "attention"): string {
  if (tone === "ok") return "green";
  if (tone === "attention") return "amber";
  return "gray";
}

function alertSeverityMeta(severity: string): string {
  if (severity === "critical") return "Critical alert";
  if (severity === "info") return "Info alert";
  return "Warning alert";
}

function formatAlertDelay(seconds: number): string {
  if (seconds % 60 === 0 && seconds >= 60) {
    const mins = seconds / 60;
    return `${fmt(mins)} ${mins === 1 ? "minute" : "minutes"} (${fmt(seconds)} s)`;
  }
  return `${fmt(seconds)} s`;
}

function buildCacheRows(cache: NonNullable<HeartbeatOperationalStats["cache"]>): FactRow[] {
  const rate = cache.hitRatePercent === null ? "" : ` (${cache.hitRatePercent}% hit rate)`;
  const rows: FactRow[] = [
    { label: "DNS cache hits / misses", value: `${fmt(cache.hits)} / ${fmt(cache.misses)}${rate}` },
  ];
  if (cache.staleServed > 0) {
    rows.push({ label: "Expired answers served", value: fmt(cache.staleServed) });
  }
  return rows;
}

function buildFirewallRows(fw: NonNullable<HeartbeatOperationalStats["firewall"]>): FactRow[] {
  const rows: FactRow[] = fw.sets.map((s) => ({
    label: `Firewall set · ${escapeControl(s.name)}`,
    value: `${fmt(s.entries)} / ${fmt(s.max)}${s.fillPercent === null ? "" : ` (${s.fillPercent}%)`}`,
  }));
  if (fw.rejects > 0 || fw.monRejects > 0 || fw.sets.length > 0) {
    rows.push({
      label: "Firewall rejections",
      value: `${fmt(fw.rejects)} enforced · ${fmt(fw.monRejects)} monitored`,
    });
  }
  if (fw.ackLate > 0) {
    rows.push({ label: "Late firewall confirmations", value: fmt(fw.ackLate) });
  }
  for (const sf of fw.servfails) {
    rows.push({
      label: `Firewall SERVFAIL · ${escapeControl(sf.label)}`,
      value: fmt(sf.count),
    });
  }
  return rows;
}

function buildSpoolRows(spool: NonNullable<HeartbeatOperationalStats["spool"]>): FactRow[] {
  const rows: FactRow[] = [
    { label: "Log spool backlog", value: formatBytesCompact(spool.bytes) },
  ];
  if (spool.oldestTs) {
    rows.push({
      label: "Oldest spooled record",
      value: (
        <>
          {timestamp(spool.oldestTs)} ({relativeTime(spool.oldestTs)})
        </>
      ),
    });
  }
  if (spool.dropped.length > 0) {
    rows.push({
      label: "Dropped log records",
      value: spool.dropped.map((d) => `${escapeControl(d.reason)}: ${fmt(d.count)}`).join(" · "),
    });
  }
  return rows;
}

/**
 * Displays live gateway open conditions with Core's critical/warning severity classification
 * separately from recorded Core open alerts (#1227, #1328 check #2).
 */
export function EdgeConditionsAndAlertsSection({
  edgeId,
  status,
  openAlerts,
  go,
}: Readonly<{
  edgeId: string;
  status: EdgeStatusView;
  openAlerts: readonly Alert[] | undefined;
  go: Go;
}>) {
  const conditions = conditionsOf(status.conditions);
  const unlinkedAlerts = collectUnlinkedEdgeAlerts(edgeId, conditions, openAlerts);
  if (conditions.length === 0 && unlinkedAlerts.length === 0) return null;

  return (
    <>
      {conditions.length > 0 && (
        <Section title="Open conditions">
          {conditions.map((c) => {
            const words = conditionWords(c);
            const isCritical = conditionTone(c.kind) === "critical";
            const matchedAlert = findMatchingConditionAlert(edgeId, c, openAlerts);
            return (
              <Note
                key={`${c.kind}:${c.key ?? ""}`}
                severity={isCritical ? "critical" : "warning"}
                title={
                  <>
                    <State tone={isCritical ? "red" : "amber"}>{isCritical ? "Critical" : "Warning"}</State>{" "}
                    {escapeControl(words.title)}
                  </>
                }
                action={
                  matchedAlert ? (
                    <a className="text-link" {...go.link("alerts", String(matchedAlert.id))}>
                      Open alert #{matchedAlert.id} <ArrowUpRight size={14} />
                    </a>
                  ) : undefined
                }
              >
                <p>{escapeControl(words.effect)}</p>
                {c.since && (
                  <p>
                    <small>
                      Reported open since {timestamp(c.since)} ({relativeTime(c.since)}).
                    </small>
                  </p>
                )}
              </Note>
            );
          })}
        </Section>
      )}

      {unlinkedAlerts.length > 0 && (
        <Section title={`Recorded open alerts (${fmt(unlinkedAlerts.length)})`}>
          <p>Recorded by Core as alert evidence, separate from the gateway’s current heartbeat conditions.</p>
          {unlinkedAlerts.map((alert) => (
            <LinkRow
              key={alert.id}
              go={go}
              page="alerts"
              id={String(alert.id)}
              label={escapeControl(alert.title || alertKindLabel(alert.kind))}
              meta={alertSeverityMeta(alert.severity)}
              icon={<AlertTriangle size={16} />}
            />
          ))}
        </Section>
      )}
    </>
  );
}

/**
 * Shows offline/alert timing, diagnostic log storage status, heartbeat operational stats
 * (cache, firewall capacity/rejections, log spool backlog), and paginated recent events (#1227).
 */
export function EdgeOperationalDetailsSection({
  online,
  hasReported,
  status,
}: Readonly<{
  online: boolean;
  hasReported: boolean;
  status: EdgeStatusView;
}>) {
  const [visibleEventCount, setVisibleEventCount] = useState(EVENTS_PAGE_SIZE);
  const diagLog = diagLogWords(status.diag_log);
  const stats = extractHeartbeatOperationalStats(status.heartbeat);
  const events = Array.isArray(status.events) ? status.events : [];
  const alertAfterS = typeof status.alert_after_s === "number" && status.alert_after_s > 0 ? status.alert_after_s : null;

  const timingRows: FactRow[] = [];
  if (!online && (status.offline_since || status.last_seen)) {
    const offlineAt = status.offline_since || status.last_seen;
    if (offlineAt) {
      timingRows.push({
        label: "Offline since",
        value: (
          <>
            {timestamp(offlineAt)} ({relativeTime(offlineAt)})
          </>
        ),
      });
    }
  }
  if (alertAfterS !== null) {
    timingRows.push({ label: "Offline alert threshold", value: formatAlertDelay(alertAfterS) });
  }
  if (diagLog) {
    timingRows.push({
      label: "Diagnostic log storage",
      value: <State tone={diagLogBadgeTone(diagLog.tone)}>{diagLog.text}</State>,
    });
  }

  const operationalRows: FactRow[] = [
    ...timingRows,
    ...(stats?.cache ? buildCacheRows(stats.cache) : []),
    ...(stats?.firewall ? buildFirewallRows(stats.firewall) : []),
    ...(stats?.spool ? buildSpoolRows(stats.spool) : []),
  ];

  const hasDetails = operationalRows.length > 0 || events.length > 0;
  if (!hasDetails && !hasReported) return null;

  const autoOpenDetails = Boolean(!online || diagLog?.tone === "attention" || stats?.hasAttention);
  const shownEvents = events.slice(0, visibleEventCount);
  const remainingEvents = events.length - shownEvents.length;

  return (
    <Section title="Operational details">
      {diagLog?.tone === "attention" && (
        <Note severity="warning" title="Diagnostic log storage fallback">
          <p>{diagLog.text}</p>
        </Note>
      )}
      {operationalRows.length > 0 ? (
        <details open={autoOpenDetails}>
          <summary>Timing, diagnostic storage, cache, firewall &amp; spool</summary>
          <FactList rows={operationalRows} />
        </details>
      ) : (
        <p>No operational counters reported in the latest heartbeat.</p>
      )}
      {events.length > 0 && (
        <details>
          <summary>Recent gateway events ({fmt(events.length)})</summary>
          <div className="status-queues">
            {shownEvents.map((ev, idx) => {
              const words = eventWords(ev.kind, ev.detail);
              return (
                <div className="status-queue-row" key={`${ev.at}:${ev.kind}:${idx}`}>
                  <div>
                    <strong>{escapeControl(words.title)}</strong>
                    {words.text && (
                      <div>
                        <small>{escapeControl(words.text)}</small>
                      </div>
                    )}
                  </div>
                  <small>{relativeTime(ev.at)}</small>
                </div>
              );
            })}
          </div>
          {remainingEvents > 0 && (
            <div className="live-banner-actions">
              <button
                type="button"
                className="action secondary"
                onClick={() => setVisibleEventCount((n) => n + EVENTS_PAGE_SIZE)}
              >
                Show more events ({fmt(remainingEvents)} remaining)
              </button>
            </div>
          )}
        </details>
      )}
    </Section>
  );
}

/**
 * Confirmed DNS answer cache flush action with `status.requests` lifecycle tracking
 * (pending across reload/offline, acknowledged, retired, failure & retry, and duplicate-request prevention) (#1228).
 */
export function EdgeDnsFlushControls({
  edgeId,
  displayName,
  online,
  status,
}: Readonly<{
  edgeId: string;
  displayName: string;
  online: boolean;
  status: EdgeStatusView;
}>) {
  const { notify } = useLiveSession();
  const flushCache = useFlushEdgeCache();
  const flushingRef = useRef(false);

  const pendingFlush = pendingRequest(status, "flush_dns");
  const latestFlush = latestRequestOfKind(status.requests, "flush_dns");
  const isPending = Boolean(pendingFlush || latestFlush?.state === "pending");
  const gatewayTarget = displayName !== escapeControl(edgeId) ? `${displayName} (${escapeControl(edgeId)})` : displayName;

  async function submitFlush() {
    if (flushingRef.current || isPending) return;
    flushingRef.current = true;
    try {
      await flushCache.mutateAsync(edgeId);
      notify(`DNS cache flush requested for ${displayName}`);
    } catch (e: unknown) {
      throw new Error(mapWriteError(e).message, { cause: e });
    } finally {
      flushingRef.current = false;
    }
  }

  const retiredReason =
    latestFlush?.state === "retired" && latestFlush.retired_reason
      ? label(REQUEST_RETIRED, latestFlush.retired_reason)
      : null;

  return (
    <>
      {latestFlush && (isPending || latestFlush.state === "applied" || latestFlush.state === "retired") && (
        <Section title="DNS answer cache">
          {isPending && (
            <Note title="DNS cache flush pending">
              <p>
                Flush requested {relativeTime(latestFlush.requested_at)} ({timestamp(latestFlush.requested_at)}).
                {online
                  ? ` Waiting for ${displayName} to acknowledge clearing its DNS answer cache.`
                  : ` ${displayName} is offline; Core keeps this flush queued until the gateway reconnects and acknowledges it.`}
              </p>
            </Note>
          )}
          {!isPending && latestFlush.state === "applied" && (
            <FactList
              rows={[
                {
                  label: "Last cache flush",
                  value: (
                    <>
                      <State tone="green">Acknowledged</State> · requested {relativeTime(latestFlush.requested_at)} (
                      {timestamp(latestFlush.requested_at)})
                    </>
                  ),
                },
              ]}
            />
          )}
          {!isPending && latestFlush.state === "retired" && (
            <Note severity="warning" title="DNS cache flush request retired">
              <p>
                The flush requested {relativeTime(latestFlush.requested_at)} stopped applying before the gateway ran it
                {latestFlush.retired_at ? <> ({relativeTime(latestFlush.retired_at)})</> : null}.
                {retiredReason ? ` ${retiredReason}.` : ""}
              </p>
            </Note>
          )}
        </Section>
      )}

      <QuickActions>
        {isPending && (
          <button type="button" className="action secondary" disabled>
            <RefreshCw size={14} /> Flush cache pending
          </button>
        )}
        {!isPending && online && (
          <Action
            icon={<RefreshCw size={14} />}
            label="Flush cache"
            title="Flush the DNS answer cache?"
            submit="Flush cache"
            apply={submitFlush}
          >
            <p>
              <strong>{gatewayTarget}</strong> will clear its local DNS answer cache and fetch fresh answers on the next
              request.
            </p>
            <p>Recorded queries and lookup provider caches are unchanged.</p>
          </Action>
        )}
      </QuickActions>
    </>
  );
}
