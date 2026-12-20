import { ArrowUpRight, Layers, Radar } from "lucide-react";
import type { ActivationFailure, Alert, EdgeStatusView } from "@/api/types";
import {
  summarizeEdgeRollout,
  summarizeReleaseGuidance,
  type ActiveBundleSummary,
  type EdgeRolloutSummary,
  type ReleaseGuidance,
  type RolloutExceptionItem,
} from "@/features/edges/rollout";
import { escapeControl } from "@/lib/text";
import { FactList, LinkRow, Note, Section, State, type FactRow } from "../../console/primitives";
import { fmt, type Go } from "../../console/routes";
import { relativeTime, timestamp } from "../../console/time";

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
