import { useMemo, useState } from "react";
import { AlertTriangle, ArrowUpRight, Globe } from "lucide-react";
import { useOpenAlerts } from "@/api/queries/alerts";
import { useAllowGrants, useRevokeTempAllow, useTempAllows } from "@/api/queries/unifi";
import type { AllowGrant, TempAllowView, UnifiDeviceView } from "@/api/types";
import { displayText, flaggedDomainsOf } from "@/lib/defang";
import { escapeControl } from "@/lib/text";
import { FactList, LinkRow, Note, Section, State, type FactRow } from "../../console/primitives";
import { fmt, type Go } from "../../console/routes";
import { timestamp } from "../../console/time";
import { useLiveSession } from "./provider";
import { ReadErrorNote } from "./read-note";
import { describeGrantState, type GrantStateDescription } from "./temporary-allow";
import { mapWriteError } from "./write-feedback";

interface AccessDeviceIdentity {
  edge: string;
  device?: string | null;
  device_id?: string | null;
  source_addr?: string | null;
}

function normalizeMac(value: string | null | undefined): string {
  return (value ?? "").trim().toLowerCase();
}

/** Matches a temporary allow or grant to a specific UniFi equipment device on the same gateway. */
export function matchesUnifiDevice(item: AccessDeviceIdentity, device: UnifiDeviceView): boolean {
  if (item.edge !== device.edge) return false;
  if (item.device_id && device.id) {
    return item.device_id === device.id;
  }
  const devMac = normalizeMac(device.mac);
  const itemDevice = (item.device ?? "").trim();
  if (itemDevice && devMac && normalizeMac(itemDevice) === devMac) {
    return true;
  }
  if (itemDevice && (itemDevice === device.id || (device.name && itemDevice === device.name))) {
    return true;
  }
  if (!item.device_id && !itemDevice && item.source_addr) {
    return (device.ips ?? []).includes(item.source_addr);
  }
  if (!item.device_id && item.source_addr && !devMac) {
    return (device.ips ?? []).includes(item.source_addr);
  }
  return false;
}

function formatGatewayIdentity(gatewayLabel: string, edgeId: string): string {
  const cleanLabel = escapeControl(gatewayLabel);
  const cleanId = escapeControl(edgeId);
  return cleanLabel && cleanLabel !== cleanId ? `${cleanLabel} (${cleanId})` : cleanId;
}

function formatDeviceIdentity(
  item: AccessDeviceIdentity,
  scopedDevice: UnifiDeviceView | undefined,
): string {
  if (scopedDevice) {
    const label = escapeControl(scopedDevice.name || scopedDevice.model || scopedDevice.mac || scopedDevice.id || "Device");
    const extra = scopedDevice.mac && label !== escapeControl(scopedDevice.mac)
      ? ` (${escapeControl(scopedDevice.mac)})`
      : "";
    return `${label}${extra}`;
  }
  const primary = item.device || item.source_addr || item.device_id || "Unknown device";
  const parts = [escapeControl(primary)];
  if (item.device_id && item.device_id !== primary) {
    parts.push(`ID ${escapeControl(item.device_id)}`);
  }
  if (item.source_addr && item.source_addr !== primary) {
    parts.push(escapeControl(item.source_addr));
  }
  return parts.join(" · ");
}

function grantNoteTitle(status: GrantStateDescription): string {
  if (status.kind === "refused") return "Temporary allow refused";
  if (status.kind === "revoke_pending") return "Temporary allow revoke pending";
  if (status.kind === "acknowledged") return "Temporary allow acknowledged";
  return "Temporary allow pending";
}

function ActiveAllowCard({
  allow,
  gatewayIdentity,
  deviceIdentity,
  flagged,
  revokePending,
  onRevoke,
}: Readonly<{
  allow: TempAllowView;
  gatewayIdentity: string;
  deviceIdentity: string;
  flagged: ReadonlySet<string>;
  revokePending: boolean;
  onRevoke: () => void;
}>) {
  const rows: FactRow[] = [
    { label: "Target", value: <code>{displayText(allow.target || allow.allow_id, flagged)}</code> },
    { label: "Gateway", value: gatewayIdentity },
    { label: "Device", value: deviceIdentity },
    { label: "Kind", value: escapeControl(allow.kind || "dns") },
    ...(allow.profile ? [{ label: "Profile", value: escapeControl(allow.profile) }] : []),
    {
      label: "Status",
      value: allow.revoke_pending ? (
        <State tone="amber">Revoke pending</State>
      ) : (
        <State tone="green">{escapeControl(allow.state)}</State>
      ),
    },
    ...(allow.expires_at ? [{ label: "Expires", value: timestamp(allow.expires_at) }] : []),
  ];
  return (
    <div className="live-card">
      <FactList rows={rows} />
      {allow.state === "active" && !allow.revoke_pending && (
        <div className="live-banner-actions">
          <button type="button" className="action secondary" disabled={revokePending} onClick={onRevoke}>
            Revoke
          </button>
        </div>
      )}
    </div>
  );
}

function GrantCard({
  grant,
  status,
  gatewayIdentity,
  deviceIdentity,
  flagged,
  revokePending,
  onRevoke,
  go,
}: Readonly<{
  grant: AllowGrant;
  status: GrantStateDescription;
  gatewayIdentity: string;
  deviceIdentity: string;
  flagged: ReadonlySet<string>;
  revokePending: boolean;
  onRevoke: () => void;
  go: Go;
}>) {
  const displayTarget = displayText(grant.target, flagged);
  const rows: FactRow[] = [
    { label: "Request", value: escapeControl(grant.id) },
    { label: "Gateway", value: gatewayIdentity },
    { label: "Device", value: deviceIdentity },
    {
      label: "Target",
      value: (
        <>
          <code>{displayTarget}</code>
          {grant.subdomains ? " (and subdomains)" : ""}
        </>
      ),
    },
    { label: "Status", value: <State tone={status.tone}>{status.label}</State> },
    { label: "Detail", value: status.detail },
    {
      label: grant.reported_at ? "Reported" : "Requested",
      value: timestamp(grant.reported_at || grant.requested_at),
    },
  ];
  return (
    <div className="live-card">
      <Note
        severity={status.kind === "refused" ? "warning" : undefined}
        title={grantNoteTitle(status)}
        action={
          grant.alert_id != null ? (
            <a className="text-link" {...go.link("alerts", String(grant.alert_id))}>
              Open alert <ArrowUpRight size={14} />
            </a>
          ) : (
            <a className="text-link" {...go.link("queries", grant.record)}>
              View query <ArrowUpRight size={14} />
            </a>
          )
        }
      >
        <FactList rows={rows} />
        {status.canRevoke && (
          <div className="live-banner-actions">
            <button type="button" className="action secondary" disabled={revokePending} onClick={onRevoke}>
              Revoke
            </button>
          </div>
        )}
      </Note>
      {grant.alert_id != null && (
        <LinkRow
          go={go}
          page="alerts"
          id={String(grant.alert_id)}
          label={`Refusal alert #${grant.alert_id}`}
          meta="Alert"
          icon={<AlertTriangle size={16} />}
        />
      )}
      <LinkRow
        go={go}
        page="queries"
        id={grant.record}
        label={`Blocked query · ${displayTarget}`}
        meta="Query record"
        icon={<Globe size={16} />}
      />
    </div>
  );
}

/**
 * Displays active temporary allows, pending requests, and refusals for a gateway or UniFi equipment device,
 * keeping gateway and device identity together and reusing the shared grant status model.
 */
export function EquipmentTemporaryAccessSection({
  edgeId,
  gatewayLabel,
  edgeOnline,
  device,
  hideWhenEmpty = false,
  go,
}: Readonly<{
  edgeId: string;
  gatewayLabel: string;
  edgeOnline: boolean | undefined;
  device?: UnifiDeviceView;
  hideWhenEmpty?: boolean;
  go: Go;
}>) {
  const { notify } = useLiveSession();
  const openAlerts = useOpenAlerts().data;
  const flagged = useMemo(() => flaggedDomainsOf(openAlerts), [openAlerts]);
  const allowsQuery = useTempAllows({ state: "active", edge: edgeId });
  const grantsQuery = useAllowGrants({ edge: edgeId });
  const revokeMutation = useRevokeTempAllow();
  const [revokeError, setRevokeError] = useState("");

  const allows = useMemo(() => {
    const items = (allowsQuery.data ?? []).filter((a) => a.edge === edgeId);
    return device ? items.filter((a) => matchesUnifiDevice(a, device)) : items;
  }, [allowsQuery.data, edgeId, device]);

  const activeAllowIds = useMemo(() => new Set(allows.map((a) => a.allow_id)), [allows]);
  const asOfMs = Math.max(grantsQuery.dataUpdatedAt, allowsQuery.dataUpdatedAt);
  const edgeOffline = edgeOnline === false;

  const visibleGrants = useMemo(() => {
    const raw = (grantsQuery.data ?? []).filter((g) => g.edge === edgeId);
    const scoped = device ? raw.filter((g) => matchesUnifiDevice(g, device)) : raw;
    return scoped.flatMap((g) => {
      const status = describeGrantState(g, edgeOffline, asOfMs);
      if (status.kind === "refused" || status.kind === "pending") return [{ grant: g, status }];
      if ((status.kind === "acknowledged" || status.kind === "revoke_pending") && !activeAllowIds.has(g.id)) {
        return [{ grant: g, status }];
      }
      return [];
    });
  }, [grantsQuery.data, edgeId, device, edgeOffline, asOfMs, activeAllowIds]);

  const allowsHasData = allowsQuery.data !== undefined;
  const grantsHasData = grantsQuery.data !== undefined;
  const allowsLoading = allowsQuery.isPending && !allowsHasData;
  const grantsLoading = grantsQuery.isPending && !grantsHasData;
  const anyError = Boolean(allowsQuery.error || grantsQuery.error);
  const anyStale = Boolean((allowsQuery.error && allowsHasData) || (grantsQuery.error && grantsHasData));
  const totalVisible = allows.length + visibleGrants.length;

  if (hideWhenEmpty && !allowsLoading && !grantsLoading && !anyError && totalVisible === 0) {
    return null;
  }

  const gatewayIdentity = formatGatewayIdentity(gatewayLabel, edgeId);
  const sectionTitle = totalVisible > 0 ? `Temporary access (${fmt(totalVisible)})` : "Temporary access";

  function requestRevoke(allowId: string, pendingGrant = false) {
    setRevokeError("");
    void revokeMutation
      .mutateAsync({ edge: edgeId, allowId })
      .then(() => notify(pendingGrant ? "Pending temporary allow revoked" : "Temporary allow revoke requested"))
      .catch((e: unknown) => setRevokeError(mapWriteError(e).message));
  }

  let loadingText: string | null = null;
  if (allowsLoading && grantsLoading) loadingText = "Loading temporary access…";
  else if (allowsLoading) loadingText = "Loading active temporary allows…";
  else if (grantsLoading) loadingText = "Loading temporary allow grants…";

  return (
    <Section title={sectionTitle}>
      {revokeError && (
        <Note severity="warning" title="Revoke failed">
          <p>{revokeError}</p>
        </Note>
      )}
      {Boolean(allowsQuery.error) && (
        <ReadErrorNote
          title={
            allowsHasData
              ? "Showing last loaded active temporary allows"
              : "Could not load active temporary allows"
          }
          prefix={allowsHasData ? "Could not refresh active temporary allows: " : undefined}
          error={allowsQuery.error}
          retrying={allowsQuery.isFetching}
          onRetry={() => void allowsQuery.refetch()}
        />
      )}
      {Boolean(grantsQuery.error) && (
        <ReadErrorNote
          title={
            grantsHasData
              ? "Showing last loaded temporary allow grants"
              : "Could not load temporary allow grants"
          }
          prefix={grantsHasData ? "Could not refresh temporary allow grants: " : undefined}
          error={grantsQuery.error}
          retrying={grantsQuery.isFetching}
          onRetry={() => void grantsQuery.refetch()}
        />
      )}
      {loadingText && <p>{loadingText}</p>}
      {totalVisible === 0 && allowsHasData && grantsHasData && !anyError && (
        <p>No active temporary allows or pending/refused requests.</p>
      )}
      {totalVisible === 0 && allowsHasData && grantsHasData && anyStale && (
        <p>No active temporary allows or recent grants were listed in the last loaded results.</p>
      )}
      {allows.map((allow) => (
        <ActiveAllowCard
          key={allow.allow_id}
          allow={allow}
          gatewayIdentity={gatewayIdentity}
          deviceIdentity={formatDeviceIdentity(allow, device)}
          flagged={flagged}
          revokePending={revokeMutation.isPending}
          onRevoke={() => requestRevoke(allow.allow_id)}
        />
      ))}
      {visibleGrants.map(({ grant, status }) => (
        <GrantCard
          key={grant.id}
          grant={grant}
          status={status}
          gatewayIdentity={gatewayIdentity}
          deviceIdentity={formatDeviceIdentity(grant, device)}
          flagged={flagged}
          revokePending={revokeMutation.isPending}
          onRevoke={() => requestRevoke(grant.id, status.kind === "pending")}
          go={go}
        />
      ))}
    </Section>
  );
}
