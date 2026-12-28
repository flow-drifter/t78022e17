import { useMemo } from "react";
import { useOpenAlerts } from "@/api/queries/alerts";
import { useAllowGrants, useTempAllows } from "@/api/queries/unifi";
import type { AllowGrant, TempAllowView, UnifiDeviceView } from "@/api/types";
import { displayText, flaggedDomainsOf } from "@/lib/defang";
import { ALLOW_STATE, label } from "@/lib/terms";
import { escapeControl } from "@/lib/text";
import { Section } from "../../console/primitives";
import { fmt, type Go } from "../../console/routes";
import { timestamp } from "../../console/time";
import { Loading } from "./loading";
import { ReadErrorNote } from "./read-note";
import {
  describeGrantState,
  grantLink,
  refusedQueryRow,
  RevokeTemporaryAllowAction,
  TemporaryAllowCard,
  type GrantStateDescription,
} from "./temporary-allow";
import { ProfileName } from "./profile-label";

const MAX_VISIBLE_GRANTS = 50;

interface AccessDeviceIdentity {
  edge: string;
  device?: string | null;
  device_id?: string | null;
  source_addr?: string | null;
}

function normalizeMac(value: string | null | undefined): string {
  return (value ?? "").trim().toLowerCase();
}

function matchesDeviceText(itemDevice: string, device: UnifiDeviceView, devMac: string): boolean {
  if (!itemDevice) return false;
  if (devMac && normalizeMac(itemDevice) === devMac) return true;
  return itemDevice === device.id || Boolean(device.name && itemDevice === device.name);
}

/** Matches a temporary allow or grant to a specific UniFi equipment device on the same gateway. */
export function matchesUnifiDevice(item: AccessDeviceIdentity, device: UnifiDeviceView): boolean {
  if (item.edge !== device.edge) return false;
  if (item.device_id && device.id) return item.device_id === device.id;
  const devMac = normalizeMac(device.mac);
  const itemDevice = (item.device ?? "").trim();
  if (matchesDeviceText(itemDevice, device, devMac)) return true;
  if (!item.device_id && item.source_addr && (!itemDevice || !devMac)) {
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

function ActiveAllowCard({
  allow,
  gatewayLabel,
  edgeOffline,
  gatewayIdentity,
  deviceIdentity,
  flagged,
}: Readonly<{
  allow: TempAllowView;
  gatewayLabel: string;
  edgeOffline: boolean;
  gatewayIdentity: string;
  deviceIdentity: string;
  flagged: ReadonlySet<string>;
}>) {
  const active = allow.state === "active" && !allow.revoke_pending;
  return (
    <TemporaryAllowCard
      target={displayText(allow.target || allow.allow_id, flagged)}
      status={
        allow.revoke_pending
          ? { label: "Revoke pending", tone: "amber" }
          : { label: escapeControl(label(ALLOW_STATE, allow.state)), tone: "green" }
      }
      scope={allow.kind === "ip" ? "IP address" : "DNS"}
      rows={[
        { label: "Gateway", value: gatewayIdentity },
        { label: "Device", value: deviceIdentity },
        ...(allow.profile ? [{ label: "Profile", value: <ProfileName id={allow.profile} /> }] : []),
        ...(allow.expires_at ? [{ label: "Expires", value: timestamp(allow.expires_at) }] : []),
      ]}
    >
      {active && (
        <RevokeTemporaryAllowAction
          edge={allow.edge}
          edgeName={gatewayLabel}
          edgeOffline={edgeOffline}
          allowId={allow.allow_id}
          target={allow.target || allow.allow_id}
          flagged={flagged}
          subdomains={allow.subdomains}
          kind={allow.kind === "ip" ? "ip" : "dns"}
          clientLabel={deviceIdentity}
          pendingRequest={false}
          profile={allow.profile}
          expiresAt={allow.expires_at}
        />
      )}
    </TemporaryAllowCard>
  );
}

function GrantCard({
  grant,
  status,
  gatewayLabel,
  edgeOffline,
  gatewayIdentity,
  deviceIdentity,
  flagged,
  go,
}: Readonly<{
  grant: AllowGrant;
  status: GrantStateDescription;
  gatewayLabel: string;
  edgeOffline: boolean;
  gatewayIdentity: string;
  deviceIdentity: string;
  flagged: ReadonlySet<string>;
  go: Go;
}>) {
  return (
    <TemporaryAllowCard
      target={displayText(grant.target, flagged)}
      status={status}
      scope={grant.subdomains ? "Name and subdomains" : "This name only"}
      link={grantLink(grant, go)}
      detail={status.detail}
      rows={[
        { label: "Gateway", value: gatewayIdentity },
        { label: "Device", value: deviceIdentity },
        {
          label: grant.reported_at ? "Reported" : "Requested",
          value: timestamp(grant.reported_at || grant.requested_at),
        },
        { label: "Request", value: escapeControl(grant.id) },
        ...refusedQueryRow(grant, go),
      ]}
    >
      {status.canRevoke && (
        <RevokeTemporaryAllowAction
          edge={grant.edge}
          edgeName={gatewayLabel}
          edgeOffline={edgeOffline}
          allowId={grant.id}
          target={grant.target}
          flagged={flagged}
          subdomains={grant.subdomains}
          clientLabel={deviceIdentity}
          pendingRequest={status.kind === "pending"}
          profile={grant.profile}
          expiresAt={status.effectiveExpiresAt}
        />
      )}
    </TemporaryAllowCard>
  );
}

function TemporaryAccessReadErrors({
  allowsError,
  allowsHasData,
  allowsFetching,
  onRetryAllows,
  grantsError,
  grantsHasData,
  grantsFetching,
  onRetryGrants,
}: Readonly<{
  allowsError: unknown;
  allowsHasData: boolean;
  allowsFetching: boolean;
  onRetryAllows: () => void;
  grantsError: unknown;
  grantsHasData: boolean;
  grantsFetching: boolean;
  onRetryGrants: () => void;
}>) {
  return (
    <>
      {Boolean(allowsError) && (
        <ReadErrorNote
          title={
            allowsHasData
              ? "Showing last loaded active temporary allows"
              : "Could not load active temporary allows"
          }
          prefix={allowsHasData ? "Could not refresh active temporary allows: " : undefined}
          error={allowsError}
          retrying={allowsFetching}
          onRetry={onRetryAllows}
        />
      )}
      {Boolean(grantsError) && (
        <ReadErrorNote
          title={
            grantsHasData
              ? "Showing last loaded temporary allow grants"
              : "Could not load temporary allow grants"
          }
          prefix={grantsHasData ? "Could not refresh temporary allow grants: " : undefined}
          error={grantsError}
          retrying={grantsFetching}
          onRetry={onRetryGrants}
        />
      )}
    </>
  );
}

function loadingMessage(allowsLoading: boolean, grantsLoading: boolean): string | null {
  if (allowsLoading && grantsLoading) return "Loading temporary access…";
  if (allowsLoading) return "Loading active temporary allows…";
  if (grantsLoading) return "Loading temporary allow grants…";
  return null;
}

function filterVisibleGrants(
  rawGrants: readonly AllowGrant[] | undefined,
  edgeId: string,
  device: UnifiDeviceView | undefined,
  edgeOffline: boolean,
  asOfMs: number,
  activeAllowIds: ReadonlySet<string>,
): Array<{ grant: AllowGrant; status: GrantStateDescription }> {
  const raw = (rawGrants ?? []).filter((g) => g.edge === edgeId);
  const scoped = device ? raw.filter((g) => matchesUnifiDevice(g, device)) : raw;
  const out: Array<{ grant: AllowGrant; status: GrantStateDescription }> = [];
  for (const g of scoped) {
    const status = describeGrantState(g, edgeOffline, asOfMs);
    const keep =
      status.kind === "refused" ||
      (["pending", "acknowledged", "revoke_pending"].includes(status.kind) && !activeAllowIds.has(g.id));
    if (keep) out.push({ grant: g, status });
  }
  return out;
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
  const openAlerts = useOpenAlerts().data;
  const flagged = useMemo(() => flaggedDomainsOf(openAlerts), [openAlerts]);
  const allowsQuery = useTempAllows({ state: "active", edge: edgeId });
  const grantsQuery = useAllowGrants({ edge: edgeId });

  const allows = useMemo(() => {
    const items = (allowsQuery.data ?? []).filter((a) => a.edge === edgeId);
    return device ? items.filter((a) => matchesUnifiDevice(a, device)) : items;
  }, [allowsQuery.data, edgeId, device]);

  const activeAllowIds = useMemo(() => new Set(allows.map((a) => a.allow_id)), [allows]);
  const asOfMs = Math.max(grantsQuery.dataUpdatedAt, allowsQuery.dataUpdatedAt);
  const edgeOffline = edgeOnline === false;

  const visibleGrants = useMemo(
    () => filterVisibleGrants(grantsQuery.data, edgeId, device, edgeOffline, asOfMs, activeAllowIds),
    [grantsQuery.data, edgeId, device, edgeOffline, asOfMs, activeAllowIds],
  );
  const shownGrants = visibleGrants.slice(0, MAX_VISIBLE_GRANTS);
  const hiddenGrantCount = visibleGrants.length - shownGrants.length;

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
  const loadingText = loadingMessage(allowsLoading, grantsLoading);
  const bothLoadedAndEmpty = totalVisible === 0 && allowsHasData && grantsHasData;

  return (
    <Section title={sectionTitle}>
      <TemporaryAccessReadErrors
        allowsError={allowsQuery.error}
        allowsHasData={allowsHasData}
        allowsFetching={allowsQuery.isFetching}
        onRetryAllows={() => void allowsQuery.refetch()}
        grantsError={grantsQuery.error}
        grantsHasData={grantsHasData}
        grantsFetching={grantsQuery.isFetching}
        onRetryGrants={() => void grantsQuery.refetch()}
      />
      {loadingText && <Loading layout={totalVisible > 0 ? "text" : "panel"}>{loadingText}</Loading>}
      {bothLoadedAndEmpty && !anyError && <p>No active temporary allows or pending/refused requests.</p>}
      {bothLoadedAndEmpty && anyStale && (
        <p>No active temporary allows or recent grants were listed in the last loaded results.</p>
      )}
      {allows.map((allow) => (
        <ActiveAllowCard
          key={allow.allow_id}
          allow={allow}
          gatewayLabel={gatewayLabel}
          edgeOffline={edgeOffline}
          gatewayIdentity={gatewayIdentity}
          deviceIdentity={formatDeviceIdentity(allow, device)}
          flagged={flagged}
        />
      ))}
      {shownGrants.map(({ grant, status }) => (
        <GrantCard
          key={grant.id}
          grant={grant}
          status={status}
          gatewayLabel={gatewayLabel}
          edgeOffline={edgeOffline}
          gatewayIdentity={gatewayIdentity}
          deviceIdentity={formatDeviceIdentity(grant, device)}
          flagged={flagged}
          go={go}
        />
      ))}
      {hiddenGrantCount > 0 && (
        <p>
          <small>
            Showing the first {fmt(MAX_VISIBLE_GRANTS)} pending or refused requests ({fmt(hiddenGrantCount)} more not
            shown). Open Queries or Alerts to inspect older entries.
          </small>
        </p>
      )}
    </Section>
  );
}
