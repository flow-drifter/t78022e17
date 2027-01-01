import type { QueryStatus, UseQueryResult } from "@tanstack/react-query";
import { useMemo, useState, type ReactNode } from "react";
import {
  MonitorSmartphone,
  Network,
  Router,
  ShieldCheck,
} from "lucide-react";
import { ApiError, errorMessage } from "@/api/errors";
import { useOpenAlerts } from "@/api/queries/alerts";
import { useEdges } from "@/api/queries/edges";
import { useEntities } from "@/api/queries/entities";
import {
  useControllerStatus,
  useDismissNatCleanup,
  useSaveBindings,
  useSaveNetworkPolicy,
  useUnifiBindings,
  useUnifiClients,
  useUnifiNetworkPolicies,
  useUnifiNetworks,
} from "@/api/queries/unifi";
import type {
  Alert,
  BindingChanges,
  BindingView,
  NetworkPolicy,
  NetworkView,
  PolicyRow,
  ProfileDef,
  UnifiClientView,
  UnifiEdgeStatus,
} from "@/api/types";
import { sameJson } from "@/features/lists/inherit";
import { FW_GRANULARITY, FW_MODE, FW_ON_FULL, options } from "@/lib/terms";
import { escapeControl } from "@/lib/text";
import {
  Action,
  AlertIcon,
  Choice,
  FactList,
  HeaderLink,
  Identity,
  InlineEdit,
  LinkRow,
  Note,
  Panels,
  Section,
  DisabledMark,
  State,
  Toggle,
  type FactRow,
  MultiChoice,
} from "../../console/primitives";
import {
  fmt,
  type Go,
  type LinkProps,
  type LiveFilters,
  type SelectTab,
} from "../../console/routes";
import { CopyValue } from "../../console/copy";
import { useListPage } from "../../console/table";
import { sortedList } from "./sorting";
import { relativeTime, timestamp } from "../../console/time";
import { Field } from "./field";
import { ListFilters } from "./filter-menu";
import { InspectorShell } from "./inspector-shell";
import { ListPage, ListRow } from "./list-page";
import { Loading, LoadingCards, loadingFacts, loadingPanels } from "./loading";
import { alertSeverityMeta } from "./edge-status-sections";
import { asSeverity, liveListCount } from "./helpers";
import { isIntentChangedError } from "./intent-conflict";
import {
  additionalBindingsOf,
  alertNetworkId,
  assignmentStatusBadge,
  BINDING_STATE_LABELS,
  bindingStateLabel,
  buildUnifiedNetworkRows,
  cleanupOwnershipKind,
  decodeNetworkKey,
  destinationStateLabel,
  displayedFirewallText,
  displayedProfileSortKey,
  dnsStateLabel,
  formatFirewallGranularity,
  formatFirewallSummary,
  isDefaultNetworkPolicy,
  isRoutedNetworkPurpose,
  networkVlanLabel,
  natStateLabel,
  networkProtectionSummary,
  networkRowNeedsAttention,
  NONE_PROFILE,
  NONE_PROFILE_LABEL,
  primaryBindingOf,
  profileDisplayName,
  protectionDetailsAreFine,
  type NatRuleView,
  type NetworkProtectionSummary,
  type UnifiedNetworkRow,
} from "./network-model";
import { profileChoice, ProfileNames } from "./profile-label";
import { useLiveSession } from "./provider";
import { NamesReadNote, PageReadNote, ReadErrorNote } from "./read-note";
import { EntityConflictBanner } from "./references";
import { unifiClientRowId } from "./unifi-identity";
import { mapWriteError } from "./write-feedback";

export { encodeNetworkKey } from "./network-model";

const RELATED_CLIENTS_LIMIT = 10;

function sameSortedStrings(a: readonly string[], b: readonly string[]): boolean {
  if (a.length !== b.length) return false;
  const sa = a.toSorted((x, y) => x.localeCompare(y));
  const sb = b.toSorted((x, y) => x.localeCompare(y));
  return sa.every((v, i) => v === sb[i]);
}

/** The assignments a change starts from, as Core compares them with what is saved by then. */
function bindingBase(bindings: readonly BindingView[]): BindingChanges["base"] {
  return Object.fromEntries(bindings.map((b) => [b.id, b.profile]));
}

function tableProfileText(
  profiles: readonly ProfileDef[],
  primary: BindingView | undefined,
  pending: boolean,
  error: boolean,
  hasData: boolean,
): ReactNode {
  if (pending && !hasData) return <Loading layout="text">Loading…</Loading>;
  if (error && !hasData) return "Unavailable";
  return primary ? <ProfileNames ids={[primary.profile]} profiles={profiles} /> : profileDisplayName(profiles, undefined);
}

function ProtectionState({ summary }: Readonly<{ summary: NetworkProtectionSummary }>) {
  if (summary.loading) return <Loading layout="text">Loading verification…</Loading>;
  return <State tone={summary.tone}>{summary.label}</State>;
}

interface ReadState {
  loading: boolean;
  error: boolean;
  hasData: boolean;
}

/**
 * How far what a network's protection rests on is read. Without the gateways nobody knows whether one is offline, and
 * what an offline one last reported isn't current.
 */
function protectionRead(policies: ReadState, edgesPending: boolean, edgesFailed: boolean): ReadState {
  return {
    loading: policies.loading || edgesPending,
    error: policies.error || edgesFailed,
    hasData: policies.hasData && !edgesPending,
  };
}

function NetworksTableRow({
  row,
  selected,
  profiles,
  bindingsPending,
  bindingsError,
  bindingsHasData,
  policyState,
  protection,
  rowLink,
}: Readonly<{
  row: UnifiedNetworkRow;
  selected: boolean;
  profiles: readonly ProfileDef[];
  bindingsPending: boolean;
  bindingsError: boolean;
  bindingsHasData: boolean;
  policyState: { loading: boolean; error: boolean; hasData: boolean };
  protection: NetworkProtectionSummary;
  rowLink: (id: string) => LinkProps;
}>) {
  const bindingsUnavailable = (bindingsPending || bindingsError) && !bindingsHasData;
  const badge = bindingsUnavailable
    ? null
    : assignmentStatusBadge(row.primary, row.additional, row.edgeUnifi);
  const disabled = row.network?.enabled === false;
  // The mark beside the name says it already.
  const statusBadge = disabled && badge?.label === BINDING_STATE_LABELS.object_disabled ? null : badge;
  const firewallText = displayedFirewallText(row.policyRow, policyState);
  const label = escapeControl(row.name) + (row.network?.vlan != null ? ` · VLAN ${row.network.vlan}` : "");

  return (
    <ListRow
      selected={selected}
      link={rowLink(row.key)}
      icon={Network}
      name={
        <>
          <span title={label}>
            {label}
            {row.renamed && (
              <>
                {" "}
                <State tone="gray">Renamed</State>
              </>
            )}
            {(row.gatewayRemoved || row.networkAbsent) && (
              <>
                {" "}
                <State tone="amber">{row.gatewayRemoved ? "Gateway removed" : "Not in inventory"}</State>
              </>
            )}
          </span>
          {/* Beside the name, which a narrow column cuts off. The space is for a screen reader. */}
          {disabled && <>{" "}<small><DisabledMark /></small></>}
        </>
      }
    >
      <td>
        {escapeControl(row.gatewayLabel)}
        {row.gatewayRemoved && (
          <>
            {" "}
            <State tone="amber">Removed</State>
          </>
        )}
      </td>
      <td className="col-secondary">
        {tableProfileText(profiles, row.primary, bindingsPending, bindingsError, bindingsHasData)}
        {bindingsError && bindingsHasData ? " (stale)" : ""}
        {statusBadge && (
          <>
            {" "}
            <State tone={statusBadge.tone}>{statusBadge.label}</State>
          </>
        )}
      </td>
      <td className="col-secondary">
        {protection.loading ? <Loading layout="text">Loading firewall mode…</Loading> : escapeControl(firewallText)}
      </td>
      <td className="col-secondary">
        <ProtectionState summary={protection} />
      </td>
    </ListRow>
  );
}

const NETWORK_STATES = [
  { value: "attention", label: "Needs attention" },
  { value: "assigned", label: "Assigned" },
  { value: "unassigned", label: "Unassigned" },
] as const;

export function LiveNetworksPage({
  selectedId,
  rowLink,
  filters,
  onRouteChange,
}: Readonly<{
  selectedId?: string;
  rowLink: (id: string) => LinkProps;
  filters?: LiveFilters;
  onRouteChange: (patch: { search?: string; filters?: LiveFilters }) => void;
}>) {
  const networksQuery = useUnifiNetworks(undefined, { refetchInterval: 30_000 });
  const bindingsQuery = useUnifiBindings(undefined, { refetchInterval: 30_000 });
  const policiesQuery = useUnifiNetworkPolicies(undefined, { refetchInterval: 30_000 });
  const statusQuery = useControllerStatus();
  const edgesQuery = useEdges();
  const profilesQuery = useEntities("profiles");

  const stateFilter = NETWORK_STATES.find(({ value }) => value === filters?.state)?.value ?? "";
  const edgeFilter = filters?.edge ?? "";
  const profileFilter = filters?.profile ?? "";

  const networks = useMemo(() => networksQuery.data ?? [], [networksQuery.data]);
  const bindings = useMemo(() => bindingsQuery.data ?? [], [bindingsQuery.data]);
  const policies = useMemo(() => policiesQuery.data ?? [], [policiesQuery.data]);
  const profiles = useMemo(() => profilesQuery.data ?? [], [profilesQuery.data]);
  const edgeNames = useMemo(
    () => new Map((edgesQuery.data ?? []).map((e) => [e.id ?? "", e.name || e.id || ""])),
    [edgesQuery.data],
  );
  const edgeStatusMap = useMemo(
    () => new Map((statusQuery.data?.edges ?? []).map((e) => [e.edge, e])),
    [statusQuery.data],
  );

  const policyState = useMemo(
    () => ({
      loading: policiesQuery.isPending,
      error: Boolean(policiesQuery.error),
      hasData: policiesQuery.data !== undefined,
    }),
    [policiesQuery.isPending, policiesQuery.error, policiesQuery.data],
  );

  const allRows = useMemo(
    () =>
      buildUnifiedNetworkRows({
        networks,
        networksLoaded: networksQuery.data !== undefined,
        bindings,
        policies,
        edgeNames,
        edgesLoaded: edgesQuery.data !== undefined,
        edgeStatusMap,
      }),
    [networks, networksQuery.data, bindings, policies, edgeNames, edgesQuery.data, edgeStatusMap],
  );

  const protectionOf = useMemo(() => {
    const offline = new Set((edgesQuery.data ?? []).filter((e) => e.status?.online === false).map((e) => e.id));
    const read = protectionRead(policyState, edgesQuery.isPending, edgesQuery.isError);
    return (row: UnifiedNetworkRow) =>
      networkProtectionSummary(row.policyRow, { ...read, edgeOffline: offline.has(row.edge) });
  }, [policyState, edgesQuery.isPending, edgesQuery.isError, edgesQuery.data]);
  const protections = useMemo(() => new Map(allRows.map((r) => [r.key, protectionOf(r)])), [allRows, protectionOf]);

  const gatewayOptions = useMemo(() => {
    const seen = new Map<string, string>();
    for (const r of allRows) seen.set(r.edge, r.gatewayLabel);
    return [
      ...[...seen.entries()]
        .toSorted((a, b) => a[1].localeCompare(b[1]))
        .map(([value, label]) => ({ value, label })),
    ];
  }, [allRows]);

  const profileFilterOptions = useMemo(() => {
    const seen = new Map<string, ProfileDef | undefined>();
    for (const p of profiles) {
      if (p.id && p.id !== NONE_PROFILE) seen.set(p.id, p);
    }
    for (const b of bindings) {
      if (b.profile !== NONE_PROFILE && !seen.has(b.profile)) seen.set(b.profile, undefined);
    }
    return [
      { value: NONE_PROFILE, label: "None" },
      ...[...seen.entries()]
        .toSorted(([a, p], [b, q]) => (p?.name || a).localeCompare(q?.name || b))
        .map(([value, profile]) => profile ? profileChoice(profile) : { value, label: escapeControl(value) }),
    ];
  }, [profiles, bindings]);

  const bindingsUnavailable = (bindingsQuery.isPending || Boolean(bindingsQuery.error)) && bindingsQuery.data === undefined;

  // Without the assignments, every network would look unassigned.
  const filterBlocked = bindingsUnavailable && Boolean(stateFilter || profileFilter);

  const visible = useMemo(() => {
    if (filterBlocked) return [];
    return allRows.filter((row) => {
      const protection = protections.get(row.key) ?? protectionOf(row);
      if (stateFilter === "assigned" && !row.primary) return false;
      if (stateFilter === "unassigned" && Boolean(row.primary)) return false;
      if (stateFilter === "attention" && !networkRowNeedsAttention(row, protection)) return false;
      if (edgeFilter && row.edge !== edgeFilter) return false;
      if (profileFilter) {
        const matchesProfile =
          row.primary?.profile === profileFilter || row.additional.some((b) => b.profile === profileFilter);
        if (!matchesProfile) return false;
      }
      return true;
    });
  }, [filterBlocked, allRows, protections, protectionOf, stateFilter, edgeFilter, profileFilter]);

  const list = sortedList(
    visible,
    [
      { column: "network", name: "Network", value: (r) => r.name },
      { column: "gateway", name: "Gateway", value: (r) => r.gatewayLabel },
      { column: "profile", name: "Default profile", className: "col-secondary", value: (r) => displayedProfileSortKey(r, profiles, bindingsUnavailable) },
      { column: "firewall", name: "Firewall", className: "col-secondary", value: (r) => displayedFirewallText(r.policyRow, policyState) },
      { column: "redirect", name: "Redirect", className: "col-secondary", value: (r) => protections.get(r.key)?.label },
    ],
    { filters, onRouteChange },
  );

  const initialLoading =
    allRows.length === 0 && (networksQuery.isPending || bindingsQuery.isPending || policiesQuery.isPending);
  const anyHardError = Boolean(networksQuery.error) && allRows.length === 0;
  const awaitingAssignments = filterBlocked && bindingsQuery.isPending;
  let emptyText = "No matching networks.";
  if (allRows.length === 0) emptyText = "No UniFi networks reported yet. Connect a UniFi controller on a gateway.";
  else if (filterBlocked) emptyText = "Network assignments could not be loaded. Retry above to use this filter.";

  return (
    <ListPage
      label="Networks"
      className="networks"
      tools={
        <ListFilters
          filters={filters}
          onChange={onRouteChange}
          items={[
            { kind: "state", param: "state", value: stateFilter, options: NETWORK_STATES },
            ...(gatewayOptions.length > 1 || edgeFilter
              ? [{ kind: "gateway", param: "edge", value: edgeFilter, options: gatewayOptions } as const]
              : []),
            { kind: "profile", param: "profile", value: profileFilter, options: profileFilterOptions },
          ]}
        />
      }
      notes={
        <>
          <PageReadNote
            query={networksQuery}
            title={networksQuery.data !== undefined ? "Showing last loaded networks" : "Could not load networks"}
            prefix={networksQuery.data !== undefined ? "Could not refresh networks: " : undefined}
          />
          <PageReadNote
            query={bindingsQuery}
            title={
              bindingsQuery.data !== undefined
                ? "Showing last loaded network assignments"
                : "Could not load network assignments"
            }
            prefix={bindingsQuery.data !== undefined ? "Could not refresh network assignments: " : undefined}
          />
          <PageReadNote
            query={policiesQuery}
            title={
              policiesQuery.data !== undefined
                ? "Showing last loaded network policies"
                : "Could not load network policies"
            }
            prefix={policiesQuery.data !== undefined ? "Could not refresh network policies: " : undefined}
          />
          <NamesReadNote query={profilesQuery} noun="profile" />
          <NamesReadNote query={edgesQuery} noun="gateway" />
        </>
      }
      columns={list.columns}
      query={{ isPending: initialLoading || awaitingAssignments, error: anyHardError }}
      loading={initialLoading ? "Loading networks…" : "Loading network assignments…"}
      empty={visible.length === 0 && emptyText}
      count={liveListCount(visible.length, allRows.length, "network", "networks")}
    >
      {list.rows.map((row) => (
        <NetworksTableRow
          key={row.key}
          row={row}
          selected={selectedId === row.key}
          profiles={profiles}
          bindingsPending={bindingsQuery.isPending}
          bindingsError={Boolean(bindingsQuery.error)}
          bindingsHasData={bindingsQuery.data !== undefined}
          policyState={policyState}
          protection={protections.get(row.key) ?? protectionOf(row)}
          rowLink={rowLink}
        />
      ))}
    </ListPage>
  );
}

function diffAdditionalBindings(
  params: {
    edge: string;
    networkId: string;
    generation: string;
    existingAdditional: readonly BindingView[];
    desiredSet: ReadonlySet<string>;
    reconfirm: boolean;
  },
  upsert: NonNullable<BindingChanges["upsert"]>,
  del: string[],
): void {
  const { edge, networkId, generation, existingAdditional, desiredSet } = params;
  for (const b of existingAdditional) {
    if (!desiredSet.has(b.profile)) {
      del.push(b.id);
    } else if (params.reconfirm && b.state === "controller_changed") {
      upsert.push({ id: b.id, generation, edge, object: networkId, profile: b.profile, additional: true });
    }
  }
  const existingSet = new Set(existingAdditional.map((b) => b.profile));
  for (const pid of desiredSet) {
    if (!existingSet.has(pid)) {
      upsert.push({ id: null, generation, edge, object: networkId, profile: pid, additional: true });
    }
  }
}

function buildBindingChanges({
  edge,
  networkId,
  generation,
  reconfirm,
  primary,
  existingAdditional,
  draftPrimary,
  draftAdditional,
}: {
  edge: string;
  networkId: string;
  generation: string;
  reconfirm: boolean;
  primary: BindingView | undefined;
  existingAdditional: BindingView[];
  draftPrimary: string;
  draftAdditional: string[];
}): BindingChanges {
  const upsert: NonNullable<BindingChanges["upsert"]> = [];
  const del: string[] = [];
  const base = bindingBase([...(primary ? [primary] : []), ...existingAdditional]);

  if (!draftPrimary) {
    // Removing a saved primary removes every additional binding with it: Core refuses to delete a primary that
    // still has additional bindings. Without a saved primary, delete only the orphaned additional profiles the
    // user unchecked.
    const desiredSet = new Set(primary ? [] : draftAdditional);
    for (const b of existingAdditional) {
      if (!desiredSet.has(b.profile)) del.push(b.id);
    }
    if (primary) del.push(primary.id);
    return { base, upsert, delete: del };
  }

  if (primary?.profile !== draftPrimary || (reconfirm && primary.state === "controller_changed")) {
    upsert.push({
      id: primary?.id ?? null,
      generation,
      edge,
      object: networkId,
      profile: draftPrimary,
      additional: false,
    });
  }

  const desiredSet = new Set(draftAdditional.filter((p) => p !== draftPrimary && p !== NONE_PROFILE));
  diffAdditionalBindings({ edge, networkId, generation, existingAdditional, desiredSet, reconfirm }, upsert, del);
  return { base, upsert, delete: del };
}

function NetworkAssignmentImpactHelp({
  draftPrimary,
  draftAdditional,
  primary,
  existingAdditional,
  profiles,
}: Readonly<{
  draftPrimary: string;
  draftAdditional: readonly string[];
  primary: BindingView | undefined;
  existingAdditional: readonly BindingView[];
  profiles: readonly ProfileDef[];
}>) {
  if (!draftPrimary && primary) {
    const removedExtras = existingAdditional.map((b) => profileDisplayName(profiles, b.profile));
    return (
      <Note severity="warning" title="Removing network profile assignment">
        <p>
          Removes the default profile <strong>{profileDisplayName(profiles, primary.profile)}</strong>
          {removedExtras.length > 0 ? (
            <>
              {" "}
              and {removedExtras.length === 1 ? "additional profile" : "additional profiles"}{" "}
              <strong>{removedExtras.join(", ")}</strong>
            </>
          ) : null}
          , along with Picket’s managed DNS redirection for this network.
        </p>
        <p>
          Clients relying on this network may lose DNS resolution where gateway zone firewall policies block
          non-Picket DNS, until a profile or an explicit UniFi exception is in place.
        </p>
      </Note>
    );
  }
  if (!draftPrimary) {
    const removedOrphans = existingAdditional
      .filter((b) => !draftAdditional.includes(b.profile))
      .map((b) => profileDisplayName(profiles, b.profile));
    if (removedOrphans.length > 0) {
      return (
        <Note severity="warning" title="Removing additional profile assignments">
          <p>
            Removes {removedOrphans.length === 1 ? "additional profile" : "additional profiles"}{" "}
            <strong>{removedOrphans.join(", ")}</strong> from this network.
          </p>
        </Note>
      );
    }
    return (
      <p>
        No network profile is assigned. Clients relying on this network may lose DNS resolution where gateway zone
        firewall policies block non-Picket DNS, until a profile or an explicit UniFi exception is in place.
      </p>
    );
  }
  if (draftPrimary === NONE_PROFILE) {
    return (
      <p>
        Keeps DNS redirection active and refuses ordinary DNS for inheriting clients. Additional profiles remain
        available by name over DoH or DoT.
      </p>
    );
  }
  return null;
}

/** Why the save was refused, in the words of this page. */
function assignmentError(error: unknown): Error {
  const code = error instanceof ApiError && error.status === 409 ? error.code : undefined;
  let message = mapWriteError(error).message;
  if (code === "intent_changed") message = "Someone changed this network’s assignment. Check what is saved now, and save again.";
  else if (code === "snapshot_changed") message = "UniFi’s inventory changed during the save. Save again.";
  return new Error(message, { cause: error });
}

function InactiveBindingCleanupEditor({
  networkId,
  primary,
  existingAdditional,
  profiles,
}: Readonly<{
  networkId: string;
  primary: BindingView | undefined;
  existingAdditional: readonly BindingView[];
  profiles: readonly ProfileDef[];
}>) {
  const { notify } = useLiveSession();
  const saveMutation = useSaveBindings();
  const allBindings = [...existingAdditional, ...(primary ? [primary] : [])];

  async function remove() {
    try {
      await saveMutation.mutateAsync({ base: bindingBase(allBindings), upsert: [], delete: allBindings.map((b) => b.id) });
    } catch (e) {
      throw assignmentError(e);
    }
    notify("Inactive network assignments removed");
  }

  if (allBindings.length === 0) {
    return (
      <Section title="Profiles">
        <p>This network is not present in the latest UniFi inventory and has no saved assignments on Core.</p>
      </Section>
    );
  }

  return (
    <div>
      <Section title="Inactive network assignments">
        <Note severity="warning" title="Network absent from current inventory">
          <p>
            Network <code>{escapeControl(networkId)}</code> is not in the latest complete UniFi inventory read. These
            saved assignments are inactive and cannot be reconfirmed until the network appears on the current
            controller, but they still block deleting their referenced profiles.
          </p>
          <p>
            You can remove these inactive assignments now — even before a complete inventory read — without
            recreating the network.
          </p>
        </Note>
        <ul className="plain-list">
          {primary && (
            <li>
              <strong>{profileDisplayName(profiles, primary.profile)}</strong> · Default profile ·{" "}
              <State tone="amber">{bindingStateLabel(primary.state)}</State>
            </li>
          )}
          {existingAdditional.map((b) => (
            <li key={b.id}>
              <strong>{profileDisplayName(profiles, b.profile)}</strong> · Additional profile ·{" "}
              <State tone="amber">{bindingStateLabel(b.state)}</State>
            </li>
          ))}
        </ul>
        <Action label="Remove assignments" title="Remove these assignments?" submit="Remove assignments" danger apply={remove}>
          <p>
            Core removes {allBindings.length === 1 ? "the saved assignment" : `all ${fmt(allBindings.length)} saved assignments`} of
            this network. If the network comes back to UniFi, it starts without a profile.
          </p>
        </Action>
      </Section>
    </div>
  );
}

// A saved or draft selection can outlive its profile. Keep it visible so it can be removed.
function profileChoices(profiles: readonly ProfileDef[], selections: readonly string[]) {
  const known = new Set(profiles.map((p) => p.id));
  const missing = [...new Set(selections)].filter((id) => id && id !== NONE_PROFILE && !known.has(id));
  return [
    ...missing.map((value) => ({ value, label: `${escapeControl(value)} (missing profile)` })),
    ...profiles.flatMap((p) => p.id && p.id !== NONE_PROFILE
      ? [profileChoice(p)]
      : []),
  ];
}

function buildAssignmentProfileOptions(
  profiles: readonly ProfileDef[],
  savedPrimary: string,
  selectedPrimary: string,
  upsertsBlocked: boolean,
) {
  const unmanaged = { value: "", label: "Unmanaged" };
  const noneOption = { value: NONE_PROFILE, label: NONE_PROFILE_LABEL };
  if (upsertsBlocked) {
    if (!selectedPrimary) return [unmanaged];
    if (selectedPrimary === NONE_PROFILE) return [unmanaged, noneOption];
    const profile = profiles.find((p) => p.id === selectedPrimary);
    return [unmanaged, profile ? profileChoice(profile) : { value: selectedPrimary, label: escapeControl(selectedPrimary) }];
  }
  return [unmanaged, noneOption, ...profileChoices(profiles, [savedPrimary, selectedPrimary])];
}

function NetworkAssignmentRestrictions({
  isWan,
  isDisabled,
  isRouted,
  redirectsVpn,
  canSelectUnmanagedToClear,
  needsReconfirm,
  reconfirmPrimary,
  reconfirmAdditional,
  confirm,
  profiles,
}: Readonly<{
  /** Confirms the saved assignments as they are. Left out while they are being edited. */
  confirm: ReactNode;
  isWan: boolean;
  isDisabled: boolean;
  isRouted: boolean;
  /** A VPN whose DNS Picket redirects. */
  redirectsVpn: boolean;
  canSelectUnmanagedToClear: boolean;
  needsReconfirm: boolean;
  reconfirmPrimary: BindingView | undefined;
  reconfirmAdditional: readonly BindingView[];
  profiles: readonly ProfileDef[];
}>) {
  return (
    <>
      {isWan && (
        <Note title="WAN network cannot be assigned">
          <p>
            WAN networks carry upstream traffic and do not serve local clients; Core refuses DNS profile assignments on
            WAN networks.
            {canSelectUnmanagedToClear ? " Existing inactive assignments can still be removed by selecting Unmanaged." : ""}
          </p>
        </Note>
      )}
      {!isWan && isDisabled && (
        <Note title="Disabled network cannot be assigned">
          <p>
            This network is disabled in UniFi; Core refuses creating or reconfirming DNS profile assignments while it is
            disabled.
            {canSelectUnmanagedToClear ? " Existing assignments can still be removed by selecting Unmanaged." : ""}
          </p>
        </Note>
      )}
      {!isWan && !isDisabled && isRouted && (
        <Note title="VPN network">
          {redirectsVpn ? (
            <>
              <p>
                The default profile applies to the whole VPN network. There are no settings per device, no temporary
                allows and no destination access. Without a profile, ordinary DNS to the gateway and the internet stays
                blocked.
              </p>
              <p>
                UniFi can delete this VPN only once Picket&apos;s redirect is gone: select Unmanaged here first, and wait
                until the redirect is removed.
              </p>
            </>
          ) : (
            <p>
              Picket doesn&apos;t redirect the DNS of this kind of VPN, so ordinary DNS stays blocked on it, with a
              profile too. Destination access isn&apos;t available either.
            </p>
          )}
        </Note>
      )}
      {needsReconfirm && (
        <Note severity="warning" title="Controller changed — confirmation required">
          <p>
            Saved assignments from the previous controller are paused until confirmed under the current controller
            generation.
            {reconfirmPrimary ? (
              <>
                {" "}
                Default profile: <strong>{profileDisplayName(profiles, reconfirmPrimary.profile)}</strong>.
              </>
            ) : null}
            {reconfirmAdditional.length > 0 ? (
              <>
                {" "}
                Additional profiles:{" "}
                <strong>{reconfirmAdditional.map((b) => profileDisplayName(profiles, b.profile)).join(", ")}</strong>.
              </>
            ) : null}
          </p>
          {confirm}
        </Note>
      )}
    </>
  );
}

function NetworkAdditionalProfiles({
  profiles, existingAdditional, draftPrimary, draftAdditional, removalOnly, onChange,
}: Readonly<{
  profiles: readonly ProfileDef[];
  existingAdditional: readonly BindingView[];
  draftPrimary: string;
  draftAdditional: readonly string[];
  removalOnly: boolean;
  onChange: (ids: string[]) => void;
}>) {
  const orphaned = !draftPrimary;
  const label = orphaned
    ? "Saved additional profiles (inactive without default profile)"
    : "Additional profiles";
  const saved = existingAdditional.map((b) => b.profile);
  const selected = new Set([...saved, ...draftAdditional]);
  const options = removalOnly
    ? [...selected].map((value) => {
        const profile = profiles.find((p) => p.id === value);
        const binding = orphaned && existingAdditional.find((b) => b.profile === value);
        return {
          ...(profile ? profileChoice(profile) : { value, label: escapeControl(value) }),
          detail: binding && <small className="amber">{bindingStateLabel(binding.state)}</small>,
        };
      })
    : profileChoices(profiles, [...selected]);
  const choices = options.filter(({ value }) => value !== draftPrimary);

  if (!choices.length) return null;
  return (
    <Field
      label={label}
      help="Other profiles devices on this network can request by name, in the DoH URL or the DoT server name."
    >
      {orphaned && (
        <p>
          These additional profiles are inactive until a default profile is assigned. Deselect a profile to remove it,
          or select a default profile above.
        </p>
      )}
      <MultiChoice
        label={label}
        noun="profiles"
        options={choices}
        value={draftAdditional.filter((id) => id !== draftPrimary)}
        // Keep the hidden selection in the draft in case the default change is undone.
        onChange={(ids) => onChange(draftAdditional.includes(draftPrimary) ? [...ids, draftPrimary] : ids)}
      />
    </Field>
  );
}

interface Assignment {
  primary: string;
  additional: string[];
}

interface AssignmentDraft extends Assignment {
  /** The saved assignment the draft was edited from. */
  base: Assignment;
}

/** Whether the draft and someone else each changed the default profile, to different ones. */
function primaryChangedTwice(draft: AssignmentDraft, savedPrimary: string): boolean {
  return draft.primary !== draft.base.primary && savedPrimary !== draft.base.primary && draft.primary !== savedPrimary;
}

/** The saved assignment with only the draft's own changes over it. */
function assignmentOver(draft: AssignmentDraft | null, saved: Assignment): Assignment {
  if (draft === null) return saved;
  const { base } = draft;
  const kept = saved.additional.filter((p) => draft.additional.includes(p) || !base.additional.includes(p));
  const primary = draft.primary === base.primary ? saved.primary : draft.primary;
  // One made the default elsewhere needs no adding.
  const added = draft.additional.filter(
    (p) => !base.additional.includes(p) && !saved.additional.includes(p) && !(p === primary && p === saved.primary),
  );
  return { primary, additional: [...kept, ...added] };
}

function NetworkAssignmentEditor({
  network,
  primary,
  existingAdditional,
  profiles,
  profilesStatus,
  assignmentsStale,
}: Readonly<{
  network: NetworkView;
  primary: BindingView | undefined;
  existingAdditional: BindingView[];
  profiles: ProfileDef[];
  profilesStatus: QueryStatus;
  assignmentsStale: boolean;
}>) {
  const { notify } = useLiveSession();
  const saveMutation = useSaveBindings();

  const isWan = network.purpose === "wan";
  const isDisabled = !network.enabled;
  const isRouted = isRoutedNetworkPurpose(network.purpose);
  const upsertsBlocked = isWan || isDisabled || profilesStatus !== "success";

  const savedPrimary = primary?.profile ?? "";
  const savedAdditional = useMemo(
    () => existingAdditional.map((b) => b.profile).toSorted((a, b) => a.localeCompare(b)),
    [existingAdditional],
  );
  const [draft, setDraft] = useState<AssignmentDraft | null>(null);
  const saved: Assignment = { primary: savedPrimary, additional: savedAdditional };
  const primaryConflict = draft !== null && primaryChangedTwice(draft, savedPrimary);
  /**
   * An assignment changed back to the saved one is no draft: it follows what is saved from then on.
   * Any other draft starts again from what is saved now, which it was shown over, but for a default
   * profile both people changed: that conflict stays until a default is chosen again.
   */
  function editDraft(primaryProfile: string, additional: string[]) {
    const unchanged = primaryProfile === savedPrimary && sameSortedStrings(additional, savedAdditional);
    const basePrimary = primaryConflict && primaryProfile === draft.primary ? draft.base.primary : savedPrimary;
    setDraft(unchanged ? null : { base: { ...saved, primary: basePrimary }, primary: primaryProfile, additional });
    setConfirmError("");
  }
  const [confirmError, setConfirmError] = useState("");

  const { primary: draftPrimary, additional: draftAdditional } = useMemo(
    () => assignmentOver(draft, { primary: savedPrimary, additional: savedAdditional }),
    [draft, savedPrimary, savedAdditional],
  );

  const reconfirmPrimary = primary?.state === "controller_changed" ? primary : undefined;
  const reconfirmAdditional = useMemo(
    () => existingAdditional.filter((b) => b.state === "controller_changed"),
    [existingAdditional],
  );
  const needsReconfirm = !upsertsBlocked && (Boolean(reconfirmPrimary) || reconfirmAdditional.length > 0);
  const hasLocalEdits = draftPrimary !== savedPrimary || !sameSortedStrings(draftAdditional, savedAdditional);

  const changes = useMemo(
    () =>
      buildBindingChanges({
        edge: network.edge,
        networkId: network.id ?? "",
        generation: network.generation,
        reconfirm: needsReconfirm,
        primary,
        existingAdditional,
        draftPrimary,
        draftAdditional,
      }),
    [network.edge, network.id, network.generation, needsReconfirm, primary, existingAdditional, draftPrimary, draftAdditional],
  );
  const hasUpserts = (changes.upsert?.length ?? 0) > 0;
  const hasDeletes = (changes.delete?.length ?? 0) > 0;
  const missingUpsert = changes.upsert?.some(
    (u) => u.profile !== NONE_PROFILE && !profiles.some((p) => p.id === u.profile),
  );
  const hasChanges = !assignmentsStale && !primaryConflict && (hasUpserts ? !upsertsBlocked && !missingUpsert : hasDeletes);

  async function save() {
    try {
      await saveMutation.mutateAsync(changes);
    } catch (e) {
      throw assignmentError(e);
    }
    setDraft(null);
    setConfirmError("");
    notify(hasLocalEdits ? "Network assignment saved" : "Network assignment confirmed");
  }

  const profileOptions = buildAssignmentProfileOptions(profiles, savedPrimary, draftPrimary, upsertsBlocked);
  const canSelectUnmanagedToClear = upsertsBlocked && Boolean(primary);
  const canClearOrphanedAdditional = !primary && !draftPrimary && existingAdditional.length > 0;
  const choiceDisabled = profilesStatus === "pending" || (upsertsBlocked && !canSelectUnmanagedToClear);

  return (
    <Section title="Profiles">
      <InlineEdit
        dirty={hasLocalEdits}
        submitDisabled={!hasChanges}
        submit={needsReconfirm ? "Save and confirm assignment" : "Save assignment"}
        cancel={() => setDraft(null)}
        saving={saveMutation.isPending}
        apply={save}
      >
        <NetworkAssignmentRestrictions
          isWan={isWan}
          isDisabled={isDisabled}
          isRouted={isRouted}
          redirectsVpn={Boolean(network.vpn)}
          canSelectUnmanagedToClear={canSelectUnmanagedToClear}
          needsReconfirm={needsReconfirm}
          reconfirmPrimary={reconfirmPrimary}
          reconfirmAdditional={reconfirmAdditional}
          confirm={
            !hasLocalEdits && (
              <div className="live-banner-actions">
                <button
                  type="button"
                  className="action primary"
                  disabled={!hasChanges || saveMutation.isPending}
                  onClick={() => {
                    setConfirmError("");
                    save().catch((e: unknown) => setConfirmError(errorMessage(e)));
                  }}
                >
                  {saveMutation.isPending ? "Confirming…" : "Confirm assignment"}
                </button>
              </div>
            )
          }
          profiles={profiles}
        />
        {confirmError && (
          <div role="alert">
            <Note severity="warning" title="Could not confirm the assignment">
              <p>{confirmError}</p>
            </Note>
          </div>
        )}

        {primaryConflict && (
          <div role="alert">
            <Note severity="warning" title="Default profile changed elsewhere">
              <p>
                You chose <strong>{profileDisplayName(profiles, draftPrimary)}</strong>, but someone has since saved{" "}
                <strong>{profileDisplayName(profiles, savedPrimary)}</strong>. Choose which one to keep before you save.
              </p>
              <div className="live-conflict-actions">
                <button type="button" className="action secondary" onClick={() => editDraft(savedPrimary, draftAdditional)}>
                  Use {profileDisplayName(profiles, savedPrimary)}
                </button>
                <button
                  type="button"
                  className="action primary"
                  onClick={() => setDraft({ base: saved, primary: draftPrimary, additional: draftAdditional })}
                >
                  Keep {profileDisplayName(profiles, draftPrimary)}
                </button>
              </div>
            </Note>
          </div>
        )}
        {!primary && !draftPrimary && draftAdditional.some((p) => !savedAdditional.includes(p)) && (
          <p role="alert">
            This network no longer has a default profile. Choose one to save the additional profiles you picked, or cancel.
          </p>
        )}
        {!upsertsBlocked && missingUpsert && (
          <p role="alert">Replace or remove missing profiles before you save this assignment.</p>
        )}
        {profilesStatus === "pending" && <output className="sr" data-settings-loading="true">Loading profiles…</output>}
          <Field
            label="Default profile"
            help="Devices on this network use it, unless they have a profile of their own. None refuses the DNS of the others. Unmanaged: Picket doesn’t redirect or answer the network’s DNS."
          >
            <Choice
              label="Default profile"
              value={draftPrimary}
              options={profileOptions}
              disabled={choiceDisabled}
              onChange={(v) => {
                if (upsertsBlocked && v !== "") return;
                // Unmanaged removes the additional profiles with the saved default, so the draft can keep them
                // for the way back.
                editDraft(v, v || primary ? draftAdditional : []);
              }}
            />
          </Field>

          <NetworkAssignmentImpactHelp
            draftPrimary={draftPrimary}
            draftAdditional={draftAdditional}
            primary={primary}
            existingAdditional={existingAdditional}
            profiles={profiles}
          />

          {profilesStatus === "pending" && draftPrimary && !isWan && !isDisabled && (
            <Loading layout="fields" rows={1}>Loading additional profiles…</Loading>
          )}
          {(canClearOrphanedAdditional || (draftPrimary && !isWan && !isDisabled && profilesStatus !== "pending")) && (
            <NetworkAdditionalProfiles
              profiles={profiles}
              existingAdditional={existingAdditional}
              removalOnly={upsertsBlocked || !draftPrimary}
              draftPrimary={draftPrimary}
              draftAdditional={draftAdditional}
              onChange={(ids) => editDraft(draftPrimary, ids)}
            />
          )}
      </InlineEdit>
    </Section>
  );
}

type PolicyFields = Required<NetworkPolicy>;

interface NetworkPolicyDraft {
  /** The saved policy the edits started from, exactly as Core gave it. */
  base: NetworkPolicy;
  fields: PolicyFields;
}

function policyFields(policy: NetworkPolicy): PolicyFields {
  return {
    network: policy.network,
    destination: policy.destination ?? "off",
    add_entries: policy.add_entries ?? true,
    granularity: policy.granularity ?? "per_device",
    on_full: policy.on_full ?? "reply_anyway",
    confirm_before_answer: policy.confirm_before_answer ?? false,
  };
}

/** Resets the settings that the others make irrelevant. */
function normalizePolicy(p: PolicyFields): PolicyFields {
  const entries = p.destination !== "off" && p.add_entries;
  const enforcing = entries && p.destination === "enforce";
  const confirm = enforcing && p.confirm_before_answer;
  return {
    network: p.network,
    destination: p.destination,
    add_entries: p.destination === "off" || p.add_entries,
    granularity: entries ? p.granularity : "per_device",
    on_full: enforcing && !confirm ? p.on_full : "reply_anyway",
    confirm_before_answer: confirm,
  };
}

/** Whether the form shows this setting, so that the draft can hold an edit of it. */
function applies(key: keyof PolicyFields, p: PolicyFields): boolean {
  if (key === "destination") return true;
  if (p.destination === "off") return false;
  if (key === "add_entries") return true;
  if (!p.add_entries) return false;
  if (key === "granularity") return true;
  return p.destination === "enforce" && (key === "confirm_before_answer" || !p.confirm_before_answer);
}

/**
 * The saved policy with the draft's edited settings over it. Settings nobody edited stay as saved, unless the
 * edits change what they depend on.
 */
function policyOver(draft: NetworkPolicyDraft, saved: PolicyFields): PolicyFields {
  const base = policyFields(draft.base);
  const edited = Object.entries(draft.fields).filter(([name, value]) => {
    const key = name as keyof PolicyFields;
    return value !== base[key] && applies(key, draft.fields);
  });
  const merged: PolicyFields = { ...saved, ...Object.fromEntries(edited) };
  const changesDependents =
    merged.destination === "off" ||
    merged.destination !== saved.destination ||
    merged.add_entries !== saved.add_entries ||
    merged.confirm_before_answer !== saved.confirm_before_answer;
  return changesDependents ? normalizePolicy(merged) : merged;
}

/**
 * The draft as far as it still counts, and as far as it holds something to save. It can differ only in settings that
 * don't apply, such as a confirmation chosen before a switch to Monitor. It is kept then for the switch back, but
 * holds nothing to save, and gives way to a policy saved since.
 */
function draftState(draft: NetworkPolicyDraft | null, saved: PolicyFields) {
  if (!draft) return { current: null, unsaved: null };
  const base = policyFields(draft.base);
  if (!sameJson(normalizePolicy(draft.fields), normalizePolicy(base))) return { current: draft, unsaved: draft };
  return { current: sameJson(base, saved) ? draft : null, unsaved: null };
}

function describePolicy(p: PolicyFields): string {
  const full = p.destination !== "off" && p.on_full === "servfail" ? " · SERVFAIL when set is full" : "";
  return `Firewall: ${formatFirewallSummary(p)}${full}`;
}

/**
 * What entries off means here. A network of the same gateway with the gateway-wide scope still opens
 * destinations for this one.
 */
function EntriesOffNote({ policyRow, policies }: Readonly<{ policyRow: PolicyRow; policies: readonly PolicyRow[] }>) {
  const others = policies.filter((row) => {
    const p = policyFields(row.policy);
    return (
      row.edge === policyRow.edge &&
      row.network !== policyRow.network &&
      !row.suspended &&
      p.destination !== "off" &&
      p.add_entries &&
      p.granularity === "global"
    );
  });
  if (others.length === 0) {
    return <p>DNS answers will not open destination firewall access for devices on this network.</p>;
  }
  const all = others.map((row) => escapeControl(row.name || row.network));
  const names = [all.slice(0, -1).join(", "), ...all.slice(-1)].filter(Boolean).join(" and ");
  return (
    <p>
      Answers given on this network will not open destination firewall access. Answers given on {names} still open it
      for devices on this network, because the scope there is “{formatFirewallGranularity("global")}”.
    </p>
  );
}

function NetworkPolicyEditor({
  policyRow,
  policies,
  stale,
  onReload,
  go,
}: Readonly<{ policyRow: PolicyRow; policies: readonly PolicyRow[]; stale: boolean; onReload: () => Promise<void>; go: Go }>) {
  const { notify } = useLiveSession();
  const savePolicy = useSaveNetworkPolicy();
  const saved = policyFields(policyRow.policy);

  const [draft, setDraft] = useState<NetworkPolicyDraft | null>(null);
  const [conflict, setConflict] = useState(false);
  const [reloading, setReloading] = useState(false);
  const [reloadError, setReloadError] = useState("");
  const [actionError, setActionError] = useState("");

  const canFullEdit = policyRow.editable && !policyRow.off_only;
  const canTurnOffOnly = policyRow.editable && policyRow.off_only;
  const savedIsDefault = isDefaultNetworkPolicy(saved);
  const { current, unsaved } = draftState(draft, saved);
  const edits = canFullEdit ? unsaved : null;

  function resetDraft() {
    setDraft(null);
    setConflict(false);
    setReloadError("");
    setActionError("");
  }

  function patchDraft(patch: Partial<PolicyFields>) {
    if (!canFullEdit) return;
    const base = current?.base ?? policyRow.policy;
    const fields = { ...(current?.fields ?? saved), ...patch };
    if (sameJson(normalizePolicy(fields), normalizePolicy(policyFields(base)))) {
      setConflict(false);
      setReloadError("");
    }
    setActionError("");
    setDraft({ base, fields });
  }

  const {
    destination,
    add_entries: addEntries,
    granularity,
    on_full: onFull,
    confirm_before_answer: confirmBeforeAnswer,
  } = current?.fields ?? saved;

  const hasLocalEdits = edits !== null;
  const needsReconfirm = Boolean(policyRow.suspended) && canFullEdit;

  async function savePolicyPayload(base: NetworkPolicy, policy: NetworkPolicy, successNotice: string) {
    if (!policyRow.generation) {
      throw new Error("Controller generation is unavailable for this network.");
    }
    setActionError("");
    try {
      await savePolicy.mutateAsync({ edge: policyRow.edge, generation: policyRow.generation, base, policy });
      resetDraft();
      notify(successNotice);
    } catch (e) {
      if (edits && isIntentChangedError(e)) {
        setConflict(true);
        await reloadPolicy();
      }
      throw new Error(mapWriteError(e).message, { cause: e });
    }
  }

  async function reloadPolicy(): Promise<boolean> {
    setReloading(true);
    setReloadError("");
    try {
      await onReload();
      return true;
    } catch (e) {
      setReloadError(errorMessage(e));
      return false;
    } finally {
      setReloading(false);
    }
  }

  async function handleSave() {
    await savePolicyPayload(
      edits?.base ?? policyRow.policy,
      edits ? policyOver(edits, policyFields(edits.base)) : saved,
      needsReconfirm && !hasLocalEdits ? "Network policy confirmed" : "Network policy saved",
    );
  }

  async function runAction(action: () => Promise<void>) {
    setActionError("");
    try {
      await action();
    } catch (e) {
      setActionError(errorMessage(e));
    }
  }

  const handleTurnOff = () =>
    savePolicyPayload(
      policyRow.policy,
      policyFields({ network: policyRow.network }),
      "Network policy turned off",
    );

  return (
    <Section
      title="Destination firewall"
      action={policyRow.policy.destination && policyRow.policy.destination !== "off" && <HeaderLink link={go.link("settings", "firewall")} label="Grace after DNS expiry" />}
    >
      {policyRow.suspended && (
        <Note severity="warning" title="Policy suspended">
          <p>
            {escapeControl(policyRow.suspended)} Saved firewall settings are inactive until confirmed under
            the current controller generation.
          </p>
          {canFullEdit && !hasLocalEdits && (
            <div className="live-banner-actions">
              <button
                type="button"
                className="action primary"
                disabled={stale || savePolicy.isPending}
                onClick={() => void runAction(handleSave)}
              >
                {savePolicy.isPending ? "Confirming…" : "Confirm policy"}
              </button>
            </div>
          )}
        </Note>
      )}
      {!policyRow.editable && (
        <Note title="Policy read-only">
          <p>{escapeControl(policyRow.reason || "This network’s policy cannot be edited right now.")}</p>
        </Note>
      )}
      {canTurnOffOnly && (
        <Note severity="warning" title="Policy can only be turned off">
          <p>{escapeControl(policyRow.reason || "This network’s saved policy can only be cleared to off.")}</p>
          {!savedIsDefault && (
            <div className="live-banner-actions">
              <button
                type="button"
                className="action secondary"
                disabled={savePolicy.isPending}
                onClick={() => void runAction(handleTurnOff)}
              >
                {savePolicy.isPending ? "Turning off…" : "Turn policy off"}
              </button>
            </div>
          )}
        </Note>
      )}
      {canFullEdit && policyRow.reason && (
        <Note severity="warning" title="Controller limitation">
          <p>{escapeControl(policyRow.reason)}</p>
        </Note>
      )}
      {actionError && (
        <div role="alert">
          <Note severity="warning" title="Policy update failed">
            <p>{actionError}</p>
          </Note>
        </div>
      )}
      {conflict && edits && (
        <EntityConflictBanner
          title="Network policy changed elsewhere"
          message={
            stale || reloading
              ? "Someone saved this network’s policy after you started editing. Your edits are kept."
              : `Someone saved this network’s policy after you started editing. Now saved: ${describePolicy(saved)}. With your edits over it: ${describePolicy(policyOver(edits, saved))}.`
          }
          busy={stale || savePolicy.isPending}
          reloading={reloading}
          reloadError={reloadError}
          onReload={() => void reloadPolicy().then((loaded) => loaded && resetDraft())}
          onOverwrite={() =>
            void runAction(() =>
              savePolicyPayload(policyRow.policy, policyOver(edits, saved), "Network policy saved"),
            )
          }
        />
      )}
      <InlineEdit
        dirty={hasLocalEdits}
        unsaved={hasLocalEdits}
        cancel={resetDraft}
        submitDisabled={stale}
        saving={savePolicy.isPending || reloading}
        apply={handleSave}
        submit={needsReconfirm ? "Save and confirm policy" : "Save policy"}
      >
        <fieldset disabled={!canFullEdit}>
          <Field label="Destination firewall" help="Lets devices reach only addresses that a DNS answer gave them. Monitor counts what would be blocked. Enforce relies on UniFi blocking the network, and opens the allowed addresses.">
            <Choice
              label="Destination firewall"
              value={destination}
              disabled={!canFullEdit}
              options={options(FW_MODE)}
              onChange={(v) => patchDraft({ destination: v === "enforce" || v === "monitor" ? v : "off" })}
            />
            {policyRow.enforce_warning && <small>{policyRow.enforce_warning}</small>}
          </Field>
          {destination !== "off" && (
            <>
              <Toggle
                label="Admit entries from DNS answers"
                help="Each allowed DNS answer opens its addresses for as long as the answer is valid."
                value={addEntries}
                onChange={(next) => patchDraft({ add_entries: next })}
              />
              {addEntries ? (
                <>
                  <Field label="Scope">
                    <Choice
                      label="Firewall scope"
                      value={granularity}
                      disabled={!canFullEdit}
                      options={options(FW_GRANULARITY)}
                      onChange={(v) => patchDraft({ granularity: v === "global" ? "global" : "per_device" })}
                    />
                    <small>
                      {granularity === "global"
                        ? "Shared across all devices on this gateway: any device can reach an address once one device resolves it."
                        : "Limits access to the requesting device’s known addresses."}
                    </small>
                  </Field>
                  {destination === "enforce" && (
                    <>
                      <Toggle
                        label="Confirm before answering (Enforce)"
                        help="Holds the answer until the firewall has opened its addresses, so that the first connection works."
                        value={confirmBeforeAnswer}
                        onChange={(v) => patchDraft({ confirm_before_answer: v })}
                      />
                      {confirmBeforeAnswer ? (
                        <p>Returns SERVFAIL if any address cannot be confirmed, including when the set is full.</p>
                      ) : (
                        <Field label="When set is full" help="What a device gets when the firewall can take no more addresses: the answer although its address stays closed, or SERVFAIL.">
                          <Choice
                            label="When set is full"
                            value={onFull}
                            disabled={!canFullEdit}
                            options={options(FW_ON_FULL)}
                            onChange={(v) => patchDraft({ on_full: v === "servfail" ? "servfail" : "reply_anyway" })}
                          />
                        </Field>
                      )}
                    </>
                  )}
                </>
              ) : (
                <EntriesOffNote policyRow={policyRow} policies={policies} />
              )}
            </>
          )}
        </fieldset>
      </InlineEdit>
    </Section>
  );
}

type HelperFamilyStatus = NonNullable<NonNullable<PolicyRow["status"]>["families"]>[number];

function HelperFamilyCard({ fam }: Readonly<{ fam: HelperFamilyStatus }>) {
  return (
    <div className="live-card">
      <FactList
        rows={[
          { label: "Family", value: (fam.family ?? "ipv4").toUpperCase() },
          {
            label: "DNS interception",
            value: (
              <>
                {dnsStateLabel(fam.dns)}
                {fam.dns_reason ? ` · ${escapeControl(fam.dns_reason)}` : ""}
              </>
            ),
          },
          ...(fam.target ? [{ label: "Verified listener", value: <code>{escapeControl(fam.target)}</code> }] : []),
          {
            label: "Destination firewall",
            value: (
              <>
                {destinationStateLabel(fam.destination)}
                {fam.destination_reason ? ` · ${escapeControl(fam.destination_reason)}` : ""}
              </>
            ),
          },
        ]}
      />
    </div>
  );
}

function HelperVerificationSection({
  policyRow,
  protection,
}: Readonly<{
  policyRow: PolicyRow;
  protection: NetworkProtectionSummary;
}>) {
  const status = policyRow.status;
  const effectiveDest = policyRow.suspended ? "off" : (policyRow.policy.destination ?? "off");

  if (!policyRow.redirect && effectiveDest === "off" && !status) return null;

  return (
    <Section title="Gateway helper verification">
      <p>
        Overall protection: <State tone={protection.tone}>{protection.label}</State>
        {policyRow.status_at ? (
          <>
            {" "}
            · Checked {relativeTime(policyRow.status_at)} ({timestamp(policyRow.status_at)})
          </>
        ) : null}
      </p>
      {protection.helperIssue && (
        <Note severity={protection.tone === "red" ? "critical" : "warning"} title="Verification incomplete">
          <p>{escapeControl(protection.helperIssue)}</p>
        </Note>
      )}
      {protection.missingHelperFamilies.length > 0 && status && (
        <Note severity="warning" title="Required address family unverified">
          <p>
            Missing verified helper coverage for{" "}
            <strong>{protection.missingHelperFamilies.map((f) => f.toUpperCase()).join(", ")}</strong>.
          </p>
        </Note>
      )}
      {!status ? (
        <p>
          No helper verification report matches the current configuration yet. Controller NAT rules alone do not prove
          that gateway traffic reaches Picket.
        </p>
      ) : (
        <>
          <FactList
            rows={[
              ...(status.interface ? [{ label: "Verified interface", value: <code>{escapeControl(status.interface)}</code> }] : []),
              ...(status.ingress_reason ? [{ label: "Ingress status", value: escapeControl(status.ingress_reason) }] : []),
              { label: "Required DNS families", value: policyRow.redirect ? "IPv4 redirect, IPv6 reject" : "None" },
            ]}
          />
          {(status.families ?? []).map((fam, idx) => (
            <HelperFamilyCard key={`${fam.family ?? "unknown"}:${idx}`} fam={fam} />
          ))}
        </>
      )}
    </Section>
  );
}

function NatRuleCard({
  rule,
  dismissPending,
  onDismiss,
}: Readonly<{
  rule: NatRuleView;
  dismissPending: boolean;
  onDismiss: (marker: string) => Promise<void>;
}>) {
  const cleanupKind = cleanupOwnershipKind(rule);
  const manualDismiss = cleanupKind === "manual_dismissible";
  const manualUnmarked = cleanupKind === "manual_unmarked";
  const autoCleanup = cleanupKind === "automatic";
  const rows: FactRow[] = [
    { label: "Family", value: (rule.family ?? "ipv4").toUpperCase() },
    { label: "Controller state", value: natStateLabel(rule.state) },
    ...(rule.rule_description ? [{ label: "Rule", value: <code>{escapeControl(rule.rule_description)}</code> }] : []),
    ...(rule.rule_id ? [{ label: "Rule ID", value: <CopyValue label="Copy rule ID" value={rule.rule_id} /> }] : []),
    ...(rule.target ? [{ label: "Target", value: <code>{escapeControl(rule.target)}</code> }] : []),
    ...(rule.at ? [{ label: "Reported", value: timestamp(new Date(rule.at * 1000).toISOString()) }] : []),
    ...(rule.conflicts && rule.conflicts.length > 0
      ? [{ label: "Conflicting rules", value: rule.conflicts.map(escapeControl).join(", ") }]
      : []),
    ...(rule.drift ? [{ label: "Drift", value: <State tone="amber">Controller rule drifted</State> }] : []),
  ];

  return (
    <div className="live-card">
      <FactList rows={rows} />
      {rule.repaired && (
        <Note
          severity={rule.repaired.fully_verified ? undefined : "warning"}
          title={rule.repaired.fully_verified ? "Redirect repaired and verified" : "Redirect repair unverified"}
        >
          <p>
            Detected {rule.repaired.detected_at ? timestamp(rule.repaired.detected_at) : "recently"}
            {rule.repaired.verified_at ? <> · Verified {timestamp(rule.repaired.verified_at)}</> : null}.{" "}
            {rule.repaired.uninterrupted_protection
              ? "Gateway firewall blocked direct DNS throughout the repair."
              : "Uninterrupted protection could not be verified during the gap."}
          </p>
        </Note>
      )}
      {rule.error?.detail && (
        <p className="field-error">
          {rule.error.code ? `${escapeControl(rule.error.code)}: ` : ""}
          {escapeControl(rule.error.detail)}
        </p>
      )}
      {autoCleanup && (
        <p>
          <State tone="amber">Removing automatically</State> Picket still owns this rule on the controller and will
          remove it automatically; manual dismissal is unavailable while owned.
        </p>
      )}
      {manualUnmarked && (
        <p>
          <State tone="amber">Manual cleanup</State> Core cannot prove ownership of this rule on the current controller,
          and no cleanup marker is recorded for manual dismissal here. Remove the rule directly in UniFi if it is still
          present.
        </p>
      )}
      {manualDismiss && rule.marker && (
        <div className="live-banner-actions">
          <Action
            label="Dismiss cleanup rule"
            title="Dismiss manual cleanup rule?"
            submit="Dismiss cleanup rule"
            apply={() => onDismiss(rule.marker as string)}
          >
            <p>
              Core can no longer prove ownership of this UniFi NAT rule
              {rule.rule_description ? (
                <>
                  {" "}
                  (<code>{escapeControl(rule.rule_description)}</code>)
                </>
              ) : null}
              .
            </p>
            <p>
              Remove the rule manually in UniFi if it still exists. Dismissing removes Core’s cleanup record; if Core
              regained ownership meanwhile, dismissal will be refused.
            </p>
          </Action>
          {dismissPending ? <small>Updating…</small> : null}
        </div>
      )}
    </div>
  );
}

function NetworkAlertsSection({ alerts, go }: Readonly<{ alerts: readonly Alert[]; go: Go }>) {
  const page = useListPage(alerts, "alerts");
  if (alerts.length === 0) return null;
  return (
    <Section title="Open alerts">
      {page.items.map((a) => (
        <LinkRow
          key={a.id}
          go={go}
          page="alerts"
          id={String(a.id)}
          label={escapeControl(a.title)}
          meta={alertSeverityMeta(a.severity)}
          icon={<AlertIcon severity={asSeverity(a.severity)} state={a.state} size={16} />}
        />
      ))}
      {page.pager}
    </Section>
  );
}

function NetworkRelatedSection({
  edge,
  gatewayLabel,
  gatewayRemoved,
  primary,
  additional,
  profiles,
  profilesStatus,
  clients,
  go,
}: Readonly<{
  edge: string;
  gatewayLabel: string;
  gatewayRemoved: boolean;
  primary: BindingView | undefined;
  additional: readonly BindingView[];
  profiles: readonly ProfileDef[];
  profilesStatus: QueryStatus;
  clients: readonly UnifiClientView[];
  go: Go;
}>) {
  const [showAllClients, setShowAllClients] = useState(false);
  const profileIds = useMemo(
    () => new Set(profiles.map((p) => p.id).filter((id): id is string => Boolean(id))),
    [profiles],
  );
  const assignedProfiles = primary && primary.profile !== NONE_PROFILE ? [primary, ...additional] : additional;
  const visibleClients = showAllClients ? clients : clients.slice(0, RELATED_CLIENTS_LIMIT);

  return (
    <Section title="Related">
      {gatewayRemoved ? (
        <p>
          Gateway <strong>{escapeControl(gatewayLabel)}</strong> (<code>{escapeControl(edge)}</code>) has been removed
          from Core.
        </p>
      ) : (
        <LinkRow
          go={go}
          page="unifi"
          id={edge}
          label={escapeControl(gatewayLabel)}
          meta="Gateway"
          icon={<Router size={16} />}
        />
      )}

      {assignedProfiles.length > 0 && profilesStatus === "pending" && (
        <Loading rows={assignedProfiles.length}>Loading profiles…</Loading>
      )}
      {assignedProfiles.length > 0 && profilesStatus === "error" && profiles.length === 0 && <p>Profiles unavailable.</p>}
      {assignedProfiles.map((binding) => {
        const role =
          (binding.additional ? "Additional profile" : "Default profile") +
          (binding.state === "active" ? "" : ` · ${bindingStateLabel(binding.state)}`);
        if (!profileIds.has(binding.profile)) {
          return profilesStatus === "success" && (
            <p key={binding.id}>
              {role} <code>{escapeControl(binding.profile)}</code> is no longer present in Core.
            </p>
          );
        }
        return (
          <LinkRow
            key={binding.id}
            go={go}
            page="profiles"
            id={binding.profile}
            label={<ProfileNames ids={[binding.profile]} profiles={profiles} />}
            meta={role}
            icon={<ShieldCheck size={16} />}
          />
        );
      })}

      {visibleClients.map((c) => (
        <LinkRow
          key={unifiClientRowId(c)}
          go={go}
          page="clients"
          id={unifiClientRowId(c)}
          label={escapeControl(c.name || c.hostname || c.ips?.[0] || c.mac || c.id || "")}
          meta="Client device"
          icon={<MonitorSmartphone size={16} />}
        />
      ))}

      {clients.length > RELATED_CLIENTS_LIMIT && (
        <button type="button" className="text-link" onClick={() => setShowAllClients((v) => !v)}>
          {showAllClients
            ? `Show first ${RELATED_CLIENTS_LIMIT} clients`
            : `Show all ${fmt(clients.length)} clients`}
        </button>
      )}
    </Section>
  );
}

function NetworkInspectorIdentityState({
  network,
  gatewayRemoved,
  networkAbsent,
  networksPending,
}: Readonly<{
  network: NetworkView | undefined;
  gatewayRemoved: boolean;
  networkAbsent: boolean;
  networksPending: boolean;
}>) {
  if (network) {
    const disabled = network.enabled === false;
    return (
      <>
        {disabled && <DisabledMark />}
        {network.vlan != null && <>{disabled && " · "}VLAN {network.vlan}</>}
      </>
    );
  }
  if (gatewayRemoved) return <State tone="amber">Gateway removed</State>;
  if (networkAbsent) return <State tone="amber">Not in current inventory</State>;
  if (networksPending) return <Loading layout="text">Loading inventory…</Loading>;
  return <State tone="red">Inventory unavailable</State>;
}

function buildNetworkInspectorFacts(params: {
  networkId: string;
  network: NetworkView | undefined;
  networksPending: boolean;
  primary: BindingView | undefined;
  additional: readonly BindingView[];
  policyRow: PolicyRow | undefined;
  edgeUnifi: UnifiEdgeStatus | undefined;
  protection: NetworkProtectionSummary;
  bindingsState: { pending: boolean; error: boolean; hasData: boolean };
}): FactRow[] {
  const {
    networkId,
    network,
    networksPending,
    primary,
    additional,
    policyRow,
    edgeUnifi,
    protection,
    bindingsState,
  } = params;
  const netSubnets = network?.subnets ?? [];
  const bindingsUnavailable = (bindingsState.pending || bindingsState.error) && !bindingsState.hasData;
  const statusBadge = bindingsUnavailable ? null : assignmentStatusBadge(primary, additional, edgeUnifi);

  return [
    { label: "Network ID", value: <CopyValue label="Copy network ID" value={networkId} /> },
    ...(network?.purpose ? [{ label: "Purpose", value: escapeControl(network.purpose) }] : []),
    ...(!network && networksPending ? loadingFacts(["Purpose", "VLAN", "Subnets"]) : []),
    ...(network ? [{ label: "VLAN", value: networkVlanLabel(network) }] : []),
    ...(network ? [{ label: "Subnets", value: netSubnets.length > 0 ? netSubnets.join(", ") : "—" }] : []),
    // What is assigned is on Settings and in Related. Here is only what keeps it from being in force.
    ...(statusBadge ? [{ label: "Profile assignment", value: <State tone={statusBadge.tone}>{statusBadge.label}</State> }] : []),
    ...(policyRow?.suspended ? [{ label: "Destination firewall", value: <State tone="amber">Suspended</State> }] : []),
    ...redirectVerificationFact(policyRow, protection, network),
  ];
}

/** Nothing while the redirect is proven: a network whose DNS is protected needs no row that says so. */
function redirectVerificationFact(
  policyRow: PolicyRow | undefined,
  protection: NetworkProtectionSummary,
  network: NetworkView | undefined,
): FactRow[] {
  const row = (value: ReactNode) => [{ label: "Redirect verification", value }];
  if (policyRow) {
    const proven = protection.verified && protectionDetailsAreFine(policyRow, protection);
    return proven ? [] : row(<ProtectionState summary={protection} />);
  }
  if (protection.loading || protection.needsAttention) return row(<ProtectionState summary={protection} />);
  // Core reports every network of a gateway but the WAN.
  return network?.purpose === "wan" ? [] : row(<State tone="amber">Not reported</State>);
}

function absentNetworkMessage(
  gatewayRemoved: boolean,
  edgeUnifi: UnifiEdgeStatus | undefined,
  hasProfile: boolean,
): string {
  if (gatewayRemoved) {
    return "The gateway that owned this network was removed from Core. Surviving cleanup rules and inactive bindings remain accessible here.";
  }
  if (edgeUnifi && !edgeUnifi.last_complete_read) {
    return "Core has not received a complete inventory read from this controller yet. Incomplete reads do not delete networks; inactive assignments can still be removed in Settings.";
  }
  if (hasProfile) {
    return "UniFi doesn't list this network now, so DNS on it is refused. Its settings are kept and apply again once UniFi lists it. If UniFi leaves it out for an hour (a day after an update that changed UniFi's ids), it counts as deleted and its settings go.";
  }
  return "This network is absent from the latest UniFi inventory read. Surviving cleanup rules, off-only policies, and inactive assignments remain accessible here.";
}

function NetworkInspectorActivationNotices({
  edgeUnifi,
  hasActiveBindings,
  profiles,
}: Readonly<{
  edgeUnifi: UnifiEdgeStatus | undefined;
  hasActiveBindings: boolean;
  profiles: readonly ProfileDef[];
}>) {
  const waiting = edgeUnifi?.waiting ?? null;
  if (waiting) {
    return (
      <Note severity="warning" title="Assignment activation waiting">
        <p>
          Core is holding this gateway’s new configuration ({escapeControl(waiting.reason)}), which lacks{" "}
          <strong>{waiting.profiles.map((pid) => profileDisplayName(profiles, pid)).join(", ")}</strong>. Assignment
          changes on this gateway wait until that configuration is active.
        </p>
        <p>
          {waiting.previous_until ? (
            <>Previous assignment remains in effect until {timestamp(waiting.previous_until)}.</>
          ) : (
            <>
              No previous assignment is held; clients using the missing profiles are refused DNS until the new
              configuration is active.
            </>
          )}
        </p>
      </Note>
    );
  }
  if (!hasActiveBindings) return null;
  if (edgeUnifi?.state === "expired") {
    return (
      <Note severity="critical" title="Gateway assignment lease expired">
        <p>
          This gateway’s UniFi assignment lease has expired. Clients inheriting this network are refused DNS until a
          fresh assignment is activated on the gateway.
        </p>
      </Note>
    );
  }
  if (edgeUnifi?.state === "pending") {
    return (
      <Note title="Assignment awaiting gateway activation">
        <p>Saved assignments have been issued by Core and are not yet confirmed active on this gateway.</p>
      </Note>
    );
  }
  if (edgeUnifi?.state === "missing") {
    return (
      <Note severity="warning" title="Assignment not pushed to gateway">
        <p>Core has saved assignments for this network, but no active assignment has been pushed to this gateway yet.</p>
      </Note>
    );
  }
  return null;
}

function NetworkInspectorNotices({
  gatewayRemoved,
  networkAbsent,
  renamedBinding,
  edgeUnifi,
  primary,
  additional,
  policyRow,
  profiles,
}: Readonly<{
  gatewayRemoved: boolean;
  networkAbsent: boolean;
  renamedBinding: BindingView | undefined;
  edgeUnifi: UnifiEdgeStatus | undefined;
  primary: BindingView | undefined;
  additional: readonly BindingView[];
  policyRow: PolicyRow | undefined;
  profiles: readonly ProfileDef[];
}>) {
  const reconfirmPrimary = primary?.state === "controller_changed" ? primary : undefined;
  const reconfirmAdditional = additional.filter((b) => b.state === "controller_changed");
  const hasActiveBindings = primary?.state === "active" || additional.some((b) => b.state === "active");

  return (
    <>
      {(gatewayRemoved || networkAbsent) && (
        <Note severity="warning" title={gatewayRemoved ? "Gateway removed" : "Not in current UniFi inventory"}>
          <p>{absentNetworkMessage(gatewayRemoved, edgeUnifi, primary?.state === "object_missing")}</p>
        </Note>
      )}
      {renamedBinding && (
        <Note title="Network renamed in UniFi">
          <p>
            Originally bound as <strong>{escapeControl(renamedBinding.name_at_bind)}</strong>. Because Picket binds by
            controller network ID, existing assignments continue to apply.
          </p>
        </Note>
      )}
      {edgeUnifi && !edgeUnifi.ready && (
        <Note severity="warning" title="UniFi inventory not ready">
          <p>
            Controller state is <strong>{escapeControl(edgeUnifi.state)}</strong>.
            {edgeUnifi.lease_expires_at ? <> Lease expires {timestamp(edgeUnifi.lease_expires_at)}.</> : null}
          </p>
        </Note>
      )}
      {(reconfirmPrimary || reconfirmAdditional.length > 0) && (
        <Note severity="warning" title="Assignment confirmation required">
          <p>
            The controller changed; saved assignments for this network are paused and not active until confirmed in
            Settings.
            {reconfirmPrimary ? (
              <>
                {" "}
                Default profile: <strong>{profileDisplayName(profiles, reconfirmPrimary.profile)}</strong>.
              </>
            ) : null}
            {reconfirmAdditional.length > 0 ? (
              <>
                {" "}
                Additional profiles:{" "}
                <strong>{reconfirmAdditional.map((b) => profileDisplayName(profiles, b.profile)).join(", ")}</strong>.
              </>
            ) : null}
          </p>
        </Note>
      )}
      {policyRow?.suspended && (
        <Note severity="warning" title="Network policy suspended">
          <p>
            {escapeControl(policyRow.suspended)} Saved destination firewall settings are not active until confirmed in
            Settings.
          </p>
        </Note>
      )}
      <NetworkInspectorActivationNotices
        edgeUnifi={edgeUnifi}
        hasActiveBindings={hasActiveBindings}
        profiles={profiles}
      />
    </>
  );
}

type InspectorRead = Pick<UseQueryResult, "error" | "data" | "isFetching" | "refetch">;

function NetworkInspectorReadErrors({
  networksQuery,
  bindingsQuery,
  policiesQuery,
  profilesQuery,
  edgesQuery,
  statusQuery,
}: Readonly<{
  networksQuery: InspectorRead;
  bindingsQuery: InspectorRead;
  policiesQuery: InspectorRead;
  profilesQuery: InspectorRead;
  edgesQuery: InspectorRead;
  statusQuery: InspectorRead;
}>) {
  return (
    <>
      {Boolean(networksQuery.error) && (
        <ReadErrorNote
          title={networksQuery.data ? "Showing last loaded network inventory" : "Could not load network inventory"}
          prefix={networksQuery.data ? "Could not refresh networks: " : undefined}
          error={networksQuery.error}
          retrying={networksQuery.isFetching}
          onRetry={() => void networksQuery.refetch()}
        />
      )}
      {Boolean(bindingsQuery.error) && (
        <ReadErrorNote
          title={bindingsQuery.data ? "Showing last loaded network assignments" : "Could not load network assignments"}
          prefix={bindingsQuery.data ? "Could not refresh assignments: " : undefined}
          error={bindingsQuery.error}
          retrying={bindingsQuery.isFetching}
          onRetry={() => void bindingsQuery.refetch()}
        />
      )}
      {Boolean(policiesQuery.error) && (
        <ReadErrorNote
          title={policiesQuery.data ? "Showing last loaded network policy" : "Could not load network policy"}
          prefix={policiesQuery.data ? "Could not refresh policy: " : undefined}
          error={policiesQuery.error}
          retrying={policiesQuery.isFetching}
          onRetry={() => void policiesQuery.refetch()}
        />
      )}
      {Boolean(profilesQuery.error) && (
        <ReadErrorNote
          title={profilesQuery.data ? "Showing last loaded profiles" : "Could not load profiles"}
          prefix={profilesQuery.data ? "Could not refresh profiles: " : undefined}
          error={profilesQuery.error}
          retrying={profilesQuery.isFetching}
          onRetry={() => void profilesQuery.refetch()}
        />
      )}
      {Boolean(edgesQuery.error) && (
        <ReadErrorNote
          title={edgesQuery.data ? "Showing last loaded gateway state" : "Could not load gateway state"}
          prefix={edgesQuery.data ? "Could not refresh gateways: " : undefined}
          error={edgesQuery.error}
          retrying={edgesQuery.isFetching}
          onRetry={() => void edgesQuery.refetch()}
        />
      )}
      {Boolean(statusQuery.error) && (
        <ReadErrorNote
          title={statusQuery.data ? "Showing last loaded assignment state" : "Could not load assignment state"}
          prefix={statusQuery.data ? "Could not refresh assignment state: " : undefined}
          error={statusQuery.error}
          retrying={statusQuery.isFetching}
          onRetry={() => void statusQuery.refetch()}
        />
      )}
    </>
  );
}

function NetworkInspectorAssignmentPanel({
  parsed,
  network,
  primary,
  additional,
  profiles,
  generationForCleanup,
  networksQuery,
  bindingsQuery,
  profilesQuery,
}: Readonly<{
  parsed: { edge: string; networkId: string };
  network: NetworkView | undefined;
  primary: BindingView | undefined;
  additional: BindingView[];
  profiles: ProfileDef[];
  generationForCleanup: string;
  networksQuery: Pick<UseQueryResult, "status" | "errorUpdateCount" | "isLoadingError">;
  bindingsQuery: Pick<UseQueryResult<BindingView[]>, "status" | "errorUpdateCount" | "isLoadingError" | "refetch">;
  profilesQuery: Pick<UseQueryResult, "status" | "errorUpdateCount">;
}>) {
  const stale = networksQuery.status === "error" || bindingsQuery.status === "error";
  if (bindingsQuery.isLoadingError) return null;
  if (bindingsQuery.status === "pending") {
    return (
      <Section title="Profiles">
        <Loading layout="fields" rows={2} data-settings-loading="true">Loading network assignments…</Loading>
      </Section>
    );
  }
  if (network) {
    return (
      <NetworkAssignmentEditor
        key={`assign:${network.edge}:${network.id ?? ""}:${network.generation}`}
        network={network}
        primary={primary}
        existingAdditional={additional}
        profiles={profiles}
        profilesStatus={profilesQuery.status}
        assignmentsStale={stale}
      />
    );
  }
  // Cached inactive bindings can still be removed. Core checks at the save that they are still what is saved.
  if (networksQuery.isLoadingError) return null;
  if (networksQuery.status === "pending") {
    return (
      <Section title="Profiles">
        <Loading layout="fields" rows={2} data-settings-loading="true">Loading network inventory…</Loading>
      </Section>
    );
  }
  return (
    <InactiveBindingCleanupEditor
      key={`cleanup:${parsed.edge}:${parsed.networkId}:${generationForCleanup}`}
      networkId={parsed.networkId}
      primary={primary}
      existingAdditional={additional}
      profiles={profiles}
    />
  );
}

function resolveNetworkInspectorTitle(
  network: NetworkView | undefined,
  policyRow: PolicyRow | undefined,
  primary: BindingView | undefined,
  additional: readonly BindingView[],
  fallback: string,
): string {
  return escapeControl(
    network?.name ||
      policyRow?.name ||
      primary?.name ||
      primary?.name_at_bind ||
      additional[0]?.name ||
      additional[0]?.name_at_bind ||
      fallback,
  );
}

function lookupNetworkRecords(
  parsed: { edge: string; networkId: string } | null,
  sources: {
    networks: readonly NetworkView[] | undefined;
    bindings: readonly BindingView[] | undefined;
    policies: readonly PolicyRow[] | undefined;
    edges: readonly { id?: string; name?: string | null }[] | undefined;
    statusEdges: readonly UnifiEdgeStatus[] | undefined;
    clients: readonly UnifiClientView[] | undefined;
    alerts: readonly Alert[] | undefined;
  },
) {
  if (!parsed) {
    return {
      network: undefined,
      primary: undefined,
      additional: [] as BindingView[],
      policyRow: undefined,
      edgeUnifi: undefined,
      gatewayRemoved: false,
      gatewayLabel: "",
      networkClients: [] as UnifiClientView[],
      networkAlerts: [] as Alert[],
    };
  }
  const { edge, networkId } = parsed;
  const bindings = sources.bindings ?? [];
  const edgeUnifi = sources.statusEdges?.find((e) => e.edge === edge);
  const edgeInfo = sources.edges?.find((e) => e.id === edge);
  return {
    network: sources.networks?.find((n) => n.edge === edge && n.id === networkId),
    primary: primaryBindingOf(bindings, edge, networkId),
    additional: additionalBindingsOf(bindings, edge, networkId),
    policyRow: sources.policies?.find((p) => p.edge === edge && p.network === networkId),
    edgeUnifi,
    gatewayRemoved: sources.edges !== undefined && !edgeInfo,
    gatewayLabel: edgeInfo?.name || edgeUnifi?.name || edge,
    networkClients: (sources.clients ?? []).filter((c) => c.edge === edge && c.network_id === networkId),
    // An alert about a device's queries also names the network they came from. That one isn't about the network.
    networkAlerts: (sources.alerts ?? []).filter(
      (a) => a.edge === edge && a.area !== "traffic" && alertNetworkId(a.details) === networkId,
    ),
  };
}

function NetworkInspectorEmptyState({
  dismiss,
  networksQuery,
  bindingsQuery,
  policiesQuery,
}: Readonly<{
  dismiss: () => void;
  networksQuery: { isPending: boolean; error: unknown; isFetching: boolean; refetch: () => Promise<unknown> };
  bindingsQuery: { isPending: boolean; error: unknown; isFetching: boolean; refetch: () => Promise<unknown> };
  policiesQuery: { isPending: boolean; error: unknown; isFetching: boolean; refetch: () => Promise<unknown> };
}>) {
  const firstCoreError = networksQuery.error ?? bindingsQuery.error ?? policiesQuery.error;
  if (firstCoreError) {
    return (
      <InspectorShell title="Network unavailable" dismiss={dismiss}>
        <div className="tab-body">
          <ReadErrorNote
            title="Could not load network details"
            error={firstCoreError}
            inCard
            retrying={networksQuery.isFetching || bindingsQuery.isFetching || policiesQuery.isFetching}
            onRetry={() => {
              void networksQuery.refetch();
              void bindingsQuery.refetch();
              void policiesQuery.refetch();
            }}
          />
        </div>
      </InspectorShell>
    );
  }
  return (
    <InspectorShell title="Network not found" dismiss={dismiss}>
      <div className="tab-body">
        <Note severity="warning" title="Network not found">
          <p>
            This network is not present in the latest UniFi inventory and has no saved assignments, policies, or pending
            cleanup records.
          </p>
        </Note>
      </div>
    </InspectorShell>
  );
}

function dismissCleanupError(e: unknown): Error {
  if (e instanceof ApiError && e.status === 409 && e.code === "still_owned") {
    return new Error(
      "Core still owns this rule on the controller and will remove it automatically. Refresh to see its latest status.",
      { cause: e },
    );
  }
  return new Error(mapWriteError(e).message, { cause: e });
}

export function LiveNetworkInspector({
  networkKey,
  tab,
  setTab,
  go,
  dismiss,
}: Readonly<{
  networkKey: string;
  tab: string;
  setTab: SelectTab;
  go: Go;
  dismiss: () => void;
}>) {
  const { notify } = useLiveSession();
  const parsed = decodeNetworkKey(networkKey);
  const networksQuery = useUnifiNetworks(undefined, { refetchInterval: 30_000 });
  const bindingsQuery = useUnifiBindings(undefined, { refetchInterval: 30_000 });
  const policiesQuery = useUnifiNetworkPolicies(undefined, { refetchInterval: 30_000 });
  const statusQuery = useControllerStatus();
  const edgesQuery = useEdges();
  const profilesQuery = useEntities("profiles");
  const clientsQuery = useUnifiClients();
  const openAlertsQuery = useOpenAlerts();
  const dismissCleanup = useDismissNatCleanup();

  const {
    network,
    primary,
    additional,
    policyRow,
    edgeUnifi,
    gatewayRemoved,
    gatewayLabel,
    networkClients,
    networkAlerts,
  } = lookupNetworkRecords(parsed, {
    networks: networksQuery.data,
    bindings: bindingsQuery.data,
    policies: policiesQuery.data,
    edges: edgesQuery.data,
    statusEdges: statusQuery.data?.edges,
    clients: clientsQuery.data,
    alerts: openAlertsQuery.data,
  });
  const profiles = profilesQuery.data ?? [];

  const policyState = {
    loading: policiesQuery.isPending,
    error: Boolean(policiesQuery.error),
    hasData: policiesQuery.data !== undefined,
  };
  const edgeOffline = edgesQuery.data?.find((e) => e.id === parsed?.edge)?.status?.online === false;
  const protection = networkProtectionSummary(policyRow, {
    ...protectionRead(policyState, edgesQuery.isPending, edgesQuery.isError),
    edgeOffline,
  });
  const title = resolveNetworkInspectorTitle(network, policyRow, primary, additional, parsed?.networkId || networkKey);

  if (!parsed) {
    return (
      <InspectorShell title="Invalid network" dismiss={dismiss}>
        <div className="tab-body">
          <Note severity="warning" title="Invalid network route">
            <p>Network routes require both gateway and network identifiers.</p>
          </Note>
        </div>
      </InspectorShell>
    );
  }

  const hasAnyRecord = Boolean(network || policyRow || primary || additional.length > 0);
  if (!hasAnyRecord && (networksQuery.isPending || bindingsQuery.isPending || policiesQuery.isPending)) {
    return (
      <InspectorShell title={title} dismiss={dismiss}>
        <Panels tab={tab} setTab={setTab} items={loadingPanels(["Overview", "Settings"], tab, "Loading network…")} />
      </InspectorShell>
    );
  }
  if (!hasAnyRecord) {
    return (
      <NetworkInspectorEmptyState
        dismiss={dismiss}
        networksQuery={networksQuery}
        bindingsQuery={bindingsQuery}
        policiesQuery={policiesQuery}
      />
    );
  }

  async function handleDismissCleanup(marker: string) {
    try {
      await dismissCleanup.mutateAsync(marker);
      notify("Cleanup rule dismissed");
    } catch (e) {
      throw dismissCleanupError(e);
    }
  }

  const renamedBinding = primary?.renamed ? primary : additional.find((b) => b.renamed);
  const networkAbsent = networksQuery.data !== undefined && !network;
  const generationForCleanup = edgeUnifi?.controller.generation ?? policyRow?.generation ?? "";
  const facts = buildNetworkInspectorFacts({
    networkId: parsed.networkId,
    network,
    networksPending: networksQuery.isPending,
    primary,
    additional,
    policyRow,
    edgeUnifi,
    protection,
    bindingsState: {
      pending: bindingsQuery.isPending,
      error: Boolean(bindingsQuery.error),
      hasData: bindingsQuery.data !== undefined,
    },
  });

  const readErrors = (
    <NetworkInspectorReadErrors
      networksQuery={networksQuery}
      bindingsQuery={bindingsQuery}
      policiesQuery={policiesQuery}
      profilesQuery={profilesQuery}
      edgesQuery={edgesQuery}
      statusQuery={statusQuery}
    />
  );
  const showProtectionDetails = policyRow !== undefined && !protection.loading && !protectionDetailsAreFine(policyRow, protection);
  // Another gateway can have a network of the same ID.
  const queriesFilters = { network: parsed.networkId, ...((edgesQuery.data?.length ?? 0) > 1 ? { edge: parsed.edge } : {}) };
  const overview = (
    <>
      <Identity icon={<Network size={22} />} title={title}>
        <NetworkInspectorIdentityState
          network={network}
          gatewayRemoved={gatewayRemoved}
          networkAbsent={networkAbsent}
          networksPending={networksQuery.isPending}
        />
      </Identity>
      <NetworkAlertsSection alerts={networkAlerts} go={go} />
      {readErrors}
      <NetworkInspectorNotices
        gatewayRemoved={gatewayRemoved}
        networkAbsent={networkAbsent}
        renamedBinding={renamedBinding}
        edgeUnifi={edgeUnifi}
        primary={primary}
        additional={additional}
        policyRow={policyRow}
        profiles={profiles}
      />
      <Section
        title="Network details"
        action={<HeaderLink label="View in Queries" link={go.link("queries", undefined, undefined, undefined, undefined, queriesFilters)} />}
      >
        <FactList rows={facts} />
      </Section>
      {showProtectionDetails && <HelperVerificationSection policyRow={policyRow} protection={protection} />}
      {showProtectionDetails && policyRow.nat.length > 0 && (
        <Section title="UniFi controller NAT rules">
          {policyRow.nat.map((r, i) => (
            <NatRuleCard
              key={`${r.key}:${r.marker ?? i}`}
              rule={r}
              dismissPending={dismissCleanup.isPending}
              onDismiss={handleDismissCleanup}
            />
          ))}
        </Section>
      )}
      <NetworkRelatedSection
        edge={parsed.edge}
        gatewayLabel={gatewayLabel}
        gatewayRemoved={gatewayRemoved}
        primary={primary}
        additional={additional}
        profiles={profiles}
        profilesStatus={profilesQuery.status}
        clients={networkClients}
        go={go}
      />
    </>
  );

  const settings = (
    <>
      {readErrors}
      <NetworkInspectorAssignmentPanel
        parsed={parsed}
        network={network}
        primary={primary}
        additional={additional}
        profiles={profiles}
        generationForCleanup={generationForCleanup}
        networksQuery={networksQuery}
        bindingsQuery={bindingsQuery}
        profilesQuery={profilesQuery}
      />
      {policiesQuery.isPending && (
        <LoadingCards cards={[["Destination firewall", 2]]}>Loading network policy…</LoadingCards>
      )}
      {policyRow && (
        <NetworkPolicyEditor
          key={`policy:${policyRow.edge}:${policyRow.network}:${policyRow.generation ?? ""}`}
          policyRow={policyRow}
          policies={policiesQuery.data ?? []}
          stale={policiesQuery.isError || networksQuery.isError}
          onReload={async () => {
            const result = await policiesQuery.refetch();
            if (result.error) throw result.error;
          }}
          go={go}
        />
      )}
    </>
  );

  return (
    <InspectorShell title={title} dismiss={dismiss}>
      <Panels
        tab={tab}
        setTab={setTab}
        items={[
          { label: "Overview", content: overview },
          { label: "Settings", content: settings },
        ]}
      />
    </InspectorShell>
  );
}
