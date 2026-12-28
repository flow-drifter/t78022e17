import type { QueryStatus, UseQueryResult } from "@tanstack/react-query";
import { useEffect, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from "react";
import {
  AlertTriangle,
  MonitorSmartphone,
  Network,
  Router,
  ShieldCheck,
  X,
} from "lucide-react";
import { ApiError, errorMessage } from "@/api/errors";
import { useOpenAlerts } from "@/api/queries/alerts";
import { useSettings } from "@/api/queries/core";
import { useEdges } from "@/api/queries/edges";
import { useEntities } from "@/api/queries/entities";
import {
  useControllerStatus,
  useDismissNatCleanup,
  usePreviewBindings,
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
  PreviewView,
  ProfileDef,
  UnifiClientView,
  UnifiEdgeStatus,
} from "@/api/types";
import { sameJson } from "@/features/lists/inherit";
import { assignmentReason } from "@/features/unifi/reasons";
import { FW_GRANULARITY, FW_MODE, FW_ON_FULL, options } from "@/lib/terms";
import { escapeControl } from "@/lib/text";
import {
  Action,
  Choice,
  FactList,
  Identity,
  InlineEdit,
  LinkRow,
  ListSearch,
  Note,
  Panels,
  Section,
  State,
  Toggle,
  type FactRow,
  SavingFields,
} from "../../console/primitives";
import {
  fmt,
  lowerLabel,
  pages,
  type Go,
  type LinkProps,
  type LiveFilters,
  type SelectTab,
} from "../../console/routes";
import { useListPage } from "../../console/table";
import { relativeTime, timestamp } from "../../console/time";
import { ListCount, Loading } from "./loading";
import { liveListCount, shouldSelectLiveRow } from "./helpers";
import { isIntentChangedError } from "./intent-conflict";
import {
  additionalBindingsOf,
  alertNetworkId,
  assignmentStatusBadge,
  bindingStateLabel,
  buildUnifiedNetworkRows,
  cleanupOwnershipKind,
  compareUnifiedNetworkRows,
  decodeNetworkKey,
  destinationStateLabel,
  displayedFirewallText,
  dnsStateLabel,
  formatFirewallGranularity,
  formatFirewallSummary,
  isDefaultNetworkPolicy,
  isRoutedNetworkPurpose,
  natStateLabel,
  networkProtectionSummary,
  networkRowNeedsAttention,
  networkSearchTokens,
  NONE_PROFILE,
  primaryBindingOf,
  profileDisplayName,
  type NatRuleView,
  type NetworkProtectionSummary,
  type NetworkSortColumn,
  type NetworkSortState,
  type UnifiedNetworkRow,
} from "./network-model";
import { profileChoice } from "./profile-label";
import { useLiveSession } from "./provider";
import { ReadErrorNote } from "./read-note";
import { EntityConflictBanner } from "./references";
import { sortAriaValue, SortIcon } from "./sorting";
import { unifiClientRowId } from "./unifi-identity";
import { mapWriteError } from "./write-feedback";

export { encodeNetworkKey } from "./network-model";

const PREVIEW_DISPLAY_LIMIT = 10;
const RELATED_CLIENTS_LIMIT = 10;

type PreviewChange = PreviewView["edges"][number]["changes"][number];
type PreviewOrdinary = PreviewChange["before"]["ordinary"];
type PreviewNamed = PreviewChange["before"]["named"];

interface ReviewedPreview {
  preview: PreviewView;
  changes: BindingChanges;
  key: string;
  generation: string;
}

function sameSortedStrings(a: readonly string[], b: readonly string[]): boolean {
  if (a.length !== b.length) return false;
  const sa = a.toSorted((x, y) => x.localeCompare(y));
  const sb = b.toSorted((x, y) => x.localeCompare(y));
  return sa.every((v, i) => v === sb[i]);
}

function formatPreviewKind(kind: string): string {
  if (kind === "network") return "Network";
  if (kind === "client") return "Client";
  if (kind === "device") return "UniFi device";
  return escapeControl(kind);
}

function formatOrdinaryOutcome(side: PreviewOrdinary, profiles: readonly ProfileDef[]): string {
  if (side.profile) return profileDisplayName(profiles, side.profile);
  if (side.refusal) return assignmentReason(side.refusal);
  return "Unassigned";
}

function formatNamedOutcome(side: PreviewNamed, profiles: readonly ProfileDef[]): string {
  if (side.refusal) return assignmentReason(side.refusal);
  if (side.profiles.length > 0) {
    return side.profiles.map((pid) => profileDisplayName(profiles, pid)).join(", ");
  }
  return "None";
}

function bindingChangesFingerprint(
  generation: string,
  primary: BindingView | undefined,
  existingAdditional: readonly BindingView[],
  changes: BindingChanges,
): string {
  const saved = [
    ...(primary ? [[primary.id, primary.profile, primary.state, false]] : []),
    ...existingAdditional
      .map((b) => [b.id, b.profile, b.state, true] as const)
      .toSorted((a, b) => a[0].localeCompare(b[0])),
  ];
  const del = [...(changes.delete ?? [])].toSorted((a, b) => a.localeCompare(b));
  const upsert = [...(changes.upsert ?? [])]
    .map((u) => [u.id ?? "", u.generation, u.edge, u.object, u.profile, Boolean(u.additional)] as const)
    .toSorted((a, b) => JSON.stringify(a).localeCompare(JSON.stringify(b)));
  return JSON.stringify({ generation, saved, del, upsert });
}

function SortableHeader({
  column,
  label,
  sort,
  onSort,
}: Readonly<{
  column: NetworkSortColumn;
  label: string;
  sort: NetworkSortState;
  onSort: (col: NetworkSortColumn) => void;
}>) {
  const active = sort.column === column;
  return (
    <th
      aria-sort={sortAriaValue(active, sort.desc)}
      className={column === "network" || column === "gateway" ? undefined : "col-secondary"}
    >
      <button type="button" onClick={() => onSort(column)}>
        {label}
        <SortIcon active={active} desc={sort.desc} />
      </button>
    </th>
  );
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
  return profileDisplayName(profiles, primary?.profile);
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
  selectRow,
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
  selectRow: (id: string) => void;
}>) {
  const bindingsUnavailable = (bindingsPending || bindingsError) && !bindingsHasData;
  const statusBadge = bindingsUnavailable
    ? null
    : assignmentStatusBadge(row.primary, row.additional, row.edgeUnifi);
  const firewallText = displayedFirewallText(row.policyRow, policyState);

  return (
    <tr
      aria-selected={selected || undefined}
      onClick={(event) => {
        if (shouldSelectLiveRow(event)) selectRow(row.key);
      }}
    >
      <td>
        <a className="row-link" {...rowLink(row.key)}>
          <Network size={16} />
          <span>
            {escapeControl(row.name)}
            {row.network?.vlan != null ? ` · VLAN ${row.network.vlan}` : ""}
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
        </a>
      </td>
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
      <td className="col-secondary">{escapeControl(firewallText)}</td>
      <td className="col-secondary">
        <State tone={protection.tone}>{protection.label}</State>
      </td>
    </tr>
  );
}

export function LiveNetworksPage({
  selectedId,
  rowLink,
  selectRow,
  search,
  onSearchChange,
  filters,
  onRouteChange,
}: Readonly<{
  selectedId?: string;
  rowLink: (id: string) => LinkProps;
  selectRow: (id: string) => void;
  search: string;
  onSearchChange: (next: string) => void;
  filters?: LiveFilters;
  onRouteChange?: (patch: { search?: string; filters?: LiveFilters }) => void;
}>) {
  const networksQuery = useUnifiNetworks(undefined, { refetchInterval: 30_000 });
  const bindingsQuery = useUnifiBindings(undefined, { refetchInterval: 30_000 });
  const policiesQuery = useUnifiNetworkPolicies(undefined, { refetchInterval: 30_000 });
  const statusQuery = useControllerStatus();
  const edgesQuery = useEdges();
  const profilesQuery = useEntities("profiles");

  const [sort, setSort] = useState<NetworkSortState>({ column: "network", desc: false });
  const [localStateFilter, setLocalStateFilter] = useState("");
  const [localEdgeFilter, setLocalEdgeFilter] = useState("");
  const [localProfileFilter, setLocalProfileFilter] = useState("");

  const stateFilter = onRouteChange ? (filters?.state ?? "") : localStateFilter;
  const edgeFilter = onRouteChange ? (filters?.edge ?? "") : localEdgeFilter;
  const profileFilter = onRouteChange ? (filters?.profile ?? "") : localProfileFilter;

  function setFilter(key: "state" | "edge" | "profile", value: string) {
    if (onRouteChange) {
      const next: LiveFilters = { ...filters };
      if (value) next[key] = value;
      else Reflect.deleteProperty(next, key);
      onRouteChange({ filters: Object.keys(next).length > 0 ? next : undefined });
      return;
    }
    if (key === "state") setLocalStateFilter(value);
    else if (key === "edge") setLocalEdgeFilter(value);
    else setLocalProfileFilter(value);
  }

  function toggleSort(column: NetworkSortColumn) {
    setSort((prev) => ({ column, desc: prev.column === column ? !prev.desc : false }));
  }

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
    return (row: UnifiedNetworkRow) =>
      networkProtectionSummary(row.policyRow, { ...policyState, edgeOffline: offline.has(row.edge) });
  }, [policyState, edgesQuery.data]);
  const protections = useMemo(() => new Map(allRows.map((r) => [r.key, protectionOf(r)])), [allRows, protectionOf]);

  const gatewayOptions = useMemo(() => {
    const seen = new Map<string, string>();
    for (const r of allRows) seen.set(r.edge, r.gatewayLabel);
    return [
      { value: "", label: "All gateways" },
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
      { value: "", label: "All profiles" },
      { value: NONE_PROFILE, label: "None" },
      ...[...seen.entries()]
        .toSorted(([a, p], [b, q]) => (p?.name || a).localeCompare(q?.name || b))
        .map(([value, profile]) => profile ? profileChoice(profile) : { value, label: escapeControl(value) }),
    ];
  }, [profiles, bindings]);

  const needle = search.trim().toLowerCase();
  const bindingsUnavailable = (bindingsQuery.isPending || Boolean(bindingsQuery.error)) && bindingsQuery.data === undefined;

  const visible = useMemo(() => {
    const filtered = allRows.filter((row) => {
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
      if (!needle) return true;
      return networkSearchTokens(row, profiles, protection).some((t) => t.toLowerCase().includes(needle));
    });
    return filtered.toSorted((a, b) =>
      compareUnifiedNetworkRows(a, b, sort, {
        profiles,
        bindingsUnavailable,
        policyState,
        protections,
      }),
    );
  }, [
    allRows,
    protections,
    protectionOf,
    policyState,
    stateFilter,
    edgeFilter,
    profileFilter,
    needle,
    profiles,
    sort,
    bindingsUnavailable,
  ]);

  const initialLoading =
    allRows.length === 0 && (networksQuery.isPending || bindingsQuery.isPending || policiesQuery.isPending);
  const anyHardError = Boolean(networksQuery.error) && allRows.length === 0;

  return (
    <>
      <div className="log-tools">
        <ListSearch
          label={"Search " + lowerLabel(pages.networks)}
          value={search}
          onChange={(e) => onSearchChange(e.target.value)}
        />
        <fieldset className="segments" aria-label="Filter networks by state">
          {[
            { value: "", label: "All" },
            { value: "assigned", label: "Assigned" },
            { value: "unassigned", label: "Unassigned" },
            { value: "attention", label: "Needs attention" },
          ].map((opt) => (
            <button
              key={opt.value || "all"}
              type="button"
              aria-pressed={stateFilter === opt.value}
              onClick={() => setFilter("state", opt.value)}
            >
              {opt.label}
            </button>
          ))}
        </fieldset>
        {gatewayOptions.length > 2 && (
          <Choice
            label="Gateway filter"
            value={edgeFilter}
            options={gatewayOptions}
            onChange={(v) => setFilter("edge", v)}
          />
        )}
        {profileFilterOptions.length > 2 && (
          <Choice
            label="Profile filter"
            value={profileFilter}
            options={profileFilterOptions}
            onChange={(v) => setFilter("profile", v)}
          />
        )}
      </div>

      {Boolean(networksQuery.error) && (
        <div className="log-gap" role="alert">
          <ReadErrorNote
            title={
              networksQuery.data !== undefined ? "Showing last loaded networks" : "Could not load networks"
            }
            prefix={networksQuery.data !== undefined ? "Could not refresh networks: " : undefined}
            error={networksQuery.error}
            retrying={networksQuery.isFetching}
            onRetry={() => void networksQuery.refetch()}
          />
        </div>
      )}
      {Boolean(bindingsQuery.error) && (
        <div className="log-gap" role="alert">
          <ReadErrorNote
            title={
              bindingsQuery.data !== undefined
                ? "Showing last loaded network assignments"
                : "Could not load network assignments"
            }
            prefix={bindingsQuery.data !== undefined ? "Could not refresh network assignments: " : undefined}
            error={bindingsQuery.error}
            retrying={bindingsQuery.isFetching}
            onRetry={() => void bindingsQuery.refetch()}
          />
        </div>
      )}
      {Boolean(policiesQuery.error) && (
        <div className="log-gap" role="alert">
          <ReadErrorNote
            title={
              policiesQuery.data !== undefined
                ? "Showing last loaded network policies"
                : "Could not load network policies"
            }
            prefix={policiesQuery.data !== undefined ? "Could not refresh network policies: " : undefined}
            error={policiesQuery.error}
            retrying={policiesQuery.isFetching}
            onRetry={() => void policiesQuery.refetch()}
          />
        </div>
      )}

      <div className="grid-scroll">
        <table aria-label="Networks" className="grid networks">
          <thead>
            <tr>
              <SortableHeader column="network" label="Network" sort={sort} onSort={toggleSort} />
              <SortableHeader column="gateway" label="Gateway" sort={sort} onSort={toggleSort} />
              <SortableHeader column="profile" label="Default profile" sort={sort} onSort={toggleSort} />
              <SortableHeader column="firewall" label="Firewall" sort={sort} onSort={toggleSort} />
              <SortableHeader column="redirect" label="Redirect" sort={sort} onSort={toggleSort} />
            </tr>
          </thead>
          <tbody>
            {visible.map((row) => (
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
                selectRow={selectRow}
              />
            ))}
          </tbody>
        </table>
        {initialLoading && <Loading layout="list">Loading networks…</Loading>}
        {!initialLoading && !anyHardError && visible.length === 0 && (
          <p className="log-empty">
            {allRows.length === 0
              ? "No UniFi networks reported yet. Connect a UniFi controller on a gateway."
              : "No matching networks."}
          </p>
        )}
      </div>
      <footer className="live-pager">
        <ListCount pending={initialLoading}>{liveListCount(visible.length, allRows.length, "network", "networks")}</ListCount>
      </footer>
    </>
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

  if (!draftPrimary) {
    // Removing a saved primary removes every additional binding with it: Core refuses to delete a primary that
    // still has additional bindings. Without a saved primary, delete only the orphaned additional profiles the
    // user unchecked.
    const desiredSet = new Set(primary ? [] : draftAdditional);
    for (const b of existingAdditional) {
      if (!desiredSet.has(b.profile)) del.push(b.id);
    }
    if (primary) del.push(primary.id);
    return { upsert, delete: del };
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
  return { upsert, delete: del };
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
  return (
    <p>
      Clients that inherit this network use this profile for ordinary DNS, DoH, and DoT, and can also request it by
      name.
    </p>
  );
}

function NetworkPreviewChangeItem({
  change,
  profiles,
}: Readonly<{
  change: PreviewChange;
  profiles: readonly ProfileDef[];
}>) {
  const ordinaryChanged =
    change.before.ordinary.profile !== change.after.ordinary.profile ||
    change.before.ordinary.refusal !== change.after.ordinary.refusal;
  const namedChanged =
    !sameSortedStrings(change.before.named.profiles, change.after.named.profiles) ||
    change.before.named.refusal !== change.after.named.refusal;
  const showOrdinary = ordinaryChanged || !namedChanged;

  return (
    <li>
      <strong>{escapeControl(change.name || change.id)}</strong> ({formatPreviewKind(change.kind)})
      {showOrdinary && (
        <div>
          Ordinary DNS: {formatOrdinaryOutcome(change.before.ordinary, profiles)} →{" "}
          {formatOrdinaryOutcome(change.after.ordinary, profiles)}
        </div>
      )}
      {namedChanged && (
        <div>
          Named DoH / DoT: {formatNamedOutcome(change.before.named, profiles)} →{" "}
          {formatNamedOutcome(change.after.named, profiles)}
        </div>
      )}
    </li>
  );
}

function NetworkPreviewSummary({
  edge,
  changes,
  coreTruncated,
  profiles,
  showAll,
  onToggleShowAll,
}: Readonly<{
  edge: string;
  changes: readonly PreviewChange[];
  coreTruncated: boolean;
  profiles: readonly ProfileDef[];
  showAll: boolean;
  onToggleShowAll: () => void;
}>) {
  const status = useControllerStatus().data?.edges.find((e) => e.edge === edge);
  const locallyLimited = changes.length > PREVIEW_DISPLAY_LIMIT;
  const shown = showAll ? changes : changes.slice(0, PREVIEW_DISPLAY_LIMIT);
  const titleCount = coreTruncated ? `${fmt(changes.length)}+` : fmt(changes.length);

  return (
    <Note title={`Preview ready · ${titleCount} affected`}>
      {changes.length === 0 && !coreTruncated ? (
        <p>No active device effective assignments change immediately.</p>
      ) : (
        <>
          <ul>
            {shown.map((c) => (
              <NetworkPreviewChangeItem key={`${c.kind}:${c.id}`} change={c} profiles={profiles} />
            ))}
          </ul>
          {locallyLimited && (
            <p>
              Showing {showAll ? fmt(changes.length) : fmt(PREVIEW_DISPLAY_LIMIT)} of {fmt(changes.length)} returned{" "}
              {changes.length === 1 ? "item" : "items"}.{" "}
              <button type="button" className="text-link" onClick={onToggleShowAll}>
                {showAll ? `Show first ${PREVIEW_DISPLAY_LIMIT}` : `Show all ${fmt(changes.length)}`}
              </button>
            </p>
          )}
          {coreTruncated && (
            <p>
              Core truncated this preview at {fmt(changes.length)} items; more devices on this gateway may also change
              when applied.
            </p>
          )}
        </>
      )}
      {(status?.site.clients_left_out ?? 0) > 0 && (
        <p>Offline clients that Picket doesn&apos;t list may be affected too.</p>
      )}
    </Note>
  );
}

function InactiveBindingCleanupEditor({
  edge,
  networkId,
  generation,
  primary,
  existingAdditional,
  profiles,
}: Readonly<{
  edge: string;
  networkId: string;
  generation: string;
  primary: BindingView | undefined;
  existingAdditional: readonly BindingView[];
  profiles: readonly ProfileDef[];
}>) {
  const { notify } = useLiveSession();
  const previewMutation = usePreviewBindings();
  const saveMutation = useSaveBindings();

  const [reviewed, setReviewed] = useState<ReviewedPreview | null>(null);
  const [pendingPreviewSeq, setPendingPreviewSeq] = useState<number | null>(null);
  const [showAllPreview, setShowAllPreview] = useState(false);
  const [error, setError] = useState("");
  const [staleMessage, setStaleMessage] = useState("");

  const allBindings = useMemo(
    () => [...existingAdditional, ...(primary ? [primary] : [])],
    [existingAdditional, primary],
  );
  const removalChanges = useMemo<BindingChanges>(
    () => ({ upsert: [], delete: allBindings.map((b) => b.id) }),
    [allBindings],
  );
  const changesKey = useMemo(
    () => bindingChangesFingerprint(generation, primary, existingAdditional, removalChanges),
    [generation, primary, existingAdditional, removalChanges],
  );

  const previewSeqRef = useRef(0);
  const latestContextRef = useRef({ key: changesKey, generation });

  useLayoutEffect(() => {
    latestContextRef.current = { key: changesKey, generation };
  }, [changesKey, generation]);

  useEffect(
    () => () => {
      previewSeqRef.current += 1;
    },
    [],
  );

  const activeReviewed =
    reviewed && reviewed.key === changesKey && reviewed.generation === generation ? reviewed : null;
  const isPreviewing = pendingPreviewSeq !== null;
  const edgePreview = activeReviewed?.preview.edges.find((e) => e.edge === edge);
  const previewToken = edgePreview?.token;
  const previewChanges = edgePreview?.changes ?? [];
  const coreTruncated = Boolean(edgePreview?.truncated);

  async function runRemovalPreview() {
    if (allBindings.length === 0) return;
    const seq = ++previewSeqRef.current;
    const snapshotChanges = removalChanges;
    const snapshotKey = changesKey;
    const snapshotGen = generation;
    setPendingPreviewSeq(seq);
    setError("");
    setStaleMessage("");
    setShowAllPreview(false);
    try {
      const res = await previewMutation.mutateAsync(snapshotChanges);
      if (
        previewSeqRef.current !== seq ||
        latestContextRef.current.key !== snapshotKey ||
        latestContextRef.current.generation !== snapshotGen
      ) {
        return;
      }
      setReviewed({ preview: res, changes: snapshotChanges, key: snapshotKey, generation: snapshotGen });
    } catch (e) {
      if (
        previewSeqRef.current !== seq ||
        latestContextRef.current.key !== snapshotKey ||
        latestContextRef.current.generation !== snapshotGen
      ) {
        return;
      }
      setReviewed(null);
      setError(mapWriteError(e).message);
    } finally {
      if (previewSeqRef.current === seq) setPendingPreviewSeq(null);
    }
  }

  async function applyRemoval() {
    if (!activeReviewed || !previewToken) return;
    setError("");
    setStaleMessage("");
    try {
      await saveMutation.mutateAsync({ token: previewToken, body: activeReviewed.changes });
      previewSeqRef.current += 1;
      setPendingPreviewSeq(null);
      setReviewed(null);
      setShowAllPreview(false);
      notify("Inactive network assignments removed");
    } catch (e) {
      if (e instanceof ApiError && e.status === 409 && e.code === "snapshot_changed") {
        previewSeqRef.current += 1;
        setPendingPreviewSeq(null);
        setReviewed(null);
        setStaleMessage(
          "Controller state or bindings changed since this preview. Review a fresh preview before removing.",
        );
        return;
      }
      setError(mapWriteError(e).message);
    }
  }

  if (allBindings.length === 0) {
    return (
      <Section title="Network profile assignment">
        <p>This network is not present in the latest UniFi inventory and has no saved assignments on Core.</p>
      </Section>
    );
  }

  return (
    <div data-unsaved={activeReviewed !== null || undefined}>
      <Section title="Inactive network assignments">
        <Note severity="warning" title="Network absent from current inventory">
          <p>
            Network <code>{escapeControl(networkId)}</code> is not in the latest complete UniFi inventory read. These
            saved assignments are inactive and cannot be reconfirmed until the network appears on the current
            controller, but they still block deleting their referenced profiles.
          </p>
          <p>
            You can preview and remove these inactive assignments now — even before a complete inventory read — without
            recreating the network.
          </p>
        </Note>
        <ul>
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
        {staleMessage && (
          <div role="alert">
            <Note severity="warning" title="Preview out of date">
              <p>{staleMessage}</p>
            </Note>
          </div>
        )}
        {error && (
          <div role="alert">
            <Note severity="warning" title="Removal failed">
              <p>{error}</p>
            </Note>
          </div>
        )}
        {activeReviewed && (
          <NetworkPreviewSummary
            edge={edge}
            changes={previewChanges}
            coreTruncated={coreTruncated}
            profiles={profiles}
            showAll={showAllPreview}
            onToggleShowAll={() => setShowAllPreview((v) => !v)}
          />
        )}
        <div className="live-banner-actions">
          <button
            type="button"
            className="action secondary"
            disabled={isPreviewing}
            onClick={() => void runRemovalPreview()}
          >
            {isPreviewing ? "Previewing…" : "Preview removal"}
          </button>
          <button
            type="button"
            className="action primary"
            disabled={!previewToken || !activeReviewed || saveMutation.isPending}
            onClick={() => void applyRemoval()}
          >
            {saveMutation.isPending ? "Removing…" : "Remove assignments"}
          </button>
          {activeReviewed && (
            <button
              type="button"
              className="text-link"
              onClick={() => {
                previewSeqRef.current += 1;
                setPendingPreviewSeq(null);
                setReviewed(null);
                setError("");
                setStaleMessage("");
              }}
            >
              Cancel
            </button>
          )}
        </div>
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
  const unmanaged = { value: "", label: "Unmanaged (no network profile)" };
  const noneOption = { value: NONE_PROFILE, label: "None (refuse ordinary DNS, keep interception)" };
  if (upsertsBlocked) {
    if (!selectedPrimary) return [unmanaged];
    if (selectedPrimary === NONE_PROFILE) return [unmanaged, noneOption];
    const profile = profiles.find((p) => p.id === selectedPrimary);
    return [unmanaged, profile ? profileChoice(profile) : { value: selectedPrimary, label: escapeControl(selectedPrimary) }];
  }
  return [unmanaged, noneOption, ...profileChoices(profiles, [savedPrimary, selectedPrimary])];
}

function assignmentPreviewButtonLabel(isPreviewing: boolean, confirmOnly: boolean): string {
  if (isPreviewing) return "Previewing…";
  return confirmOnly ? "Preview confirmation" : "Preview changes";
}

function assignmentApplyButtonLabel(isSaving: boolean, confirmOnly: boolean): string {
  if (isSaving) return "Saving…";
  return confirmOnly ? "Confirm assignment" : "Apply assignment";
}

function NetworkAssignmentRestrictions({
  isWan,
  isDisabled,
  isRouted,
  canSelectUnmanagedToClear,
  needsReconfirm,
  reconfirmPrimary,
  reconfirmAdditional,
  profiles,
}: Readonly<{
  isWan: boolean;
  isDisabled: boolean;
  isRouted: boolean;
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
        <Note title="Routed (VPN) network">
          <p>
            Routed VPN networks support profile assignments for routed clients, but they have no local ingress for
            managed DNS redirects or destination firewall policies.
          </p>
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
          <p>Preview and confirm these assignments as-is, or edit them before applying.</p>
        </Note>
      )}
    </>
  );
}

function isPreviewSnapshotStale(
  previewSeqRef: { current: number },
  latestContextRef: { current: { key: string; generation: string } },
  seq: number,
  key: string,
  generation: string,
): boolean {
  return (
    previewSeqRef.current !== seq ||
    latestContextRef.current.key !== key ||
    latestContextRef.current.generation !== generation
  );
}

function isSnapshotChangedError(error: unknown): boolean {
  return error instanceof ApiError && error.status === 409 && error.code === "snapshot_changed";
}

function OrphanedAdditionalFieldset({
  existingAdditional,
  draftAdditional,
  profiles,
  onToggle,
}: Readonly<{
  existingAdditional: readonly BindingView[];
  draftAdditional: readonly string[];
  profiles: readonly ProfileDef[];
  onToggle: (profileId: string, checked: boolean) => void;
}>) {
  return (
    <fieldset className="field">
      <legend>Saved additional profiles (inactive without default profile)</legend>
      <p>
        These additional profiles are inactive until a default profile is assigned. Uncheck any profile to remove it, or
        select a default profile above.
      </p>
      {existingAdditional.map((b) => (
        <label key={b.id} className="row">
          <input
            type="checkbox"
            checked={draftAdditional.includes(b.profile)}
            onChange={(e) => onToggle(b.profile, e.target.checked)}
          />
          <span>
            {profileDisplayName(profiles, b.profile)} <State tone="amber">{bindingStateLabel(b.state)}</State>
          </span>
        </label>
      ))}
    </fieldset>
  );
}

function NamedAdditionalProfilesFieldset({
  profiles,
  removalOnly,
  draftPrimary,
  savedAdditional,
  draftAdditional,
  onToggle,
}: Readonly<{
  profiles: readonly ProfileDef[];
  removalOnly: boolean;
  draftPrimary: string;
  savedAdditional: readonly string[];
  draftAdditional: readonly string[];
  onToggle: (profileId: string, checked: boolean) => void;
}>) {
  const selected = [...new Set([...savedAdditional, ...draftAdditional])];
  const choices = removalOnly
    ? selected.map((value) => ({ value, label: profileDisplayName(profiles, value) }))
    : profileChoices(profiles, selected);
  if (!choices.length) return null;
  return (
    <fieldset className="field">
      <legend>Additional profiles (named DoH / DoT)</legend>
      {choices
        .filter(({ value }) => value !== draftPrimary)
        .map(({ value, label }) => (
          <label key={value} className="row">
            <input
              type="checkbox"
              checked={draftAdditional.includes(value)}
              onChange={(e) => onToggle(value, e.target.checked)}
            />
            <span>{label}</span>
          </label>
        ))}
    </fieldset>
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
  readFailures,
  readBindings,
}: Readonly<{
  network: NetworkView;
  primary: BindingView | undefined;
  existingAdditional: BindingView[];
  profiles: ProfileDef[];
  profilesStatus: QueryStatus;
  assignmentsStale: boolean;
  readFailures: number;
  /** Reads the saved bindings again; throws when that fails. */
  readBindings: () => Promise<readonly BindingView[]>;
}>) {
  const { notify } = useLiveSession();
  const previewMutation = usePreviewBindings();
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
    invalidatePreview();
  }
  const [reviewed, setReviewed] = useState<ReviewedPreview | null>(null);
  const [pendingPreviewSeq, setPendingPreviewSeq] = useState<number | null>(null);
  const [showAllPreview, setShowAllPreview] = useState(false);
  const [error, setError] = useState("");
  const [staleMessage, setStaleMessage] = useState("");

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
  // A successful retry must not revive a preview reviewed or requested before a read failed.
  const changesKey = useMemo(
    () => `${readFailures}:${bindingChangesFingerprint(network.generation, primary, existingAdditional, changes)}`,
    [readFailures, network.generation, primary, existingAdditional, changes],
  );

  const previewSeqRef = useRef(0);
  const latestContextRef = useRef({ key: changesKey, generation: network.generation });

  useLayoutEffect(() => {
    latestContextRef.current = { key: changesKey, generation: network.generation };
  }, [changesKey, network.generation]);

  useEffect(
    () => () => {
      previewSeqRef.current += 1;
    },
    [],
  );

  const activeReviewed =
    reviewed && reviewed.key === changesKey && reviewed.generation === network.generation ? reviewed : null;
  const hasUnsavedChanges = hasLocalEdits || activeReviewed !== null;
  const isPreviewing = pendingPreviewSeq !== null;

  const hasUpserts = (changes.upsert?.length ?? 0) > 0;
  const hasDeletes = (changes.delete?.length ?? 0) > 0;
  const missingUpsert = changes.upsert?.some(
    (u) => u.profile !== NONE_PROFILE && !profiles.some((p) => p.id === u.profile),
  );
  const hasChanges = !assignmentsStale && !primaryConflict && (hasUpserts ? !upsertsBlocked && !missingUpsert : hasDeletes);
  const edgePreview = activeReviewed?.preview.edges.find((e) => e.edge === network.edge);
  const previewToken = edgePreview?.token;
  const previewChanges = edgePreview?.changes ?? [];
  const coreTruncated = Boolean(edgePreview?.truncated);

  function invalidatePreview() {
    previewSeqRef.current += 1;
    setPendingPreviewSeq(null);
    setReviewed(null);
    setShowAllPreview(false);
    setStaleMessage("");
    setError("");
  }

  async function runPreview() {
    if (!hasChanges) return;
    const seq = ++previewSeqRef.current;
    const snapshotChanges = changes;
    const snapshotKey = changesKey;
    const snapshotGeneration = network.generation;
    setPendingPreviewSeq(seq);
    setError("");
    setStaleMessage("");
    setShowAllPreview(false);
    try {
      const res = await previewMutation.mutateAsync(snapshotChanges);
      if (isPreviewSnapshotStale(previewSeqRef, latestContextRef, seq, snapshotKey, snapshotGeneration)) return;
      // Core works the preview out from what is saved now, which this page may not have read yet. Read after it,
      // an assignment saved before the preview shows here, and the token refuses one saved later.
      const now = await readBindings();
      const networkId = network.id ?? "";
      const savedAs = (p: BindingView | undefined, extra: readonly BindingView[]) =>
        bindingChangesFingerprint(snapshotGeneration, p, extra, snapshotChanges);
      if (
        savedAs(primary, existingAdditional) !==
        savedAs(primaryBindingOf(now, network.edge, networkId), additionalBindingsOf(now, network.edge, networkId))
      ) {
        if (previewSeqRef.current === seq) {
          setStaleMessage("Someone changed this network’s assignment. Your edits are kept: check them and preview again.");
        }
        return;
      }
      if (isPreviewSnapshotStale(previewSeqRef, latestContextRef, seq, snapshotKey, snapshotGeneration)) return;
      setReviewed({ preview: res, changes: snapshotChanges, key: snapshotKey, generation: snapshotGeneration });
    } catch (e) {
      if (isPreviewSnapshotStale(previewSeqRef, latestContextRef, seq, snapshotKey, snapshotGeneration)) return;
      setReviewed(null);
      setError(mapWriteError(e).message);
    } finally {
      if (previewSeqRef.current === seq) setPendingPreviewSeq(null);
    }
  }

  async function applyReviewed() {
    if (!activeReviewed || !previewToken || !hasChanges) return;
    setError("");
    setStaleMessage("");
    try {
      await saveMutation.mutateAsync({ token: previewToken, body: activeReviewed.changes });
      previewSeqRef.current += 1;
      setPendingPreviewSeq(null);
      setDraft(null);
      setReviewed(null);
      setShowAllPreview(false);
      notify("Network assignment saved");
    } catch (e) {
      if (isSnapshotChangedError(e)) {
        // Keep the draft intact and require a fresh preview against the updated inventory/bindings.
        previewSeqRef.current += 1;
        setPendingPreviewSeq(null);
        setReviewed(null);
        setStaleMessage(
          "Inventory or assignments changed since this preview. Review a fresh preview before saving; your draft was kept.",
        );
        return;
      }
      setError(mapWriteError(e).message);
    }
  }

  const profileOptions = buildAssignmentProfileOptions(profiles, savedPrimary, draftPrimary, upsertsBlocked);
  const canSelectUnmanagedToClear = upsertsBlocked && Boolean(primary);
  const canClearOrphanedAdditional = !primary && !draftPrimary && existingAdditional.length > 0;
  const choiceDisabled = profilesStatus === "pending" || (upsertsBlocked && !canSelectUnmanagedToClear);
  const confirmOnly = needsReconfirm && !hasLocalEdits;

  return (
    <div data-unsaved={hasUnsavedChanges || undefined}>
      <Section title="Network profile assignment">
        <p>
          Scoped to this network on one gateway. Preview the affected devices first, then apply using the reviewed
          token.
        </p>
        <NetworkAssignmentRestrictions
          isWan={isWan}
          isDisabled={isDisabled}
          isRouted={isRouted}
          canSelectUnmanagedToClear={canSelectUnmanagedToClear}
          needsReconfirm={needsReconfirm}
          reconfirmPrimary={reconfirmPrimary}
          reconfirmAdditional={reconfirmAdditional}
          profiles={profiles}
        />
        {staleMessage && (
          <div role="alert">
            <Note severity="warning" title="Preview out of date">
              <p>{staleMessage}</p>
            </Note>
          </div>
        )}
        {error && (
          <div role="alert">
            <Note severity="warning" title="Assignment failed">
              <p>{error}</p>
            </Note>
          </div>
        )}

        {primaryConflict && (
          <div role="alert">
            <Note severity="warning" title="Default profile changed elsewhere">
              <p>
                You chose <strong>{profileDisplayName(profiles, draftPrimary)}</strong>, but someone has since saved{" "}
                <strong>{profileDisplayName(profiles, savedPrimary)}</strong>. Choose which one to keep before you preview.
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
          <p role="alert">Replace or remove missing profiles before previewing this assignment.</p>
        )}
        {profilesStatus === "pending" && <Loading layout="text" data-settings-loading="true">Loading profiles…</Loading>}
        <SavingFields saving={saveMutation.isPending}>
          <div className="field">
            Default profile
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
          </div>

          <NetworkAssignmentImpactHelp
            draftPrimary={draftPrimary}
            draftAdditional={draftAdditional}
            primary={primary}
            existingAdditional={existingAdditional}
            profiles={profiles}
          />

          {canClearOrphanedAdditional && (
            <OrphanedAdditionalFieldset
              existingAdditional={existingAdditional}
              draftAdditional={draftAdditional}
              profiles={profiles}
              onToggle={(pid, checked) => {
                editDraft("", checked ? [...draftAdditional, pid] : draftAdditional.filter((x) => x !== pid));
              }}
            />
          )}

          {draftPrimary && !isWan && !isDisabled && profilesStatus !== "pending" && (
            <NamedAdditionalProfilesFieldset
              savedAdditional={savedAdditional}
              profiles={profiles}
              removalOnly={upsertsBlocked}
              draftPrimary={draftPrimary}
              draftAdditional={draftAdditional}
              onToggle={(pid, checked) => {
                editDraft(draftPrimary, checked ? [...draftAdditional, pid] : draftAdditional.filter((x) => x !== pid));
              }}
            />
          )}

        </SavingFields>
        {activeReviewed && (
          <NetworkPreviewSummary
            edge={network.edge}
            changes={previewChanges}
            coreTruncated={coreTruncated}
            profiles={profiles}
            showAll={showAllPreview}
            onToggleShowAll={() => setShowAllPreview((v) => !v)}
          />
        )}

        <div className="live-banner-actions">
          <button
            type="button"
            className="action secondary"
            disabled={!hasChanges || isPreviewing}
            onClick={() => void runPreview()}
          >
            {assignmentPreviewButtonLabel(isPreviewing, confirmOnly)}
          </button>
          <button
            type="button"
            className="action primary"
            disabled={!previewToken || !activeReviewed || !hasChanges || saveMutation.isPending}
            onClick={() => void applyReviewed()}
          >
            {assignmentApplyButtonLabel(saveMutation.isPending, confirmOnly)}
          </button>
          {hasUnsavedChanges && (
            <button
              type="button"
              className="text-link"
              onClick={() => {
                setDraft(null);
                invalidatePreview();
              }}
            >
              Cancel
            </button>
          )}
        </div>
      </Section>
    </div>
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
}: Readonly<{ policyRow: PolicyRow; policies: readonly PolicyRow[]; stale: boolean; onReload: () => Promise<void> }>) {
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
    <Section title="Destination firewall">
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
          <div className="field">
            Destination firewall
            <Choice
              label="Destination firewall"
              value={destination}
              disabled={!canFullEdit}
              options={options(FW_MODE)}
              onChange={(v) => patchDraft({ destination: v === "enforce" || v === "monitor" ? v : "off" })}
            />
            {policyRow.enforce_warning && <small>{policyRow.enforce_warning}</small>}
          </div>
          {destination !== "off" && (
            <>
              <Toggle
                label="Admit entries from DNS answers"
                value={addEntries}
                onChange={(next) => patchDraft({ add_entries: next })}
              />
              {addEntries ? (
                <>
                  <div className="field">
                    Scope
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
                  </div>
                  {destination === "enforce" && (
                    <>
                      <Toggle
                        label="Confirm before answering (Enforce)"
                        value={confirmBeforeAnswer}
                        onChange={(v) => patchDraft({ confirm_before_answer: v })}
                      />
                      {confirmBeforeAnswer ? (
                        <p>Returns SERVFAIL if any address cannot be confirmed, including when the set is full.</p>
                      ) : (
                        <div className="field">
                          When set is full
                          <Choice
                            label="When set is full"
                            value={onFull}
                            disabled={!canFullEdit}
                            options={options(FW_ON_FULL)}
                            onChange={(v) => patchDraft({ on_full: v === "servfail" ? "servfail" : "reply_anyway" })}
                          />
                        </div>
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

function GlobalFirewallGraceStatus({
  pending,
  hasData,
  graceS,
  overridden,
}: Readonly<{
  pending: boolean;
  hasData: boolean;
  graceS: number | undefined;
  overridden: boolean;
}>) {
  if (pending && !hasData) return <Loading layout="text">Loading global firewall grace…</Loading>;
  if (graceS === undefined) return null;
  return (
    <FactList
      rows={[
        {
          label: "Grace after DNS expiry (global)",
          value: (
            <>
              {fmt(graceS)} s{" "}
              <State tone={overridden ? "amber" : "gray"}>{overridden ? "Overridden" : "Default"}</State>
            </>
          ),
        },
      ]}
    />
  );
}

function GlobalFirewallGraceReference({
  go,
}: Readonly<{
  go: Go;
}>) {
  const settingsQuery = useSettings();
  const data = settingsQuery.data;
  const graceS = data?.settings.firewall?.grace_s;
  const overridden = Boolean(data?.stored.includes("firewall.grace_s"));

  return (
    <Section title="Global firewall grace">
      <p>
        Applies across all gateways and networks (0–86,400 seconds, Core default 120 s). Edit this global setting under
        Settings → Destination firewall.
      </p>
      {Boolean(settingsQuery.error) && (
        <ReadErrorNote
          title={data ? "Showing last loaded global firewall grace" : "Could not load global firewall grace"}
          prefix={data ? "Could not refresh settings: " : undefined}
          error={settingsQuery.error}
          retrying={settingsQuery.isFetching}
          onRetry={() => void settingsQuery.refetch()}
        />
      )}
      <GlobalFirewallGraceStatus
        pending={settingsQuery.isPending}
        hasData={Boolean(data)}
        graceS={graceS}
        overridden={overridden}
      />
      <LinkRow
        go={go}
        page="settings"
        id="firewall"
        label="Edit global grace in Settings → Destination firewall"
        meta="Global setting"
        icon={<ShieldCheck size={16} />}
      />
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
    ...(rule.rule_id ? [{ label: "Rule ID", value: <code>{escapeControl(rule.rule_id)}</code> }] : []),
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

function NetworkRelatedSection({
  edge,
  gatewayLabel,
  gatewayRemoved,
  primary,
  additional,
  profiles,
  profilesStatus,
  clients,
  alerts,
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
  alerts: readonly Alert[];
  go: Go;
}>) {
  const [showAllClients, setShowAllClients] = useState(false);
  const alertPage = useListPage(alerts, "alerts");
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

      {assignedProfiles.length > 0 && profilesStatus === "pending" && <Loading layout="text">Loading profiles…</Loading>}
      {assignedProfiles.length > 0 && profilesStatus === "error" && profiles.length === 0 && <p>Profiles unavailable.</p>}
      {assignedProfiles.map((binding) => {
        const role = binding.additional ? "Additional profile" : "Default profile";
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
            label={profileDisplayName(profiles, binding.profile)}
            meta={role}
            icon={<ShieldCheck size={16} />}
          />
        );
      })}

      {alertPage.items.map((a) => (
        <LinkRow
          key={a.id}
          go={go}
          page="alerts"
          id={String(a.id)}
          label={escapeControl(a.title)}
          meta="Open alert"
          icon={<AlertTriangle size={16} />}
        />
      ))}

      {alertPage.pager}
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

function NetworkInspectorFrame({
  heading,
  dismiss,
  children,
}: Readonly<{
  heading: string;
  dismiss: () => void;
  children: ReactNode;
}>) {
  return (
    <>
      <div className="panel-head">
        <strong>{heading}</strong>
        <button type="button" className="icon" aria-label="Close details" onClick={dismiss}>
          <X />
        </button>
      </div>
      <div className="panel-body">{children}</div>
    </>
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
    return (
      <>
        <State tone={network.enabled ? "green" : "gray"}>{network.enabled ? "Enabled" : "Disabled"}</State>
        {network.vlan != null && <> · VLAN {network.vlan}</>}
      </>
    );
  }
  if (gatewayRemoved) return <State tone="amber">Gateway removed</State>;
  if (networkAbsent) return <State tone="amber">Not in current inventory</State>;
  if (networksPending) return <Loading layout="text">Loading inventory…</Loading>;
  return <State tone="red">Inventory unavailable</State>;
}

function formatDefaultProfileFact(
  profiles: readonly ProfileDef[],
  primary: BindingView | undefined,
  statusBadge: { label: string; tone: string } | null,
  state: { pending: boolean; error: boolean; hasData: boolean },
): ReactNode {
  if (state.pending) return <Loading layout="text">Loading…</Loading>;
  if (state.error && !state.hasData) return "Unavailable";
  return (
    <>
      {profileDisplayName(profiles, primary?.profile)}
      {statusBadge && (
        <>
          {" "}
          <State tone={statusBadge.tone}>{statusBadge.label}</State>
        </>
      )}
    </>
  );
}

function formatAdditionalProfilesFact(
  profiles: readonly ProfileDef[],
  additional: readonly BindingView[],
  state: { pending: boolean; error: boolean; hasData: boolean },
): ReactNode {
  if (state.pending) return <Loading layout="text">Loading…</Loading>;
  if (state.error && !state.hasData) return "Unavailable";
  if (additional.length === 0) return "None";
  return additional
    .map((b) => {
      const label = profileDisplayName(profiles, b.profile);
      return b.state === "active" ? label : `${label} (${bindingStateLabel(b.state)})`;
    })
    .join(", ");
}

function formatPolicyFact(
  policyRow: PolicyRow | undefined,
  format: (policy: NetworkPolicy) => string,
  state: { pending: boolean; error: boolean; hasData: boolean },
): ReactNode {
  if (state.pending) return <Loading layout="text">Loading…</Loading>;
  if (state.error && !state.hasData) return "Unavailable";
  if (!policyRow) return "—";
  return (
    <>
      {format(policyRow.policy)}
      {policyRow.suspended && (
        <>
          {" "}
          <State tone="amber">Suspended</State>
        </>
      )}
    </>
  );
}

function formatGraceFact(
  graceS: number | undefined,
  overridden: boolean,
  state: { pending: boolean; error: boolean; hasData: boolean },
): ReactNode {
  if (state.pending) return <Loading layout="text">Loading…</Loading>;
  if (state.error && !state.hasData) return "Unavailable";
  if (graceS === undefined) return "—";
  return (
    <>
      {fmt(graceS)} s <State tone={overridden ? "amber" : "gray"}>{overridden ? "Overridden" : "Default"}</State>
    </>
  );
}

function buildNetworkInspectorFacts(params: {
  networkId: string;
  network: NetworkView | undefined;
  primary: BindingView | undefined;
  additional: readonly BindingView[];
  policyRow: PolicyRow | undefined;
  edgeUnifi: UnifiEdgeStatus | undefined;
  profiles: readonly ProfileDef[];
  protection: NetworkProtectionSummary;
  bindingsState: { pending: boolean; error: boolean; hasData: boolean };
  policiesState: { pending: boolean; error: boolean; hasData: boolean };
  settingsState: { pending: boolean; error: boolean; hasData: boolean };
  graceS: number | undefined;
  graceOverridden: boolean;
}): FactRow[] {
  const {
    networkId,
    network,
    primary,
    additional,
    policyRow,
    edgeUnifi,
    profiles,
    protection,
    bindingsState,
    policiesState,
    settingsState,
    graceS,
    graceOverridden,
  } = params;
  const netSubnets = network?.subnets ?? [];
  const bindingsUnavailable = (bindingsState.pending || bindingsState.error) && !bindingsState.hasData;
  const statusBadge = bindingsUnavailable ? null : assignmentStatusBadge(primary, additional, edgeUnifi);

  return [
    { label: "Network ID", value: <code>{escapeControl(networkId)}</code> },
    ...(network?.purpose ? [{ label: "Purpose", value: escapeControl(network.purpose) }] : []),
    ...(network ? [{ label: "VLAN", value: network.vlan != null ? String(network.vlan) : "Default" }] : []),
    ...(network ? [{ label: "Subnets", value: netSubnets.length > 0 ? netSubnets.join(", ") : "—" }] : []),
    { label: "Default profile", value: formatDefaultProfileFact(profiles, primary, statusBadge, bindingsState) },
    { label: "Additional profiles", value: formatAdditionalProfilesFact(profiles, additional, bindingsState) },
    {
      label: "Destination firewall",
      value: formatPolicyFact(policyRow, (p) => formatFirewallSummary(p), policiesState),
    },
    { label: "Redirect verification", value: <State tone={protection.tone}>{protection.label}</State> },
    { label: "DNS expiry grace (global)", value: formatGraceFact(graceS, graceOverridden, settingsState) },
  ];
}

function absentNetworkMessage(gatewayRemoved: boolean, edgeUnifi: UnifiEdgeStatus | undefined): string {
  if (gatewayRemoved) {
    return "The gateway that owned this network was removed from Core. Surviving cleanup rules and inactive bindings remain accessible here.";
  }
  if (edgeUnifi && !edgeUnifi.last_complete_read) {
    return "Core has not received a complete inventory read from this controller yet. Incomplete reads do not delete networks; inactive assignments can still be removed in Settings.";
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
          <p>{absentNetworkMessage(gatewayRemoved, edgeUnifi)}</p>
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
}: Readonly<{
  networksQuery: InspectorRead;
  bindingsQuery: InspectorRead;
  policiesQuery: InspectorRead;
  profilesQuery: InspectorRead;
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
      <Section title="Network profile assignment">
        <Loading layout="fields" data-settings-loading="true">Loading network assignments…</Loading>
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
        readFailures={networksQuery.errorUpdateCount + bindingsQuery.errorUpdateCount + profilesQuery.errorUpdateCount}
        readBindings={async () => (await bindingsQuery.refetch({ throwOnError: true })).data ?? []}
      />
    );
  }
  // Cached inactive bindings can still be removed. Core validates the preview token at save.
  if (networksQuery.isLoadingError) return null;
  if (networksQuery.status === "pending") {
    return (
      <Section title="Network profile assignment">
        <Loading layout="fields" data-settings-loading="true">Loading network inventory…</Loading>
      </Section>
    );
  }
  return (
    <InactiveBindingCleanupEditor
      key={`cleanup:${parsed.edge}:${parsed.networkId}:${generationForCleanup}`}
      edge={parsed.edge}
      networkId={parsed.networkId}
      generation={generationForCleanup}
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
    networkAlerts: (sources.alerts ?? []).filter((a) => a.edge === edge && alertNetworkId(a.details) === networkId),
  };
}

function NetworkInspectorEmptyState({
  title,
  dismiss,
  networksQuery,
  bindingsQuery,
  policiesQuery,
}: Readonly<{
  title: string;
  dismiss: () => void;
  networksQuery: { isPending: boolean; error: unknown; isFetching: boolean; refetch: () => Promise<unknown> };
  bindingsQuery: { isPending: boolean; error: unknown; isFetching: boolean; refetch: () => Promise<unknown> };
  policiesQuery: { isPending: boolean; error: unknown; isFetching: boolean; refetch: () => Promise<unknown> };
}>) {
  if (networksQuery.isPending || bindingsQuery.isPending || policiesQuery.isPending) {
    return (
      <NetworkInspectorFrame heading={title} dismiss={dismiss}>
        <div className="tab-body">
          <Loading data-settings-loading="true">Loading network…</Loading>
        </div>
      </NetworkInspectorFrame>
    );
  }
  const firstCoreError = networksQuery.error ?? bindingsQuery.error ?? policiesQuery.error;
  if (firstCoreError) {
    return (
      <NetworkInspectorFrame heading="Network unavailable" dismiss={dismiss}>
        <div className="tab-body">
          <ReadErrorNote
            title="Could not load network details"
            error={firstCoreError}
            retrying={networksQuery.isFetching || bindingsQuery.isFetching || policiesQuery.isFetching}
            onRetry={() => {
              void networksQuery.refetch();
              void bindingsQuery.refetch();
              void policiesQuery.refetch();
            }}
          />
        </div>
      </NetworkInspectorFrame>
    );
  }
  return (
    <NetworkInspectorFrame heading="Network not found" dismiss={dismiss}>
      <div className="tab-body">
        <Note severity="warning" title="Network not found">
          <p>
            This network is not present in the latest UniFi inventory and has no saved assignments, policies, or pending
            cleanup records.
          </p>
        </Note>
      </div>
    </NetworkInspectorFrame>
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
  const settingsQuery = useSettings();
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
  const protection = networkProtectionSummary(policyRow, { ...policyState, edgeOffline });
  const title = resolveNetworkInspectorTitle(network, policyRow, primary, additional, parsed?.networkId || networkKey);

  if (!parsed) {
    return (
      <NetworkInspectorFrame heading="Invalid network" dismiss={dismiss}>
        <div className="tab-body">
          <Note severity="warning" title="Invalid network route">
            <p>Network routes require both gateway and network identifiers.</p>
          </Note>
        </div>
      </NetworkInspectorFrame>
    );
  }

  const hasAnyRecord = Boolean(network || policyRow || primary || additional.length > 0);
  if (!hasAnyRecord) {
    return (
      <NetworkInspectorEmptyState
        title={title}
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
    primary,
    additional,
    policyRow,
    edgeUnifi,
    profiles,
    protection,
    bindingsState: {
      pending: bindingsQuery.isPending,
      error: Boolean(bindingsQuery.error),
      hasData: bindingsQuery.data !== undefined,
    },
    policiesState: {
      pending: policiesQuery.isPending,
      error: Boolean(policiesQuery.error),
      hasData: policiesQuery.data !== undefined,
    },
    settingsState: {
      pending: settingsQuery.isPending,
      error: Boolean(settingsQuery.error),
      hasData: settingsQuery.data !== undefined,
    },
    graceS: settingsQuery.data?.settings.firewall?.grace_s,
    graceOverridden: Boolean(settingsQuery.data?.stored.includes("firewall.grace_s")),
  });

  const readErrors = (
    <NetworkInspectorReadErrors
      networksQuery={networksQuery}
      bindingsQuery={bindingsQuery}
      policiesQuery={policiesQuery}
      profilesQuery={profilesQuery}
    />
  );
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
      <Section title="Network details">
        <FactList rows={facts} />
      </Section>
      {policyRow && <HelperVerificationSection policyRow={policyRow} protection={protection} />}
      {policyRow && policyRow.nat.length > 0 && (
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
        alerts={networkAlerts}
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
        />
      )}
      <GlobalFirewallGraceReference go={go} />
    </>
  );

  return (
    <NetworkInspectorFrame heading={title} dismiss={dismiss}>
      <Panels
        tab={tab}
        setTab={setTab}
        items={[
          { label: "Overview", content: overview },
          { label: "Settings", content: settings },
        ]}
      />
    </NetworkInspectorFrame>
  );
}
