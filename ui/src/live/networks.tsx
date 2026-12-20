import { useEffect, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from "react";
import {
  AlertTriangle,
  ArrowDown,
  ArrowUp,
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
} from "@/api/types";
import { assignmentReason } from "@/features/unifi/reasons";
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
import { relativeTime, timestamp } from "../../console/time";
import { liveListCount, shouldSelectLiveRow } from "./helpers";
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
  displayedIpv6Text,
  dnsStateLabel,
  formatFirewallSummary,
  formatIpv6Policy,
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
import { useLiveSession } from "./provider";
import { ReadErrorNote } from "./read-note";
import { unifiClientRowId } from "./unifi-identity";
import { mapWriteError } from "./write-feedback";

export { decodeNetworkKey, encodeNetworkKey } from "./network-model";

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
  const ariaSort = active ? (sort.desc ? "descending" : "ascending") : "none";
  return (
    <th aria-sort={ariaSort}>
      <button type="button" onClick={() => onSort(column)}>
        {label}
        {active ? sort.desc ? <ArrowDown size={13} aria-hidden /> : <ArrowUp size={13} aria-hidden /> : null}
      </button>
    </th>
  );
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
  const ipv6Text = displayedIpv6Text(row.policyRow, policyState);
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
      <td>
        {bindingsPending && !bindingsHasData
          ? "Loading…"
          : bindingsError && !bindingsHasData
            ? "Unavailable"
            : profileDisplayName(profiles, row.primary?.profile)}
        {bindingsError && bindingsHasData ? " (stale)" : ""}
        {statusBadge && (
          <>
            {" "}
            <State tone={statusBadge.tone}>{statusBadge.label}</State>
          </>
        )}
      </td>
      <td>{escapeControl(ipv6Text)}</td>
      <td>{escapeControl(firewallText)}</td>
      <td>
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

  const protections = useMemo(() => {
    const map = new Map<string, NetworkProtectionSummary>();
    for (const r of allRows) {
      map.set(r.key, networkProtectionSummary(r.policyRow, policyState));
    }
    return map;
  }, [allRows, policyState]);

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
    const seen = new Map<string, string>();
    for (const p of profiles) {
      if (p.id && p.id !== NONE_PROFILE) seen.set(p.id, p.name || p.id);
    }
    for (const b of bindings) {
      if (b.profile !== NONE_PROFILE && !seen.has(b.profile)) seen.set(b.profile, b.profile);
    }
    return [
      { value: "", label: "All profiles" },
      { value: NONE_PROFILE, label: "None" },
      ...[...seen.entries()]
        .toSorted((a, b) => a[1].localeCompare(b[1]))
        .map(([value, label]) => ({ value, label })),
    ];
  }, [profiles, bindings]);

  const needle = search.trim().toLowerCase();
  const bindingsUnavailable = (bindingsQuery.isPending || Boolean(bindingsQuery.error)) && bindingsQuery.data === undefined;

  const visible = useMemo(() => {
    const filtered = allRows.filter((row) => {
      const protection = protections.get(row.key) ?? networkProtectionSummary(row.policyRow, policyState);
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
    networksQuery.isPending && bindingsQuery.isPending && policiesQuery.isPending && allRows.length === 0;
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
              <SortableHeader column="ipv6" label="IPv6 DNS" sort={sort} onSort={toggleSort} />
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
                protection={protections.get(row.key) ?? networkProtectionSummary(row.policyRow, policyState)}
                rowLink={rowLink}
                selectRow={selectRow}
              />
            ))}
          </tbody>
        </table>
        {initialLoading && <p className="log-empty">Loading networks…</p>}
        {!initialLoading && !anyHardError && visible.length === 0 && (
          <p className="log-empty">
            {allRows.length === 0
              ? "No UniFi networks reported yet. Connect a UniFi controller on a gateway."
              : "No matching networks."}
          </p>
        )}
      </div>
      <footer className="live-pager">
        <output>{liveListCount(visible.length, allRows.length, "network", "networks")}</output>
      </footer>
    </>
  );
}

function buildBindingChanges({
  edge,
  networkId,
  generation,
  primary,
  existingAdditional,
  draftPrimary,
  draftAdditional,
}: {
  edge: string;
  networkId: string;
  generation: string;
  primary: BindingView | undefined;
  existingAdditional: BindingView[];
  draftPrimary: string;
  draftAdditional: string[];
}): BindingChanges {
  const upsert: BindingChanges["upsert"] = [];
  const del: string[] = [];

  if (!draftPrimary) {
    // Delete only additional bindings the user explicitly cleared (e.g., switching to Unmanaged or unchecking
    // orphaned additional profiles), plus the primary binding if one existed.
    const desiredSet = new Set(draftAdditional);
    for (const b of existingAdditional) {
      if (!desiredSet.has(b.profile)) del.push(b.id);
    }
    if (primary) del.push(primary.id);
    return { upsert, delete: del };
  }

  if (primary?.profile !== draftPrimary || primary.state === "controller_changed") {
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
  for (const b of existingAdditional) {
    if (!desiredSet.has(b.profile)) del.push(b.id);
    else if (b.state === "controller_changed") {
      upsert.push({
        id: b.id,
        generation,
        edge,
        object: networkId,
        profile: b.profile,
        additional: true,
      });
    }
  }
  const existingSet = new Set(existingAdditional.map((b) => b.profile));
  for (const pid of desiredSet) {
    if (!existingSet.has(pid)) {
      upsert.push({
        id: null,
        generation,
        edge,
        object: networkId,
        profile: pid,
        additional: true,
      });
    }
  }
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
  changes,
  coreTruncated,
  profiles,
  showAll,
  onToggleShowAll,
}: Readonly<{
  changes: readonly PreviewChange[];
  coreTruncated: boolean;
  profiles: readonly ProfileDef[];
  showAll: boolean;
  onToggleShowAll: () => void;
}>) {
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

function NetworkAssignmentEditor({
  network,
  primary,
  existingAdditional,
  profiles,
  profilesError,
  profilesLoaded,
  profilesFetching,
  onRetryProfiles,
}: Readonly<{
  network: NetworkView;
  primary: BindingView | undefined;
  existingAdditional: BindingView[];
  profiles: ProfileDef[];
  profilesError?: unknown;
  profilesLoaded: boolean;
  profilesFetching: boolean;
  onRetryProfiles: () => void;
}>) {
  const { notify } = useLiveSession();
  const previewMutation = usePreviewBindings();
  const saveMutation = useSaveBindings();

  const isWan = network.purpose === "wan";
  const isDisabled = !network.enabled;
  const isRouted = isRoutedNetworkPurpose(network.purpose);
  const upsertsBlocked = isWan || isDisabled || (Boolean(profilesError) && !profilesLoaded);

  const savedPrimary = primary?.profile ?? "";
  const savedAdditional = useMemo(
    () => existingAdditional.map((b) => b.profile).toSorted((a, b) => a.localeCompare(b)),
    [existingAdditional],
  );
  const [draft, setDraft] = useState<{ primary: string; additional: string[] } | null>(null);
  const [reviewed, setReviewed] = useState<ReviewedPreview | null>(null);
  const [pendingPreviewSeq, setPendingPreviewSeq] = useState<number | null>(null);
  const [showAllPreview, setShowAllPreview] = useState(false);
  const [error, setError] = useState("");
  const [staleMessage, setStaleMessage] = useState("");

  const draftPrimary = draft?.primary ?? savedPrimary;
  const draftAdditional = draft?.additional ?? savedAdditional;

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
        primary,
        existingAdditional,
        draftPrimary,
        draftAdditional,
      }),
    [network.edge, network.id, network.generation, primary, existingAdditional, draftPrimary, draftAdditional],
  );
  const changesKey = useMemo(
    () => bindingChangesFingerprint(network.generation, primary, existingAdditional, changes),
    [network.generation, primary, existingAdditional, changes],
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
  const hasChanges = (hasUpserts && !upsertsBlocked) || (hasDeletes && !hasUpserts);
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
      if (
        previewSeqRef.current !== seq ||
        latestContextRef.current.key !== snapshotKey ||
        latestContextRef.current.generation !== snapshotGeneration
      ) {
        return;
      }
      setReviewed({ preview: res, changes: snapshotChanges, key: snapshotKey, generation: snapshotGeneration });
    } catch (e) {
      if (
        previewSeqRef.current !== seq ||
        latestContextRef.current.key !== snapshotKey ||
        latestContextRef.current.generation !== snapshotGeneration
      ) {
        return;
      }
      setReviewed(null);
      setError(mapWriteError(e).message);
    } finally {
      if (previewSeqRef.current === seq) {
        setPendingPreviewSeq(null);
      }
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
      if (e instanceof ApiError && e.status === 409 && e.code === "snapshot_changed") {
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

  const knownProfileIds = new Set(profiles.map((p) => p.id).filter((id): id is string => Boolean(id)));
  const missingSavedPrimaryOption =
    savedPrimary && savedPrimary !== NONE_PROFILE && !knownProfileIds.has(savedPrimary)
      ? [{ value: savedPrimary, label: `${savedPrimary} (missing profile)` }]
      : [];

  const profileOptions = upsertsBlocked
    ? [
        { value: "", label: "Unmanaged (no network profile)" },
        ...(savedPrimary && savedPrimary !== ""
          ? [
              {
                value: savedPrimary,
                label:
                  savedPrimary === NONE_PROFILE
                    ? "None (refuse ordinary DNS, keep interception)"
                    : profileDisplayName(profiles, savedPrimary),
              },
            ]
          : []),
      ]
    : [
        { value: "", label: "Unmanaged (no network profile)" },
        { value: NONE_PROFILE, label: "None (refuse ordinary DNS, keep interception)" },
        ...missingSavedPrimaryOption,
        ...profiles
          .filter((p) => p.id && p.id !== NONE_PROFILE)
          .map((p) => ({ value: p.id as string, label: p.name || (p.id as string) })),
      ];

  const canSelectUnmanagedToClear = upsertsBlocked && Boolean(primary);
  const canClearOrphanedAdditional = !draftPrimary && existingAdditional.length > 0;
  const choiceDisabled = upsertsBlocked && !canSelectUnmanagedToClear;

  const previewButtonLabel = isPreviewing
    ? "Previewing…"
    : needsReconfirm && !hasLocalEdits
      ? "Preview confirmation"
      : "Preview changes";
  const applyButtonLabel = saveMutation.isPending
    ? "Saving…"
    : needsReconfirm && !hasLocalEdits
      ? "Confirm assignment"
      : "Apply assignment";

  return (
    <div data-unsaved={hasUnsavedChanges || undefined}>
      <Section title="Network profile assignment">
        <p>
          Scoped to this network on one gateway. Preview the affected devices first, then apply using the reviewed
          token.
        </p>
        {isWan && (
          <Note title="WAN network cannot be assigned">
            <p>
              WAN networks carry upstream traffic and do not serve local clients; Core refuses DNS profile assignments
              on WAN networks.
              {canSelectUnmanagedToClear ? " Existing inactive assignments can still be removed by selecting Unmanaged." : ""}
            </p>
          </Note>
        )}
        {!isWan && isDisabled && (
          <Note title="Disabled network cannot be assigned">
            <p>
              This network is disabled in UniFi; Core refuses creating or reconfirming DNS profile assignments while it
              is disabled.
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
        {Boolean(profilesError) && !profilesLoaded && (
          <ReadErrorNote
            title="Could not load profiles"
            error={profilesError}
            retrying={profilesFetching}
            onRetry={onRetryProfiles}
          />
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

        <div className="field">
          Default profile
          <Choice
            label="Default profile"
            value={draftPrimary}
            options={profileOptions}
            disabled={choiceDisabled}
            onChange={(v) => {
              if (upsertsBlocked && v !== "") return;
              setDraft({ primary: v, additional: v ? draftAdditional : [] });
              invalidatePreview();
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
          <fieldset className="field">
            <legend>Saved additional profiles (inactive without default profile)</legend>
            <p>
              These additional profiles are inactive until a default profile is assigned. Uncheck any profile to remove
              it, or select a default profile above.
            </p>
            {existingAdditional.map((b) => {
              const checked = draftAdditional.includes(b.profile);
              return (
                <label key={b.id} className="row">
                  <input
                    type="checkbox"
                    checked={checked}
                    onChange={(e) => {
                      setDraft({
                        primary: "",
                        additional: e.target.checked
                          ? [...draftAdditional, b.profile]
                          : draftAdditional.filter((x) => x !== b.profile),
                      });
                      invalidatePreview();
                    }}
                  />
                  <span>
                    {profileDisplayName(profiles, b.profile)}{" "}
                    <State tone="amber">{bindingStateLabel(b.state)}</State>
                  </span>
                </label>
              );
            })}
          </fieldset>
        )}

        {draftPrimary && !upsertsBlocked && (
          <fieldset className="field">
            <legend>Additional profiles (named DoH / DoT)</legend>
            {profiles
              .filter((p) => p.id && p.id !== NONE_PROFILE && p.id !== draftPrimary)
              .map((p) => {
                const pid = p.id as string;
                const checked = draftAdditional.includes(pid);
                return (
                  <label key={pid} className="row">
                    <input
                      type="checkbox"
                      checked={checked}
                      onChange={(e) => {
                        setDraft({
                          primary: draftPrimary,
                          additional: e.target.checked
                            ? [...draftAdditional, pid]
                            : draftAdditional.filter((x) => x !== pid),
                        });
                        invalidatePreview();
                      }}
                    />
                    <span>{escapeControl(p.name || pid)}</span>
                  </label>
                );
              })}
          </fieldset>
        )}

        {activeReviewed && (
          <NetworkPreviewSummary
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
            {previewButtonLabel}
          </button>
          <button
            type="button"
            className="action primary"
            disabled={!previewToken || !activeReviewed || !hasChanges || saveMutation.isPending}
            onClick={() => void applyReviewed()}
          >
            {applyButtonLabel}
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

interface NetworkPolicyDraft {
  ipv6: NetworkPolicy["ipv6"];
  destination: NetworkPolicy["destination"];
  addEntries: boolean;
  granularity: NetworkPolicy["granularity"];
  onFull: NetworkPolicy["on_full"];
  confirmBeforeAnswer: boolean;
}

function normalizePolicy(
  dest: NetworkPolicy["destination"],
  ae: boolean,
  g: NetworkPolicy["granularity"],
  f: NetworkPolicy["on_full"],
  c: boolean,
) {
  if (dest === "off") {
    return {
      addEntries: true,
      granularity: "per_device" as const,
      onFull: "reply_anyway" as const,
      confirm: false,
    };
  }
  if (!ae) {
    return {
      addEntries: false,
      granularity: "per_device" as const,
      onFull: "reply_anyway" as const,
      confirm: false,
    };
  }
  if (dest !== "enforce") {
    return {
      addEntries: true,
      granularity: g,
      onFull: "reply_anyway" as const,
      confirm: false,
    };
  }
  return {
    addEntries: true,
    granularity: g,
    onFull: c ? ("reply_anyway" as const) : f,
    confirm: c,
  };
}

function NetworkPolicyEditor({ policyRow }: Readonly<{ policyRow: PolicyRow }>) {
  const { notify } = useLiveSession();
  const savePolicy = useSaveNetworkPolicy();
  const saved = policyRow.policy;

  const savedIpv6 = saved.ipv6 ?? "reject";
  const savedDestination = saved.destination ?? "off";
  const savedAddEntries = saved.add_entries ?? true;
  const savedGranularity = saved.granularity ?? "per_device";
  const savedOnFull = saved.on_full ?? "reply_anyway";
  const savedConfirm = saved.confirm_before_answer ?? false;

  const [draft, setDraft] = useState<NetworkPolicyDraft | null>(null);
  const [actionError, setActionError] = useState("");

  const canFullEdit = policyRow.editable && !policyRow.off_only;
  const canTurnOffOnly = policyRow.editable && policyRow.off_only;
  const savedIsDefault = isDefaultNetworkPolicy(saved);

  function patchDraft(patch: Partial<NetworkPolicyDraft>) {
    if (!canFullEdit) return;
    setActionError("");
    setDraft((prev) => {
      const base: NetworkPolicyDraft = prev ?? {
        ipv6: savedIpv6,
        destination: savedDestination,
        addEntries: savedAddEntries,
        granularity: savedGranularity,
        onFull: savedOnFull,
        confirmBeforeAnswer: savedConfirm,
      };
      return { ...base, ...patch };
    });
  }

  const ipv6 = draft?.ipv6 ?? savedIpv6;
  const destination = draft?.destination ?? savedDestination;
  const addEntries = draft?.addEntries ?? savedAddEntries;
  const granularity = draft?.granularity ?? savedGranularity;
  const onFull = draft?.onFull ?? savedOnFull;
  const confirmBeforeAnswer = draft?.confirmBeforeAnswer ?? savedConfirm;

  const effective = normalizePolicy(destination, addEntries, granularity, onFull, confirmBeforeAnswer);
  const savedEffective = normalizePolicy(
    savedDestination,
    savedAddEntries,
    savedGranularity,
    savedOnFull,
    savedConfirm,
  );

  const hasLocalEdits =
    canFullEdit &&
    (ipv6 !== savedIpv6 ||
      destination !== savedDestination ||
      effective.addEntries !== savedEffective.addEntries ||
      effective.granularity !== savedEffective.granularity ||
      effective.onFull !== savedEffective.onFull ||
      effective.confirm !== savedEffective.confirm);
  const needsReconfirm = Boolean(policyRow.suspended) && canFullEdit;

  async function savePolicyPayload(policy: NetworkPolicy, successNotice: string) {
    if (!policyRow.generation) {
      throw new Error("Controller generation is unavailable for this network.");
    }
    setActionError("");
    try {
      await savePolicy.mutateAsync({
        edge: policyRow.edge,
        generation: policyRow.generation,
        policy,
      });
      setDraft(null);
      notify(successNotice);
    } catch (e) {
      throw new Error(mapWriteError(e).message, { cause: e });
    }
  }

  async function handleSave() {
    await savePolicyPayload(
      {
        network: policyRow.network,
        ipv6,
        destination,
        add_entries: effective.addEntries,
        granularity: effective.granularity,
        on_full: effective.onFull,
        confirm_before_answer: effective.confirm,
      },
      needsReconfirm && !hasLocalEdits ? "Network policy confirmed" : "Network policy saved",
    );
  }

  async function handleConfirmOnly() {
    setActionError("");
    try {
      await handleSave();
    } catch (e) {
      setActionError(e instanceof Error ? e.message : errorMessage(e));
    }
  }

  async function handleTurnOff() {
    setActionError("");
    try {
      await savePolicyPayload(
        {
          network: policyRow.network,
          ipv6: "reject",
          destination: "off",
          add_entries: true,
          granularity: "per_device",
          on_full: "reply_anyway",
          confirm_before_answer: false,
        },
        "Network policy turned off",
      );
    } catch (e) {
      setActionError(e instanceof Error ? e.message : errorMessage(e));
    }
  }

  return (
    <Section title="IPv6 DNS and destination firewall">
      {policyRow.suspended && (
        <Note severity="warning" title="Policy suspended">
          <p>
            {escapeControl(policyRow.suspended)} Saved firewall and IPv6 settings are inactive until confirmed under
            the current controller generation.
          </p>
          {canFullEdit && !hasLocalEdits && (
            <div className="live-banner-actions">
              <button
                type="button"
                className="action primary"
                disabled={savePolicy.isPending}
                onClick={() => void handleConfirmOnly()}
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
                onClick={() => void handleTurnOff()}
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
      <InlineEdit
        dirty={hasLocalEdits}
        unsaved={hasLocalEdits}
        cancel={() => {
          setDraft(null);
          setActionError("");
        }}
        apply={handleSave}
        submit={needsReconfirm ? "Save and confirm policy" : "Save policy"}
      >
        <fieldset disabled={!canFullEdit}>
          <div className="field">
            IPv6 DNS
            <Choice
              label="IPv6 DNS"
              value={ipv6}
              disabled={!canFullEdit}
              options={[
                { value: "reject", label: "Reject IPv6 DNS" },
                { value: "redirect", label: "Redirect IPv6 DNS to Picket" },
              ]}
              onChange={(v) => patchDraft({ ipv6: v === "redirect" ? "redirect" : "reject" })}
            />
          </div>
          <div className="field">
            Destination firewall
            <Choice
              label="Destination firewall"
              value={destination}
              disabled={!canFullEdit}
              options={[
                { value: "off", label: "Off" },
                { value: "monitor", label: "Monitor" },
                { value: "enforce", label: "Enforce" },
              ]}
              onChange={(v) =>
                patchDraft({
                  destination: v === "enforce" || v === "monitor" ? v : "off",
                  ...(v !== "enforce" ? { confirmBeforeAnswer: false } : {}),
                })
              }
            />
          </div>
          {destination !== "off" && (
            <>
              <Toggle
                label="Admit entries from DNS answers"
                value={addEntries}
                onChange={(next) =>
                  patchDraft({ addEntries: next, ...(next ? {} : { confirmBeforeAnswer: false }) })
                }
              />
              {addEntries ? (
                <>
                  <div className="field">
                    Scope
                    <Choice
                      label="Firewall scope"
                      value={granularity}
                      disabled={!canFullEdit}
                      options={[
                        { value: "per_device", label: "Requesting device" },
                        { value: "global", label: "All devices on this gateway" },
                      ]}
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
                        onChange={(v) => patchDraft({ confirmBeforeAnswer: v })}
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
                            options={[
                              { value: "reply_anyway", label: "Reply anyway" },
                              { value: "servfail", label: "Return SERVFAIL" },
                            ]}
                            onChange={(v) => patchDraft({ onFull: v === "servfail" ? "servfail" : "reply_anyway" })}
                          />
                        </div>
                      )}
                    </>
                  )}
                </>
              ) : (
                <p>DNS answers will not open destination firewall access for devices on this network.</p>
              )}
            </>
          )}
        </fieldset>
      </InlineEdit>
    </Section>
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
      {settingsQuery.isPending && !data ? (
        <p>Loading global firewall grace…</p>
      ) : graceS !== undefined ? (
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
      ) : null}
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

function HelperVerificationSection({
  policyRow,
  protection,
}: Readonly<{
  policyRow: PolicyRow;
  protection: NetworkProtectionSummary;
}>) {
  const status = policyRow.status;
  const effectiveIpv6 = policyRow.suspended ? "reject" : (policyRow.policy.ipv6 ?? "reject");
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
              {
                label: "Required DNS families",
                value: policyRow.redirect
                  ? effectiveIpv6 === "redirect"
                    ? "IPv4 redirect, IPv6 redirect"
                    : "IPv4 redirect, IPv6 reject"
                  : "None",
              },
            ]}
          />
          {(status.families ?? []).map((fam, idx) => (
            <div key={`${fam.family ?? "unknown"}:${idx}`} className="live-card">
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
  clients: readonly UnifiClientView[];
  alerts: readonly Alert[];
  go: Go;
}>) {
  const [showAllClients, setShowAllClients] = useState(false);
  const profileIds = useMemo(
    () => new Set(profiles.map((p) => p.id).filter((id): id is string => Boolean(id))),
    [profiles],
  );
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

      {primary && primary.profile !== NONE_PROFILE && (
        profileIds.has(primary.profile) ? (
          <LinkRow
            go={go}
            page="profiles"
            id={primary.profile}
            label={profileDisplayName(profiles, primary.profile)}
            meta="Default profile"
            icon={<ShieldCheck size={16} />}
          />
        ) : (
          <p>
            Default profile <code>{escapeControl(primary.profile)}</code> is no longer present in Core.
          </p>
        )
      )}

      {additional.map((b) =>
        profileIds.has(b.profile) ? (
          <LinkRow
            key={b.id}
            go={go}
            page="profiles"
            id={b.profile}
            label={profileDisplayName(profiles, b.profile)}
            meta="Additional profile"
            icon={<ShieldCheck size={16} />}
          />
        ) : (
          <p key={b.id}>
            Additional profile <code>{escapeControl(b.profile)}</code> is no longer present in Core.
          </p>
        ),
      )}

      {alerts.map((a) => (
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

  const network = parsed
    ? networksQuery.data?.find((n) => n.edge === parsed.edge && n.id === parsed.networkId)
    : undefined;
  const bindings = bindingsQuery.data ?? [];
  const primary = parsed ? primaryBindingOf(bindings, parsed.edge, parsed.networkId) : undefined;
  const additional = parsed ? additionalBindingsOf(bindings, parsed.edge, parsed.networkId) : [];
  const policyRow = parsed
    ? policiesQuery.data?.find((p) => p.edge === parsed.edge && p.network === parsed.networkId)
    : undefined;
  const edgeUnifi = parsed ? statusQuery.data?.edges.find((e) => e.edge === parsed.edge) : undefined;
  const edgeInfo = parsed ? edgesQuery.data?.find((e) => e.id === parsed.edge) : undefined;
  const gatewayRemoved = Boolean(parsed && edgesQuery.data !== undefined && !edgeInfo);
  const gatewayLabel = edgeInfo?.name || edgeUnifi?.name || parsed?.edge || "";
  const profiles = profilesQuery.data ?? [];

  const parsedEdge = parsed?.edge;
  const parsedNetworkId = parsed?.networkId;
  const networkClients =
    parsedEdge && parsedNetworkId
      ? (clientsQuery.data ?? []).filter((c) => c.edge === parsedEdge && c.network_id === parsedNetworkId)
      : [];
  const networkAlerts =
    parsedEdge && parsedNetworkId
      ? (openAlertsQuery.data ?? []).filter(
          (a) => a.edge === parsedEdge && alertNetworkId(a.details) === parsedNetworkId,
        )
      : [];

  const policyState = useMemo(
    () => ({
      loading: policiesQuery.isPending,
      error: Boolean(policiesQuery.error),
      hasData: policiesQuery.data !== undefined,
    }),
    [policiesQuery.isPending, policiesQuery.error, policiesQuery.data],
  );
  const protection = useMemo(
    () => networkProtectionSummary(policyRow, policyState),
    [policyRow, policyState],
  );

  const renamedBinding = primary?.renamed ? primary : additional.find((b) => b.renamed);
  const title = escapeControl(
    network?.name ||
      policyRow?.name ||
      primary?.name ||
      primary?.name_at_bind ||
      additional[0]?.name ||
      additional[0]?.name_at_bind ||
      parsed?.networkId ||
      networkKey,
  );

  if (!parsed) {
    return (
      <>
        <div className="panel-head">
          <strong>Invalid network</strong>
          <button type="button" className="icon" aria-label="Close details" onClick={dismiss}>
            <X />
          </button>
        </div>
        <div className="panel-body">
          <div className="tab-body">
            <Note severity="warning" title="Invalid network route">
              <p>Network routes require both gateway and network identifiers.</p>
            </Note>
          </div>
        </div>
      </>
    );
  }

  const hasAnyRecord = Boolean(network || policyRow || primary || additional.length > 0);
  const anyCoreLoading = networksQuery.isPending || bindingsQuery.isPending || policiesQuery.isPending;
  const firstCoreError = networksQuery.error ?? bindingsQuery.error ?? policiesQuery.error;

  if (!hasAnyRecord && anyCoreLoading) {
    return (
      <>
        <div className="panel-head">
          <strong>{title}</strong>
          <button type="button" className="icon" aria-label="Close details" onClick={dismiss}>
            <X />
          </button>
        </div>
        <div className="panel-body">
          <div className="tab-body">
            <p data-settings-loading="true">Loading network…</p>
          </div>
        </div>
      </>
    );
  }

  if (!hasAnyRecord && firstCoreError) {
    return (
      <>
        <div className="panel-head">
          <strong>Network unavailable</strong>
          <button type="button" className="icon" aria-label="Close details" onClick={dismiss}>
            <X />
          </button>
        </div>
        <div className="panel-body">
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
        </div>
      </>
    );
  }

  if (!hasAnyRecord) {
    return (
      <>
        <div className="panel-head">
          <strong>Network not found</strong>
          <button type="button" className="icon" aria-label="Close details" onClick={dismiss}>
            <X />
          </button>
        </div>
        <div className="panel-body">
          <div className="tab-body">
            <Note severity="warning" title="Network not found">
              <p>
                This network is not present in the latest UniFi inventory and has no saved assignments, policies, or
                pending cleanup records.
              </p>
            </Note>
          </div>
        </div>
      </>
    );
  }

  async function handleDismissCleanup(marker: string) {
    try {
      await dismissCleanup.mutateAsync(marker);
      notify("Cleanup rule dismissed");
    } catch (e) {
      if (e instanceof ApiError && e.status === 409 && e.code === "still_owned") {
        throw new Error(
          "Core still owns this rule on the controller and will remove it automatically. Refresh to see its latest status.",
          { cause: e },
        );
      }
      throw new Error(mapWriteError(e).message, { cause: e });
    }
  }

  const netSubnets = network?.subnets ?? [];
  const reconfirmPrimary = primary?.state === "controller_changed" ? primary : undefined;
  const reconfirmAdditional = additional.filter((b) => b.state === "controller_changed");
  const hasActiveBindings = primary?.state === "active" || additional.some((b) => b.state === "active");
  const waiting = edgeUnifi?.waiting ?? null;
  const bindingsUnavailable =
    (bindingsQuery.isPending || Boolean(bindingsQuery.error)) && bindingsQuery.data === undefined;
  const statusBadge = bindingsUnavailable ? null : assignmentStatusBadge(primary, additional, edgeUnifi);

  const defaultProfileValue: ReactNode = bindingsQuery.isPending
    ? "Loading…"
    : bindingsQuery.error && !bindingsQuery.data
      ? "Unavailable"
      : (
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

  const additionalProfilesValue: ReactNode = bindingsQuery.isPending
    ? "Loading…"
    : bindingsQuery.error && !bindingsQuery.data
      ? "Unavailable"
      : additional.length > 0
        ? additional
            .map((b) => {
              const label = profileDisplayName(profiles, b.profile);
              return b.state === "active" ? label : `${label} (${bindingStateLabel(b.state)})`;
            })
            .join(", ")
        : "None";

  const ipv6Value: ReactNode =
    policiesQuery.isPending
      ? "Loading…"
      : policiesQuery.error && !policiesQuery.data
        ? "Unavailable"
        : !policyRow
          ? "—"
          : (
              <>
                {formatIpv6Policy(policyRow.policy.ipv6)}
                {policyRow.suspended && (
                  <>
                    {" "}
                    <State tone="amber">Suspended</State>
                  </>
                )}
              </>
            );

  const firewallValue: ReactNode =
    policiesQuery.isPending
      ? "Loading…"
      : policiesQuery.error && !policiesQuery.data
        ? "Unavailable"
        : !policyRow
          ? "—"
          : (
              <>
                {formatFirewallSummary(policyRow.policy)}
                {policyRow.suspended && (
                  <>
                    {" "}
                    <State tone="amber">Suspended</State>
                  </>
                )}
              </>
            );

  const graceS = settingsQuery.data?.settings.firewall?.grace_s;
  const graceOverridden = Boolean(settingsQuery.data?.stored.includes("firewall.grace_s"));
  const graceFactValue: ReactNode =
    settingsQuery.isPending
      ? "Loading…"
      : settingsQuery.error && !settingsQuery.data
        ? "Unavailable"
        : graceS !== undefined
          ? (
              <>
                {fmt(graceS)} s{" "}
                <State tone={graceOverridden ? "amber" : "gray"}>
                  {graceOverridden ? "Overridden" : "Default"}
                </State>
              </>
            )
          : "—";

  const facts: FactRow[] = [
    { label: "Network ID", value: <code>{escapeControl(parsed.networkId)}</code> },
    ...(network?.purpose ? [{ label: "Purpose", value: escapeControl(network.purpose) }] : []),
    ...(network ? [{ label: "VLAN", value: network.vlan != null ? String(network.vlan) : "Default" }] : []),
    ...(network ? [{ label: "Subnets", value: netSubnets.length > 0 ? netSubnets.join(", ") : "—" }] : []),
    { label: "Default profile", value: defaultProfileValue },
    { label: "Additional profiles", value: additionalProfilesValue },
    { label: "IPv6 DNS", value: ipv6Value },
    { label: "Destination firewall", value: firewallValue },
    { label: "Redirect verification", value: <State tone={protection.tone}>{protection.label}</State> },
    { label: "DNS expiry grace (global)", value: graceFactValue },
  ];

  const networksLoaded = networksQuery.data !== undefined;
  const bindingsLoaded = bindingsQuery.data !== undefined;
  const networkAbsent = networksLoaded && !network;
  const generationForCleanup = edgeUnifi?.controller.generation ?? policyRow?.generation ?? "";

  const identityState: ReactNode = network ? (
    <>
      <State tone={network.enabled ? "green" : "gray"}>{network.enabled ? "Enabled" : "Disabled"}</State>
      {network.vlan != null && <> · VLAN {network.vlan}</>}
    </>
  ) : gatewayRemoved ? (
    <State tone="amber">Gateway removed</State>
  ) : networkAbsent ? (
    <State tone="amber">Not in current inventory</State>
  ) : networksQuery.isPending ? (
    <State tone="gray">Loading inventory…</State>
  ) : (
    <State tone="red">Inventory unavailable</State>
  );

  const overview = (
    <>
      <Identity icon={<Network size={22} />} title={title}>
        {identityState}
      </Identity>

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

      {(gatewayRemoved || networkAbsent) && (
        <Note severity="warning" title={gatewayRemoved ? "Gateway removed" : "Not in current UniFi inventory"}>
          <p>
            {gatewayRemoved
              ? "The gateway that owned this network was removed from Core. Surviving cleanup rules and inactive bindings remain accessible here."
              : edgeUnifi && !edgeUnifi.last_complete_read
                ? "Core has not received a complete inventory read from this controller yet. Incomplete reads do not delete networks; inactive assignments can still be removed in Settings."
                : "This network is absent from the latest UniFi inventory read. Surviving cleanup rules, off-only policies, and inactive assignments remain accessible here."}
          </p>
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
            {escapeControl(policyRow.suspended)} Saved IPv6 DNS and destination firewall settings are not active until
            confirmed in Settings.
          </p>
        </Note>
      )}

      {waiting && (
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
      )}

      {!waiting && edgeUnifi?.state === "expired" && hasActiveBindings && (
        <Note severity="critical" title="Gateway assignment lease expired">
          <p>
            This gateway’s UniFi assignment lease has expired. Clients inheriting this network are refused DNS until a
            fresh assignment is activated on the gateway.
          </p>
        </Note>
      )}

      {!waiting && edgeUnifi?.state === "pending" && hasActiveBindings && (
        <Note title="Assignment awaiting gateway activation">
          <p>Saved assignments have been issued by Core and are not yet confirmed active on this gateway.</p>
        </Note>
      )}

      {!waiting && edgeUnifi?.state === "missing" && hasActiveBindings && (
        <Note severity="warning" title="Assignment not pushed to gateway">
          <p>Core has saved assignments for this network, but no active assignment has been pushed to this gateway yet.</p>
        </Note>
      )}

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
        clients={networkClients}
        alerts={networkAlerts}
        go={go}
      />
    </>
  );

  const settings = (
    <>
      {bindingsQuery.error && !bindingsLoaded ? (
        <ReadErrorNote
          title="Could not load network assignments"
          error={bindingsQuery.error}
          retrying={bindingsQuery.isFetching}
          onRetry={() => void bindingsQuery.refetch()}
        />
      ) : !bindingsLoaded ? (
        <Section title="Network profile assignment">
          <p data-settings-loading="true">Loading network assignments…</p>
        </Section>
      ) : network ? (
        <NetworkAssignmentEditor
          key={`assign:${network.edge}:${network.id ?? ""}:${network.generation}`}
          network={network}
          primary={primary}
          existingAdditional={additional}
          profiles={profiles}
          profilesError={profilesQuery.error}
          profilesLoaded={profilesQuery.data !== undefined}
          profilesFetching={profilesQuery.isFetching}
          onRetryProfiles={() => void profilesQuery.refetch()}
        />
      ) : networksQuery.error && !networksLoaded ? (
        <ReadErrorNote
          title="Could not load network inventory"
          error={networksQuery.error}
          retrying={networksQuery.isFetching}
          onRetry={() => void networksQuery.refetch()}
        />
      ) : !networksLoaded ? (
        <Section title="Network profile assignment">
          <p data-settings-loading="true">Loading network inventory…</p>
        </Section>
      ) : (
        <InactiveBindingCleanupEditor
          key={`cleanup:${parsed.edge}:${parsed.networkId}:${generationForCleanup}`}
          edge={parsed.edge}
          networkId={parsed.networkId}
          generation={generationForCleanup}
          primary={primary}
          existingAdditional={additional}
          profiles={profiles}
        />
      )}
      {policiesQuery.error && !policyRow ? (
        <ReadErrorNote
          title="Could not load network policy"
          error={policiesQuery.error}
          retrying={policiesQuery.isFetching}
          onRetry={() => void policiesQuery.refetch()}
        />
      ) : policyRow ? (
        <NetworkPolicyEditor
          key={`policy:${policyRow.edge}:${policyRow.network}:${policyRow.generation ?? ""}`}
          policyRow={policyRow}
        />
      ) : null}
      <GlobalFirewallGraceReference go={go} />
    </>
  );

  return (
    <>
      <div className="panel-head">
        <strong>{title}</strong>
        <button type="button" className="icon" aria-label="Close details" onClick={dismiss}>
          <X />
        </button>
      </div>
      <div className="panel-body">
        <Panels
          tab={tab}
          setTab={setTab}
          items={[
            { label: "Overview", content: overview },
            { label: "Settings", content: settings },
          ]}
        />
      </div>
    </>
  );
}
