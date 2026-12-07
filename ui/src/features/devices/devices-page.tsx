import * as React from "react";
import { Link } from "@tanstack/react-router";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowDownIcon, ArrowUpIcon, PlusIcon, UserPlusIcon } from "lucide-react";
import { CollectionTable, type Column } from "@/components/patterns/collection";
import { Field } from "@/components/patterns/field";
import { ImpactNote } from "@/components/patterns/impact";
import { OutcomeNote, useOutcome } from "@/components/patterns/outcome";
import { Empty, Explain, PageHeader, Panel } from "@/components/patterns/page";
import { PairBadge } from "@/components/patterns/pair-badge";
import { IdSelect } from "@/components/patterns/select";
import { QueryView, RefetchError } from "@/components/patterns/states";
import { ObjectTabs, tabPanelProps, useTab } from "@/components/patterns/tabs";
import { Mono, SafeText } from "@/components/patterns/text";
import { TimeAgo } from "@/components/patterns/time";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { qk, useEntities, useSaveSettings, useSettings } from "@/api/queries";
import { client, request, unwrap } from "@/api/http";
import type { ClientDef, SeenDevice } from "@/api/types";
import type { components } from "@/api/schema";
import { formatCompact } from "@/lib/format";
import { ConfigRollout, followConfigChange, useEdgeStatuses } from "@/features/rollout/rollout";
import { DeviceMacs, MacList, deviceLabel } from "./mac";
import {
  canonicalDeviceIps,
  compileClients,
  deviceKnownMacs,
  evaluateDefaultChange,
  protectionMapFor,
  retainedLoggedClient,
  type CompiledClients,
  type DefaultDeviceChange,
  type EntryAddressChange,
  type Protection,
  type ProtectionSlotOutcome,
  type SelectionOutcome,
} from "./protection";

type DeviceList = components["schemas"]["DeviceList"];

export type SeenDeviceList = DeviceList & {
  /** Error from a failed subsequent page; earlier pages remain usable while marked incomplete. */
  pageError?: unknown;
  /** True when the list was assembled from more than one cursor request (core has no cross-page config snapshot). */
  multiPage?: boolean;
  /** True when observed `configured` default profiles conflicted across pages even after a restart. */
  configDrifted?: boolean;
};

/** Bounded cursor follow for `/devices` (core caps at 5,000 devices across pages of up to 1,000). */
const MAX_DEVICE_PAGES = 10;

function isAbortError(err: unknown, signal?: AbortSignal): boolean {
  if (signal?.aborted) return true;
  return err instanceof Error && err.name === "AbortError";
}

function fetchDevicePage(cursor: string | undefined, signal?: AbortSignal): Promise<DeviceList> {
  return unwrap(
    cursor
      ? client.GET("/api/ui/v1/devices", { params: { query: { cursor } }, signal })
      : client.GET("/api/ui/v1/devices", { signal }),
  );
}

function mergeDevicePageItems(
  pageItems: readonly SeenDevice[],
  items: SeenDevice[],
  seenKeys: Set<string>,
  defaultProfilesSeen: Set<string>,
): boolean {
  let sawDuplicate = false;
  for (const d of pageItems) {
    if (d.configured.reason === "default" && d.configured.profile) {
      defaultProfilesSeen.add(d.configured.profile);
    }
    if (seenKeys.has(d.key)) {
      // Offset pagination over changing last-seen order overlapped: rows may have been skipped.
      sawDuplicate = true;
    } else {
      seenKeys.add(d.key);
      items.push(d);
    }
  }
  return sawDuplicate;
}

interface PageFetchAcc {
  items: SeenDevice[];
  seenKeys: Set<string>;
  seenCursors: Set<string>;
  defaultProfilesSeen: Set<string>;
  firstTotal: number | null;
  totalChanged: boolean;
  total: number;
  complete: boolean;
  sawDuplicate: boolean;
  pageError: unknown;
  pagesFetched: number;
  range: DeviceList["range"];
  nextCursor: string | null;
}

function applyFetchedDevicePage(page: DeviceList, acc: PageFetchAcc): string | null {
  acc.pagesFetched += 1;
  if (mergeDevicePageItems(page.items, acc.items, acc.seenKeys, acc.defaultProfilesSeen)) acc.sawDuplicate = true;
  if (typeof page.total === "number") {
    if (acc.firstTotal === null) acc.firstTotal = page.total;
    else if (page.total !== acc.firstTotal) acc.totalChanged = true;
    if (page.total > acc.total) acc.total = page.total;
  }
  if (Object.is(page.complete, false)) acc.complete = false;
  acc.range ??= page.range;
  const next = page.next_cursor ?? null;
  acc.nextCursor = next;
  if (!next) return null;
  if (acc.seenCursors.has(next)) {
    acc.complete = false;
    return null;
  }
  acc.seenCursors.add(next);
  return next;
}

async function fetchSeenDevicePagesOnce(signal?: AbortSignal): Promise<SeenDeviceList> {
  const acc: PageFetchAcc = {
    items: [],
    seenKeys: new Set(),
    seenCursors: new Set(),
    defaultProfilesSeen: new Set(),
    firstTotal: null,
    totalChanged: false,
    total: 0,
    complete: true,
    sawDuplicate: false,
    pageError: undefined,
    pagesFetched: 0,
    range: undefined,
    nextCursor: null,
  };
  let cursor: string | undefined;
  for (let i = 0; i < MAX_DEVICE_PAGES; i++) {
    let page: DeviceList;
    try {
      page = await fetchDevicePage(cursor, signal);
    } catch (err) {
      if (i === 0 || isAbortError(err, signal)) throw err;
      acc.pageError = err;
      acc.complete = false;
      break;
    }
    const next = applyFetchedDevicePage(page, acc);
    if (!next) break;
    cursor = next;
  }
  const configDrifted = acc.pagesFetched > 1 && acc.defaultProfilesSeen.size > 1;
  // Core does not bind /devices cursor reads to a shared log/config snapshot, so a multi-page
  // merge cannot prove exhaustiveness across log turnover and is always marked incomplete.
  if (acc.nextCursor || acc.sawDuplicate || acc.totalChanged || acc.pagesFetched > 1 || acc.items.length < acc.total || configDrifted) {
    acc.complete = false;
  }
  return {
    items: acc.items,
    next_cursor: acc.nextCursor,
    total: Math.max(acc.total, acc.items.length),
    complete: acc.complete,
    range: acc.range,
    ...(acc.pageError !== undefined ? { pageError: acc.pageError } : {}),
    ...(acc.pagesFetched > 1 ? { multiPage: true } : {}),
    ...(configDrifted ? { configDrifted: true } : {}),
  };
}

export async function fetchAllSeenDevices(signal?: AbortSignal): Promise<SeenDeviceList> {
  const first = await fetchSeenDevicePagesOnce(signal);
  // Core reads configuration separately per page; if conflicting default profiles appeared across
  // pages without a page error, restart once to try reading a consistent snapshot. If the restart
  // fails without cancellation, keep the first pass's rows and expose the failure for retry.
  if (first.configDrifted && first.pageError === undefined) {
    try {
      return await fetchSeenDevicePagesOnce(signal);
    } catch (err) {
      if (isAbortError(err, signal)) throw err;
      return { ...first, complete: false, pageError: err };
    }
  }
  return first;
}

/** Whether the loaded seen-devices list is incomplete (cap, remaining cursor, overlap, or fewer unique items than total). */
export function isDeviceListPartial(data: Pick<DeviceList, "complete" | "next_cursor" | "items" | "total"> | undefined): boolean {
  return (
    data !== undefined &&
    (Object.is(data.complete, false) || Boolean(data.next_cursor) || (typeof data.total === "number" && data.items.length < data.total))
  );
}

/** The devices the edges saw in the retained query log (following pages up to core's 5,000-device bound). */
export function useSeenDevices() {
  return useQuery({ queryKey: ["devices"], queryFn: ({ signal }) => fetchAllSeenDevices(signal) });
}

const TABS = [
  { id: "seen", label: "Seen devices" },
  { id: "clients", label: "Clients" },
] as const;

export function DevicesPage() {
  const tab = useTab(TABS);
  return (
    <div className="space-y-4">
      <PageHeader
        title="Devices"
        description="A device is something an edge saw asking DNS questions. A client entry names devices by MAC address or source range, and can give them a profile; devices no entry gives a profile fall back to the default profile (when its admitted sources allow them)."
        actions={
          <Button asChild>
            <Link to="/new/client">
              <PlusIcon /> New client
            </Link>
          </Button>
        }
      />
      <ObjectTabs tabs={TABS} value={tab} label="Devices and clients" />
      <div {...tabPanelProps(tab)} className="space-y-4 outline-none">
        {tab === "seen" ? <SeenDevices /> : <Clients />}
      </div>
    </div>
  );
}

function describeCompactSlotOutcome(o: SelectionOutcome): string {
  if (o.source === "client" && o.profileId) {
    return o.profileClient ? `${o.profileId} (${o.profileClient.entry.name})` : o.profileId;
  }
  if (o.source === "default" && o.profileId) return `${o.profileId} (default)`;
  if (o.source === "unknown") return "not known yet";
  return "refused";
}

/** Keep an example of admission, refusal and uncertainty when only three slots fit in a row. */
function visibleSlotOutcomes(outcomes: ProtectionSlotOutcome[]): ProtectionSlotOutcome[] {
  if (outcomes.length <= 3) return outcomes;
  const first = new Map<string, number>();
  for (const [index, { outcome }] of outcomes.entries()) {
    const kind = outcome.profileId === null ? outcome.source : "admitted";
    if (!first.has(kind)) first.set(kind, index);
    if (first.size === 3) break;
  }
  const selected = new Set(first.values());
  let index = 0;
  while (selected.size < 3) {
    selected.add(index);
    index++;
  }
  return outcomes.filter((_, idx) => selected.has(idx));
}

function variesHeading(by: "mac" | "address" | "mac_and_address"): string {
  if (by === "mac") return "Depends on MAC";
  if (by === "address") return "Depends on source address";
  return "Depends on MAC and address";
}

function LoggedClientNote({ p }: { p: Protection }) {
  if (p.loggedClient === null || p.agrees) return null;
  return (
    <span className="text-caption text-attention-foreground">
      its last queries were logged as client <SafeText>{p.loggedClient}</SafeText>
    </span>
  );
}

function profileSourceCaption(p: Protection, defaultProfile: string | null | undefined): React.ReactNode {
  if (p.source === "client") {
    return (
      <>
        from the client entry <SafeText>{p.entry?.name ?? p.configuredClientName}</SafeText>
      </>
    );
  }
  if (p.source === "default") return "the default profile";
  if (p.entry?.profile || defaultProfile) return "no assigned or default profile admits it";
  if (p.entry) return "its client entry assigns none and no default is set";
  return "no entry names it and no default is set";
}

function VariesProfileCell({ p, varies }: { p: Protection; varies: NonNullable<Protection["varies"]> }) {
  const shown = visibleSlotOutcomes(varies.outcomes);
  const hidden = varies.outcomes.length - shown.length;
  const summary = shown
    .map((s) => (s.label ? `${s.label}: ${describeCompactSlotOutcome(s.outcome)}` : describeCompactSlotOutcome(s.outcome)))
    .join("; ");
  return (
    <span className="flex flex-col items-start gap-0.5">
      <span className="text-small font-medium text-attention-foreground">{variesHeading(varies.by)}</span>
      <span className="text-caption text-muted-foreground">
        <SafeText>{hidden > 0 ? `${summary}; and ${hidden} more` : summary}</SafeText>
      </span>
      <LoggedClientNote p={p} />
    </span>
  );
}

/** The profile a device gets and how, by the configuration as it is now (features/devices/protection.ts). */
export function ProfileCell({ p, known, defaultProfile }: { p: Protection; known: boolean; defaultProfile?: string | null }) {
  if (!known) return <span className="text-small text-muted-foreground">Not known yet</span>;
  if (p.varies) return <VariesProfileCell p={p} varies={p.varies} />;
  return (
    <span className="flex flex-col items-start gap-0.5">
      {p.profileId ? (
        <PairBadge k="Profile" to="/profiles/$profileId" params={{ profileId: p.profileId }} mono>
          {p.profileId}
        </PairBadge>
      ) : (
        <span className="text-small font-medium text-attention-foreground">No profile: queries refused</span>
      )}
      <span className="text-caption text-muted-foreground">{profileSourceCaption(p, defaultProfile)}</span>
      <LoggedClientNote p={p} />
    </span>
  );
}

function fallbackProtection(dev: SeenDevice): Protection {
  const logged = retainedLoggedClient(dev.key);
  return {
    entry: null,
    matchedBy: null,
    profileId: null,
    profile: null,
    source: "none",
    loggedClient: logged,
    agrees: logged === null,
  };
}

function buildSeenDeviceColumns(
  of: (dev: SeenDevice) => Protection,
  known: boolean,
  defaultProfile: string | null | undefined,
): Column<SeenDevice>[] {
  return [
    {
      id: "device",
      header: "Device",
      priority: "primary",
      sort: (a, b) => deviceLabel(a).localeCompare(deviceLabel(b)),
      cell: (dev) => (
        <>
          <Link to="/devices/$deviceKey" params={{ deviceKey: dev.key }} className="font-medium hover:underline">
            <SafeText>{deviceLabel(dev)}</SafeText>
          </Link>
          {(of(dev).namingEntry ?? of(dev).entry) && (
            <Badge variant="secondary" className="ml-2">
              client
            </Badge>
          )}
        </>
      ),
    },
    { id: "profile", header: "Profile, by the current configuration", priority: "status", cell: (dev) => <ProfileCell p={of(dev)} known={known} defaultProfile={defaultProfile} /> },
    { id: "last", header: "Last seen", priority: "detail", from: "sm", className: "whitespace-nowrap", sort: (a, b) => Date.parse(a.last_seen ?? "") - Date.parse(b.last_seen ?? ""), cell: (dev) => <TimeAgo value={dev.last_seen} /> },
    { id: "queries", header: "Queries", priority: "detail", from: "md", align: "right", className: "tabular-nums", sort: (a, b) => a.queries - b.queries, cell: (dev) => formatCompact(dev.queries) },
    { id: "macs", header: "MAC addresses", priority: "detail", from: "xl", cell: (dev) => <DeviceMacs device={dev} /> },
    { id: "addresses", header: "Source addresses", priority: "detail", from: "xl", cell: (dev) => <SafeText mono>{dev.addresses.join(", ")}</SafeText> },
    { id: "edge", header: "Edge", priority: "detail", from: "xl", className: "whitespace-nowrap", cell: (dev) => <SafeText>{dev.edge}</SafeText> },
    {
      id: "add",
      header: "Add as client",
      headerHidden: true,
      priority: "action",
      className: "max-sm:w-14",
      align: "right",
      cell: (dev) =>
        known && !of(dev).namingEntry && !of(dev).entry ? (
          <Button asChild size="sm" variant="outline">
            <Link to="/new/client" search={{ device: dev.key }} aria-label={`Add ${deviceLabel(dev)} as a client`}>
              <UserPlusIcon /> <span className="hidden md:inline">Add as client</span>
            </Link>
          </Button>
        ) : null,
    },
  ];
}

function SeenDevicesFooterNotice({
  data,
  partial,
  onRetry,
}: {
  data: SeenDeviceList;
  partial: boolean;
  onRetry: () => void;
}) {
  if (data.pageError !== undefined) {
    return (
      <div className="flex flex-wrap items-center gap-2">
        <Explain>
          Showing the first {formatCompact(data.items.length)} seen devices loaded from core; loading a later page failed, so the list is incomplete.
        </Explain>
        <Button size="sm" variant="outline" onClick={onRetry}>
          Retry loading all pages
        </Button>
      </div>
    );
  }
  if (data.configDrifted) {
    return (
      <div className="flex flex-wrap items-center gap-2">
        <Explain>
          Configuration changed while loading pages from core, so rows may reflect different snapshots.
        </Explain>
        <Button size="sm" variant="outline" onClick={onRetry}>
          Reload
        </Button>
      </div>
    );
  }
  if (data.multiPage && !data.next_cursor && data.items.length >= data.total) {
    return (
      <Explain>
        Loaded across multiple pages from core without a shared snapshot; rows may be incomplete or reflect different snapshots if activity or configuration changed between pages.
      </Explain>
    );
  }
  if (partial) {
    return (
      <Explain>
        Showing the first {formatCompact(data.items.length)} seen devices loaded from core; more exist in the retained query log.
      </Explain>
    );
  }
  return null;
}

function SeenDevices() {
  const devices = useSeenDevices();
  const clients = useEntities("clients");
  const profiles = useEntities("profiles");
  const networks = useEntities("networks");
  const settings = useSettings();
  // Without the client list, profiles, or settings the profile column cannot confirm admission: it says so.
  const known = clients.data !== undefined && settings.data !== undefined && profiles.data !== undefined;
  const deviceItems = devices.data?.items;
  const defaultProfile = settings.data?.settings.default_profile;
  // Compile client ranges once per list and calculate each row's protection once, not per cell.
  const protections = React.useMemo(
    () =>
      deviceItems
        ? protectionMapFor(deviceItems, clients.data ?? [], profiles.data, defaultProfile, networks.data)
        : new Map<string, Protection>(),
    [deviceItems, clients.data, profiles.data, defaultProfile, networks.data],
  );
  const of = (dev: SeenDevice) => protections.get(dev.key) ?? fallbackProtection(dev);
  const partial = isDeviceListPartial(devices.data);
  const columns = buildSeenDeviceColumns(of, known, defaultProfile);
  return (
    <Panel
      title="Devices the edges have seen"
      description="From the logged queries still retained: each device by its client name, else its MAC address, else its source address. A device that has not asked anything in that time is not listed. The profile is worked out from the client list and the default as they are now."
    >
      <QueryView
        query={devices}
        what="Seen devices"
        rows={4}
        isEmpty={(d) => d.items.length === 0}
        empty={<Empty title="No devices seen yet.">Devices appear here once their queries are logged. A profile whose Query log is No queries logs none.</Empty>}
      >
        {(d) => (
          <div className="space-y-2">
            <CollectionTable label="Seen devices" columns={columns} rows={d.items} rowKey={(dev) => dev.key} rowLabel={deviceLabel} />
            <SeenDevicesFooterNotice data={d} partial={partial} onRetry={() => void devices.refetch()} />
          </div>
        )}
      </QueryView>
    </Panel>
  );
}

/** The key the default profile's change is followed under. */
const DEFAULT_PROFILE_FOLLOW = "settings:default-profile";
/** The key a change to the client list as a whole (its order, a deleted entry) is followed under. */
export const CLIENTS_FOLLOW = "clients:list";

function Clients() {
  const clients = useEntities("clients");
  return (
    <>
      <DefaultProfile />
      <Panel
        title="Clients list"
        description="Checked from the top for each query: first by MAC address, then by source range. The first entry that names the device wins, so put the specific entries above the broad ones."
      >
        <QueryView query={clients} rows={5}>
          {(list) => <ClientTable clients={list} />}
        </QueryView>
      </Panel>
    </>
  );
}

function describeShortDefaultOutcome(o: SelectionOutcome): string {
  if (o.source === "client" && o.profileClient) return `profile ${o.profileId} (from ${o.profileClient.entry.name})`;
  if (o.source === "default" && o.profileId) return `the default profile (${o.profileId})`;
  if (o.source === "unknown") return "an unknown profile";
  return "no profile (queries refused)";
}

/** Whether only a strict subset of this device's observed addresses changed (others keep their profile or are unknown). */
function isPartialAddressDefaultChange(c: DefaultDeviceChange): boolean {
  return c.retained.length > 0 || c.unknownAddresses.length > 0;
}

/** Whether a device needs per-address outcome detail (partial coverage, heterogeneous destinations, or admission refusal on a named default). */
function needsPerAddressDefaultDetail(c: DefaultDeviceChange, next: string | null): boolean {
  if (isPartialAddressDefaultChange(c)) return true;
  const afterKinds = new Set(c.addresses.map((a) => `${a.after.source}:${a.after.profileId ?? ""}`));
  if (afterKinds.size > 1) return true;
  return next !== null && c.addresses.some((a) => a.after.source === "none");
}

function defaultOutcomeSig(o: SelectionOutcome): string {
  return `${o.source}\0${o.profileId ?? ""}\0${o.profileClient?.entry.name ?? ""}\0${o.unknownCause ?? ""}\0${o.unknownProfile ?? ""}`;
}

interface TaggedDefaultSlot {
  kind: "retained" | "changed" | "unknown";
  slot: EntryAddressChange;
  sig: string;
  macKey: string;
  ipKey: string;
  order: number;
}

interface DefaultAxisClassification {
  dependsOnMac: boolean;
  dependsOnIp: boolean;
  /** Whether the changed/retained/unknown status itself (not retained-profile differences) varies by MAC. */
  scopeDependsOnMac: boolean;
  /** Whether the changed/retained/unknown status itself (not retained-profile differences) varies by observed address. */
  scopeDependsOnIp: boolean;
  all: TaggedDefaultSlot[];
  distinctIpCount: number;
}

function resolveSlotMacIndex(slot: EntryAddressChange, knownMacCount: number, macOrder: ReadonlyMap<string, number>): number {
  if (slot.rangeOnly) return knownMacCount;
  if (slot.mac != null) return macOrder.get(slot.mac) ?? knownMacCount + 1;
  return 0;
}

function tagDefaultSlots(
  kind: "retained" | "changed" | "unknown",
  list: readonly EntryAddressChange[],
  knownMacCount: number,
  macOrder: ReadonlyMap<string, number>,
  ipOrder: ReadonlyMap<string, number>,
  ipStride: number,
  out: TaggedDefaultSlot[],
): void {
  for (const slot of list) {
    const macKey = slot.rangeOnly ? "without MAC" : (slot.mac ?? "");
    const ipKey = slot.ipLabel ?? (slot.mac === undefined && !slot.rangeOnly ? (slot.address ?? "") : "");
    const mIdx = resolveSlotMacIndex(slot, knownMacCount, macOrder);
    const iIdx = ipKey !== "" ? (ipOrder.get(ipKey) ?? ipStride - 1) : 0;
    out.push({
      kind,
      slot,
      sig: `${kind}\0${defaultOutcomeSig(slot.before)}\0${defaultOutcomeSig(slot.after)}`,
      macKey,
      ipKey,
      order: mIdx * ipStride + iIdx,
    });
  }
}

function addToMapSet(map: Map<string, Set<string>>, key: string, value: string): void {
  let set = map.get(key);
  if (!set) {
    set = new Set();
    map.set(key, set);
  }
  set.add(value);
}

function hasMultiValueSet(map: ReadonlyMap<string, ReadonlySet<string>>): boolean {
  for (const set of map.values()) {
    if (set.size > 1) return true;
  }
  return false;
}

function setsEqual(a: ReadonlySet<string>, b: ReadonlySet<string>): boolean {
  if (a.size !== b.size) return false;
  for (const value of a) {
    if (!b.has(value)) return false;
  }
  return true;
}

function ipSignatureSetsDiffer(sigsByIp: ReadonlyMap<string, ReadonlySet<string>>): boolean {
  const sets = [...sigsByIp.values()];
  const base = sets[0];
  if (!base || sets.length <= 1) return false;
  for (let i = 1; i < sets.length; i++) {
    const other = sets[i];
    if (other && !setsEqual(base, other)) return true;
  }
  return false;
}

/**
 * Classifies whether a device's default-profile change actually varies along its MAC axis, its
 * observed-address axis, both, or neither, based on concrete `(kind, before, after)` transitions
 * rather than device MAC count. Handles sparse `without MAC` range-only slots accurately.
 */
function classifyDefaultDeviceAxes(
  c: DefaultDeviceChange,
  compiled?: CompiledClients,
): DefaultAxisClassification {
  const knownMacs = deviceKnownMacs(c.device, compiled);
  const canonicalIps = canonicalDeviceIps(c.device);
  const macOrder = new Map(knownMacs.map((m, idx) => [m, idx]));
  const ipOrder = new Map(canonicalIps.map((x, idx) => [x.label, idx]));
  const ipStride = Math.max(canonicalIps.length, 1) + 1;

  const all: TaggedDefaultSlot[] = [];
  const unknownSet = new Set(c.unknownAddresses);
  const changedOnly = c.addresses.filter((slot) => !unknownSet.has(slot));
  tagDefaultSlots("retained", c.retained, knownMacs.length, macOrder, ipOrder, ipStride, all);
  tagDefaultSlots("changed", changedOnly, knownMacs.length, macOrder, ipOrder, ipStride, all);
  tagDefaultSlots("unknown", c.unknownAddresses, knownMacs.length, macOrder, ipOrder, ipStride, all);
  all.sort((a, b) => a.order - b.order);

  const sigsByIp = new Map<string, Set<string>>();
  const sigsByMac = new Map<string, Set<string>>();
  const kindsByIp = new Map<string, Set<string>>();
  const kindsByMac = new Map<string, Set<string>>();
  for (const item of all) {
    addToMapSet(sigsByIp, item.ipKey, item.sig);
    addToMapSet(sigsByMac, item.macKey, item.sig);
    addToMapSet(kindsByIp, item.ipKey, item.kind);
    addToMapSet(kindsByMac, item.macKey, item.kind);
  }

  const dependsOnMac = hasMultiValueSet(sigsByIp);
  // Sparse grid (e.g. a range-only `without MAC` path feasible on a strict subset of IPs): if
  // the set of transitions differs across IPs, the outcome also depends on the observed address.
  const dependsOnIp = hasMultiValueSet(sigsByMac) || ipSignatureSetsDiffer(sigsByIp);
  const scopeDependsOnMac = hasMultiValueSet(kindsByIp);
  const scopeDependsOnIp = hasMultiValueSet(kindsByMac) || ipSignatureSetsDiffer(kindsByIp);

  return { dependsOnMac, dependsOnIp, scopeDependsOnMac, scopeDependsOnIp, all, distinctIpCount: sigsByIp.size };
}

function formatTaggedDefaultSlot(item: TaggedDefaultSlot, label: string | null): string {
  const prefix = label ? `${label} ` : "";
  if (item.kind === "retained") {
    return `${prefix}keeps ${describeShortDefaultOutcome(item.slot.before)}`;
  }
  if (item.kind === "unknown") {
    return `${prefix}is not known yet`;
  }
  return item.slot.after.source === "none"
    ? `${prefix}loses ${describeShortDefaultOutcome(item.slot.before)}: queries will be refused`
    : `${prefix}goes from ${describeShortDefaultOutcome(item.slot.before)} to ${describeShortDefaultOutcome(item.slot.after)}`;
}

function formatDistinctAxisSlots(
  items: readonly TaggedDefaultSlot[],
  pickKey: (item: TaggedDefaultSlot) => string,
): string[] {
  const parts: string[] = [];
  const seen = new Set<string>();
  for (const item of items) {
    const key = pickKey(item);
    if (seen.has(key)) continue;
    seen.add(key);
    parts.push(formatTaggedDefaultSlot(item, key || item.slot.address));
  }
  return parts;
}

function singleAxisLabel(axes: DefaultAxisClassification, first: TaggedDefaultSlot): string | null {
  if (axes.all.length === 1) return first.slot.address;
  if (axes.distinctIpCount === 1 && first.ipKey) return first.ipKey;
  return null;
}

function renderDefaultDeviceEffect(device: SeenDevice, axes: DefaultAxisClassification): string {
  let parts: string[];
  if (axes.dependsOnMac && !axes.dependsOnIp) {
    parts = formatDistinctAxisSlots(axes.all, (item) => item.macKey);
  } else if (!axes.dependsOnMac && axes.dependsOnIp) {
    parts = formatDistinctAxisSlots(axes.all, (item) => item.ipKey);
  } else if (!axes.dependsOnMac && !axes.dependsOnIp) {
    const first = axes.all[0];
    parts = first ? [formatTaggedDefaultSlot(first, singleAxisLabel(axes, first))] : [];
  } else {
    parts = axes.all.map((item) => formatTaggedDefaultSlot(item, item.slot.address));
  }
  return `${deviceLabel(device)}: ${parts.join("; ")}`;
}

function defaultEffectHeading(anyMacDep: boolean, anyIpDep: boolean): string {
  if (anyMacDep && anyIpDep) return "Per-MAC and address effect";
  if (anyMacDep) return "Per-MAC effect";
  return "Per-address effect";
}

function formatPerAddressDefaultEffect(items: DefaultDeviceChange[], compiled?: CompiledClients): string {
  const shown = items.slice(0, 4);
  const classified = shown.map((c) => ({ device: c.device, axes: classifyDefaultDeviceAxes(c, compiled) }));
  const anyMacDep = classified.some((x) => x.axes.dependsOnMac);
  const anyIpDep = classified.some((x) => x.axes.dependsOnIp);
  const rendered = classified.map(({ device, axes }) => renderDefaultDeviceEffect(device, axes));
  const suffix = items.length > 4 ? `; and ${items.length - 4} more` : "";
  return `${defaultEffectHeading(anyMacDep, anyIpDep)}: ${rendered.join("; ")}${suffix}.`;
}

const UNKNOWN_CAUSE_LABELS: Record<string, string> = {
  networks: "networks are not known yet",
  profiles: "profiles are not known yet",
  settings: "the current default profile is not known yet",
  address: "source addresses are not known yet",
  mac: "MAC addresses are not known yet",
};

function summarizeUnknownCauses(unknown: readonly DefaultDeviceChange[]): string {
  if (unknown.length === 0) return "";
  const causes = new Set<string>();
  for (const item of unknown) {
    for (const a of item.addresses) {
      const cause = a.after.source === "unknown" ? a.after.unknownCause : a.before.unknownCause;
      const text = cause ? UNKNOWN_CAUSE_LABELS[cause] : undefined;
      if (text) causes.add(text);
    }
  }
  return causes.size > 0 ? [...causes].join("; ") : "admission is not known yet";
}

function partialScopeLabel(items: readonly DefaultDeviceChange[], compiled?: CompiledClients): string {
  let anyJoint = false;
  let anyMacOnly = false;
  let anyIpOnly = false;
  for (const c of items) {
    const axes = classifyDefaultDeviceAxes(c, compiled);
    if (axes.scopeDependsOnMac && axes.scopeDependsOnIp) anyJoint = true;
    else if (axes.scopeDependsOnMac) anyMacOnly = true;
    else if (axes.scopeDependsOnIp) anyIpOnly = true;
  }
  if (anyJoint) return "some MACs and observed addresses";
  if (anyMacOnly && anyIpOnly) return "some MACs or observed addresses";
  if (anyMacOnly) return "some MAC addresses";
  return "some observed addresses";
}

function seenDeviceNoun(count: number): string {
  return count === 1 ? "device" : "devices";
}

interface DefaultSummaryLineInput {
  defaultImpact: ReturnType<typeof evaluateDefaultChange> | null;
  next: string | null;
  partial: boolean;
  partialAddressChanges: readonly DefaultDeviceChange[];
  fullChanges: readonly DefaultDeviceChange[];
  unknownCauseSummary: string;
  compiled?: CompiledClients;
}

function buildAllUnknownDefaultSummaryLine(
  unknown: readonly DefaultDeviceChange[],
  partial: boolean,
  unknownCauseSummary: string,
  compiled?: CompiledClients,
): string {
  const partialUnk = unknown.filter((c) => c.retained.length > 0);
  const fullUnkCount = unknown.length - partialUnk.length;
  const atLeastPrefix = partial ? "at least " : "";
  const count = unknown.length;
  if (partialUnk.length === 0) {
    return `Whether this changes the profile of ${atLeastPrefix}${count} seen ${seenDeviceNoun(count)} is not known yet (${unknownCauseSummary}).`;
  }
  const scope = partialScopeLabel(partialUnk, compiled);
  if (fullUnkCount === 0) {
    return `Whether this changes the profile on ${scope} of ${atLeastPrefix}${count} seen ${seenDeviceNoun(count)} is not known yet (${unknownCauseSummary}).`;
  }
  return `Whether this changes the profile of ${atLeastPrefix}${count} seen ${seenDeviceNoun(count)} (${fullUnkCount} on all observed addresses; ${partialUnk.length} on ${scope} only) is not known yet (${unknownCauseSummary}).`;
}

function buildDefaultSummaryLine(input: DefaultSummaryLineInput): string | false {
  const { defaultImpact, next, partial, partialAddressChanges, fullChanges, unknownCauseSummary, compiled } = input;
  if (!defaultImpact) return false;
  if (defaultImpact.changed.length === 0 && defaultImpact.unknown.length > 0) {
    return buildAllUnknownDefaultSummaryLine(defaultImpact.unknown, partial, unknownCauseSummary, compiled);
  }
  const atLeast = partial || defaultImpact.unknown.length > 0 ? "at least " : "";
  const totalCount = defaultImpact.changed.length;
  if (partialAddressChanges.length === 0) {
    const refusalSuffix = next === null && totalCount > 0 ? ": their queries will be refused" : "";
    return `This changes the profile of ${atLeast}${totalCount} seen ${seenDeviceNoun(totalCount)} that no client entry gives one${refusalSuffix}.`;
  }
  const scope = partialScopeLabel(partialAddressChanges, compiled);
  if (fullChanges.length === 0) {
    const partialCount = partialAddressChanges.length;
    return `This changes the profile on ${scope} of ${atLeast}${partialCount} seen ${seenDeviceNoun(partialCount)}.`;
  }
  const refusalNote = next === null ? ": those queries will be refused" : "";
  return `This changes the profile of ${atLeast}${totalCount} seen ${seenDeviceNoun(totalCount)} (${fullChanges.length} on all observed addresses${refusalNote}; ${partialAddressChanges.length} on ${scope} only).`;
}

function buildOtherUnknownDefaultLine(
  defaultImpact: ReturnType<typeof evaluateDefaultChange> | null,
  partial: boolean,
  unknownCauseSummary: string,
): string | false {
  if (!defaultImpact || defaultImpact.changed.length === 0 || defaultImpact.unknown.length === 0) return false;
  const atLeast = partial ? "at least " : "";
  const count = defaultImpact.unknown.length;
  return `Whether ${atLeast}${count} other seen ${seenDeviceNoun(count)} also change is not known yet (${unknownCauseSummary}).`;
}

function toProfileOptions(profiles: readonly { id?: string; name?: string }[] | undefined) {
  return (profiles ?? []).map((p) => ({ value: p.id ?? "", label: p.name ? `${p.name} (${p.id})` : p.id }));
}

function DefaultProfileImpact({
  defaultImpact,
  compiledClients,
  next,
  partial,
  loadedCount,
  actionBusy,
  onSubmit,
  onCancel,
}: {
  defaultImpact: ReturnType<typeof evaluateDefaultChange> | null;
  compiledClients: CompiledClients | undefined;
  next: string | null;
  partial: boolean;
  loadedCount: number | undefined;
  actionBusy: boolean;
  onSubmit: () => void;
  onCancel: () => void;
}) {
  const partialAddressChanges = defaultImpact ? defaultImpact.changed.filter(isPartialAddressDefaultChange) : [];
  const fullChanges = defaultImpact ? defaultImpact.changed.filter((c) => !isPartialAddressDefaultChange(c)) : [];
  const perAddressDetails = defaultImpact ? defaultImpact.changed.filter((c) => needsPerAddressDefaultDetail(c, next)) : [];
  const unknownCauseSummary = defaultImpact ? summarizeUnknownCauses(defaultImpact.unknown) : "";
  const futureDefault = next === null
    ? "Future queries that reach the default will be refused."
    : "Future queries that reach the default will use the selected profile only if it admits their source.";
  const summaryLine = buildDefaultSummaryLine({
    defaultImpact,
    next,
    partial,
    partialAddressChanges,
    fullChanges,
    unknownCauseSummary,
    compiled: compiledClients,
  });
  const otherUnknownLine = buildOtherUnknownDefaultLine(defaultImpact, partial, unknownCauseSummary);
  const partialLoadedLine =
    partial && loadedCount !== undefined
      ? `Only the first ${loadedCount} seen devices were loaded from core; more devices in the retained log may also change.`
      : false;
  const keepLine =
    partialAddressChanges.length > 0
      ? "Devices and addresses a client entry gives a profile keep it."
      : "Devices a client entry gives a profile keep it.";
  return (
    <>
      <ImpactNote
        unknown={defaultImpact === null ? `The number of affected devices is not known yet. ${futureDefault}` : null}
        lines={[
          summaryLine,
          futureDefault,
          perAddressDetails.length > 0 && formatPerAddressDefaultEffect(perAddressDetails, compiledClients),
          otherUnknownLine,
          partialLoadedLine,
          keepLine,
          "Edges use it once they apply the change; an offline edge follows when it reconnects.",
        ]}
      />
      <div className="flex flex-wrap gap-2">
        <Button disabled={actionBusy} onClick={onSubmit}>
          Save default profile
        </Button>
        <Button variant="ghost" onClick={onCancel} disabled={actionBusy}>
          Cancel
        </Button>
      </div>
    </>
  );
}

function DefaultProfile() {
  const settings = useSettings();
  const profiles = useEntities("profiles");
  const networks = useEntities("networks");
  const clients = useEntities("clients");
  const devices = useSeenDevices();
  const edges = useEdgeStatuses();
  const save = useSaveSettings();
  const action = useOutcome();
  // Preserve unavailable settings (`undefined`) instead of collapsing them to explicit `null` ("None (refuse)").
  const current: string | null | undefined = settings.data !== undefined ? (settings.data.settings.default_profile ?? null) : undefined;
  const [choice, setChoice] = React.useState<string | null | undefined>(undefined);
  const next = choice === undefined ? (current ?? null) : choice;
  const changed = current !== undefined && choice !== undefined && choice !== current;
  const compiledClients = React.useMemo(
    () => (clients.data ? compileClients(clients.data) : undefined),
    [clients.data],
  );
  // Who a change of the default reaches: compile clients once and compare current vs next default.
  const defaultImpact = React.useMemo(
    () =>
      changed && devices.data && clients.data
        ? evaluateDefaultChange(current, next, clients.data, devices.data.items, { profiles: profiles.data, networks: networks.data })
        : null,
    [changed, devices.data, clients.data, current, next, profiles.data, networks.data],
  );
  const partial = isDeviceListPartial(devices.data);
  const submit = () =>
    void action
      .run({ doing: "Saving the default profile…", done: "Default profile saved", failed: "The default profile was not saved" }, () => {
        followConfigChange(DEFAULT_PROFILE_FOLLOW, "Default profile saved", edges);
        return save.mutateAsync({ patch: { default_profile: next } });
      })
      .then((ok) => ok !== undefined && setChoice(undefined));
  const options = toProfileOptions(profiles.data);
  const settingsPending = settings.data === undefined;
  const noneLabel = settingsPending ? "Loading…" : "None (refuse)";
  if (settings.error && settingsPending) {
    return (
      <Panel title="Default profile" description="For devices that no listener endpoint and no client entry gives a profile, when its admitted sources allow them. With none, their queries are refused.">
        <div className="max-w-xl space-y-3">
          <RefetchError error={settings.error} onRetry={() => void settings.refetch()} />
        </div>
      </Panel>
    );
  }
  return (
    <Panel title="Default profile" description="For devices that no listener endpoint and no client entry gives a profile, when its admitted sources allow them. With none, their queries are refused.">
      <div className="max-w-xl space-y-3">
        <Field label="Default profile" id="default-profile">
          {(control) => (
            <IdSelect
              {...control}
              value={next}
              nullable
              noneLabel={noneLabel}
              disabled={action.busy || settingsPending}
              options={options}
              onChange={(v) => {
                setChoice(v);
                action.clear();
              }}
            />
          )}
        </Field>
        {changed && (
          <DefaultProfileImpact
            defaultImpact={defaultImpact}
            compiledClients={compiledClients}
            next={next}
            partial={partial}
            loadedCount={devices.data?.items.length}
            actionBusy={action.busy}
            onSubmit={submit}
            onCancel={() => setChoice(undefined)}
          />
        )}
        <OutcomeNote outcome={action.outcome} onDismiss={action.clear} />
        {!changed && <ConfigRollout followKey={DEFAULT_PROFILE_FOLLOW} title="The default profile's way to the edges" />}
      </div>
    </Panel>
  );
}

function formatDefaultProfileFootnote(defaultProfile: string | null | undefined, data: DeviceList): string {
  if (!defaultProfile) return "No default profile is set.";
  const partial = isDeviceListPartial(data);
  const count = data.items.filter(
    (d) => d.configured.profile === defaultProfile && d.configured.reason === "default",
  ).length;
  const atLeast = partial ? "At least " : "";
  const loadedNote = partial ? ` (of the first ${data.items.length} loaded)` : "";
  return `${atLeast}${count} seen ${seenDeviceNoun(count)}${loadedNote} get the default profile.`;
}

function ClientTable({ clients }: { clients: ClientDef[] }) {
  const qc = useQueryClient();
  const devices = useSeenDevices();
  const settings = useSettings();
  const edges = useEdgeStatuses();
  const action = useOutcome();
  const reorder = (from: number, to: number) => {
    if (to < 0 || to >= clients.length || from === to) return;
    const next = clients.slice();
    const [x] = next.splice(from, 1);
    if (!x) return;
    next.splice(to, 0, x);
    const key = qk.config("clients");
    const previous = qc.getQueryData(key);
    // Optimistic: the order is ours alone, and a failure rolls it back and stays on the page.
    qc.setQueryData(key, next);
    void action.run({ doing: "Saving the order…", done: `Order saved: ${x.name} is now number ${to + 1}`, failed: "The order was not saved, and is shown as it was" }, async () => {
      followConfigChange(CLIENTS_FOLLOW, "Order saved", edges);
      try {
        await request("PUT", "/clients/order", { body: { names: next.map((c) => c.name) } });
      } catch (e) {
        qc.setQueryData(key, previous);
        throw e;
      } finally {
        void qc.invalidateQueries({ queryKey: key });
      }
    });
  };
  const index = new Map(clients.map((c, i) => [c.name, i]));
  const columns: Column<ClientDef>[] = [
    {
      id: "order",
      header: "Order",
      priority: "action",
      className: "w-20 max-sm:w-24",
      cell: (c) => {
        const i = index.get(c.name) ?? 0;
        return (
          <span className="flex items-center">
            <Button variant="ghost" size="icon-sm" aria-label={`Move ${c.name} up`} disabled={i === 0 || action.busy} onClick={() => reorder(i, i - 1)}>
              <ArrowUpIcon />
            </Button>
            <Button variant="ghost" size="icon-sm" aria-label={`Move ${c.name} down`} disabled={i === clients.length - 1 || action.busy} onClick={() => reorder(i, i + 1)}>
              <ArrowDownIcon />
            </Button>
          </span>
        );
      },
    },
    {
      id: "name",
      header: "Name",
      priority: "primary",
      cell: (c) => (
        <Link to="/clients/$clientName" params={{ clientName: c.name ?? "" }} className="font-medium hover:underline">
          <SafeText>{c.name}</SafeText>
        </Link>
      ),
    },
    {
      id: "profile",
      header: "Profile",
      priority: "status",
      cell: (c) =>
        c.profile ? (
          <Link to="/profiles/$profileId" params={{ profileId: c.profile }} className="hover:underline">
            <Mono>{c.profile}</Mono>
          </Link>
        ) : (
          <span className="text-small text-muted-foreground" title="This entry only names its devices; queries fall through to any matching source range or the default profile (when its admitted sources allow them).">
            Names only
          </span>
        ),
    },
    { id: "macs", header: "MAC addresses", priority: "detail", from: "md", cell: (c) => <MacList macs={c.macs ?? []} /> },
    { id: "ranges", header: "Source ranges", priority: "detail", from: "md", cell: (c) => <SafeText mono>{(c.source_ips ?? []).join(", ")}</SafeText> },
    {
      id: "tags",
      header: "Tags",
      priority: "detail",
      from: "lg",
      cell: (c) => (
        <span className="flex flex-wrap gap-1">
          {(c.tags ?? []).map((t) => (
            <Badge key={t} variant="secondary">
              <SafeText>{t}</SafeText>
            </Badge>
          ))}
        </span>
      ),
    },
  ];
  return (
    <div className="panel-table-group space-y-3">
      <CollectionTable
        label="Clients"
        columns={columns}
        rows={clients}
        rowKey={(c) => c.name ?? ""}
        rowLabel={(c) => c.name ?? ""}
        empty={
          <Empty
            title="No clients yet."
            action={
              <Button asChild variant="outline">
                <Link to="/new/client">
                  <PlusIcon /> New client
                </Link>
              </Button>
            }
          >
            Add one, or use “Add as client” on a seen device.
          </Empty>
        }
      />
      <OutcomeNote outcome={action.outcome} onDismiss={action.clear} />
      <ConfigRollout followKey={CLIENTS_FOLLOW} title="The client list's way to the edges" />
      {devices.data && settings.data && clients.length > 0 && (
        <Explain>
          {clients.filter((c) => c.profile).length} of {clients.length} entries assign a profile.{" "}
          {formatDefaultProfileFootnote(settings.data.settings.default_profile, devices.data)}
        </Explain>
      )}
    </div>
  );
}
