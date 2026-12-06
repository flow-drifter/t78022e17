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
  deviceKnownMacs,
  devicesUsingProfile,
  evaluateDefaultChange,
  protectionMapFor,
  retainedLoggedClient,
  type DefaultDeviceChange,
  type EntryAddressChange,
  type Protection,
  type ProtectionSlotOutcome,
  type SelectionOutcome,
} from "./protection";

type DeviceList = components["schemas"]["DeviceList"];

/** Bounded cursor follow for `/devices` (core caps at 5,000 devices across pages of up to 1,000). */
const MAX_DEVICE_PAGES = 10;

export async function fetchAllSeenDevices(signal?: AbortSignal): Promise<DeviceList> {
  const items: SeenDevice[] = [];
  const seenKeys = new Set<string>();
  const seenCursors = new Set<string>();
  let cursor: string | undefined;
  let total = 0;
  let complete = true;
  let sawDuplicate = false;
  let range: DeviceList["range"] = undefined;
  let nextCursor: string | null = null;
  for (let i = 0; i < MAX_DEVICE_PAGES; i++) {
    const page = await unwrap(
      cursor
        ? client.GET("/api/ui/v1/devices", { params: { query: { cursor } }, signal })
        : client.GET("/api/ui/v1/devices", { signal }),
    );
    for (const d of page.items) {
      if (seenKeys.has(d.key)) {
        // Offset pagination over changing last-seen order overlapped: rows may have been skipped.
        sawDuplicate = true;
      } else {
        seenKeys.add(d.key);
        items.push(d);
      }
    }
    if (typeof page.total === "number" && page.total > total) total = page.total;
    if (Object.is(page.complete, false)) complete = false;
    if (range === undefined && page.range !== undefined) range = page.range;
    nextCursor = page.next_cursor ?? null;
    if (!nextCursor) break;
    if (seenCursors.has(nextCursor)) {
      complete = false;
      break;
    }
    seenCursors.add(nextCursor);
    cursor = nextCursor;
  }
  if (nextCursor || sawDuplicate || items.length < total) complete = false;
  return { items, next_cursor: nextCursor, total: Math.max(total, items.length), complete, range };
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
  for (let index = 0; selected.size < 3; index++) selected.add(index);
  return outcomes.filter((_, index) => selected.has(index));
}

/** The profile a device gets and how, by the configuration as it is now (features/devices/protection.ts). */
export function ProfileCell({ p, known, defaultProfile }: { p: Protection; known: boolean; defaultProfile?: string | null }) {
  if (!known) return <span className="text-small text-muted-foreground">Not known yet</span>;
  if (p.varies) {
    const variesLabel =
      p.varies.by === "mac"
        ? "Depends on MAC"
        : p.varies.by === "address"
          ? "Depends on source address"
          : "Depends on MAC and address";
    const shown = visibleSlotOutcomes(p.varies.outcomes);
    const hidden = p.varies.outcomes.length - shown.length;
    const summary = shown
      .map((s) => (s.label ? `${s.label}: ${describeCompactSlotOutcome(s.outcome)}` : describeCompactSlotOutcome(s.outcome)))
      .join("; ");
    return (
      <span className="flex flex-col items-start gap-0.5">
        <span className="text-small font-medium text-attention-foreground">{variesLabel}</span>
        <span className="text-caption text-muted-foreground">
          <SafeText>{hidden > 0 ? `${summary}; and ${hidden} more` : summary}</SafeText>
        </span>
        {p.loggedClient !== null && !p.agrees && (
          <span className="text-caption text-attention-foreground">
            its last queries were logged as client <SafeText>{p.loggedClient}</SafeText>
          </span>
        )}
      </span>
    );
  }
  return (
    <span className="flex flex-col items-start gap-0.5">
      {p.profileId ? (
        <PairBadge k="Profile" to="/profiles/$profileId" params={{ profileId: p.profileId }} mono>
          {p.profileId}
        </PairBadge>
      ) : (
        <span className="text-small font-medium text-attention-foreground">No profile: queries refused</span>
      )}
      <span className="text-caption text-muted-foreground">
        {p.source === "client" ? (
          <>
            from the client entry <SafeText>{p.entry?.name}</SafeText>
          </>
        ) : p.source === "default" ? (
          "the default profile"
        ) : p.entry?.profile || defaultProfile ? (
          "no assigned or default profile admits it"
        ) : p.entry ? (
          "its client entry assigns none and no default is set"
        ) : (
          "no entry names it and no default is set"
        )}
      </span>
      {p.loggedClient !== null && !p.agrees && (
        <span className="text-caption text-attention-foreground">
          its last queries were logged as client <SafeText>{p.loggedClient}</SafeText>
        </span>
      )}
    </span>
  );
}

function SeenDevices() {
  const devices = useSeenDevices();
  const clients = useEntities("clients");
  const profiles = useEntities("profiles");
  const networks = useEntities("networks");
  const settings = useSettings();
  // Without the client list or the settings the profile column would be a guess: it says so.
  const known = clients.data !== undefined && settings.data !== undefined;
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
  const fallbackProtection = (dev: SeenDevice): Protection => {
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
  };
  const of = (dev: SeenDevice) => protections.get(dev.key) ?? fallbackProtection(dev);
  const partial = isDeviceListPartial(devices.data);
  const columns: Column<SeenDevice>[] = [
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
            {partial && (
              <Explain>
                Showing the first {formatCompact(d.items.length)} seen devices loaded from core; more exist in the retained query log.
              </Explain>
            )}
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
  all: TaggedDefaultSlot[];
  distinctIpCount: number;
}

/**
 * Classifies whether a device's default-profile change actually varies along its MAC axis, its
 * observed-address axis, both, or neither, based on concrete `(kind, before, after)` transitions
 * rather than device MAC count. Handles sparse `without MAC` range-only slots accurately.
 */
function classifyDefaultDeviceAxes(c: DefaultDeviceChange): DefaultAxisClassification {
  const knownMacs = deviceKnownMacs(c.device);
  const canonicalIps = canonicalDeviceIps(c.device);
  const macOrder = new Map<string, number>();
  knownMacs.forEach((m, idx) => macOrder.set(m, idx));
  const ipOrder = new Map<string, number>();
  canonicalIps.forEach((x, idx) => ipOrder.set(x.label, idx));
  const ipStride = Math.max(canonicalIps.length, 1) + 1;

  const all: TaggedDefaultSlot[] = [];
  const push = (kind: "retained" | "changed" | "unknown", list: readonly EntryAddressChange[]) => {
    for (const slot of list) {
      const macKey = slot.rangeOnly ? "without MAC" : (slot.mac ?? "");
      const ipKey = slot.ipLabel ?? (slot.mac === undefined && !slot.rangeOnly ? (slot.address ?? "") : "");
      const mIdx = slot.rangeOnly
        ? knownMacs.length
        : slot.mac != null
          ? (macOrder.get(slot.mac) ?? knownMacs.length + 1)
          : 0;
      const iIdx = ipKey !== "" ? (ipOrder.get(ipKey) ?? ipStride - 1) : 0;
      all.push({
        kind,
        slot,
        sig: `${kind}\0${defaultOutcomeSig(slot.before)}\0${defaultOutcomeSig(slot.after)}`,
        macKey,
        ipKey,
        order: mIdx * ipStride + iIdx,
      });
    }
  };
  push("retained", c.retained);
  push("changed", c.addresses);
  push("unknown", c.unknownAddresses);
  all.sort((a, b) => a.order - b.order);

  const sigsByIp = new Map<string, Set<string>>();
  const sigsByMac = new Map<string, Set<string>>();
  for (const item of all) {
    let ipSet = sigsByIp.get(item.ipKey);
    if (!ipSet) {
      ipSet = new Set();
      sigsByIp.set(item.ipKey, ipSet);
    }
    ipSet.add(item.sig);
    let macSet = sigsByMac.get(item.macKey);
    if (!macSet) {
      macSet = new Set();
      sigsByMac.set(item.macKey, macSet);
    }
    macSet.add(item.sig);
  }

  let dependsOnMac = false;
  for (const set of sigsByIp.values()) {
    if (set.size > 1) {
      dependsOnMac = true;
      break;
    }
  }
  let dependsOnIp = false;
  for (const set of sigsByMac.values()) {
    if (set.size > 1) {
      dependsOnIp = true;
      break;
    }
  }
  // Sparse grid (e.g. a range-only `without MAC` path feasible on a strict subset of IPs): if
  // the set of transitions differs across IPs, the outcome also depends on the observed address.
  if (!dependsOnIp && sigsByIp.size > 1) {
    const sets = [...sigsByIp.values()];
    const base = sets[0];
    if (base) {
      for (let i = 1; i < sets.length; i++) {
        const other = sets[i];
        if (!other) continue;
        if (other.size !== base.size) {
          dependsOnIp = true;
          break;
        }
        for (const s of base) {
          if (!other.has(s)) {
            dependsOnIp = true;
            break;
          }
        }
        if (dependsOnIp) break;
      }
    }
  }

  return { dependsOnMac, dependsOnIp, all, distinctIpCount: sigsByIp.size };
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

function formatPerAddressDefaultEffect(items: DefaultDeviceChange[]): string {
  const shown = items.slice(0, 4);
  const classified = shown.map((c) => ({ device: c.device, axes: classifyDefaultDeviceAxes(c) }));
  const anyMacDep = classified.some((x) => x.axes.dependsOnMac);
  const anyIpDep = classified.some((x) => x.axes.dependsOnIp);
  const rendered = classified.map(({ device, axes }) => {
    const parts: string[] = [];
    if (axes.dependsOnMac && !axes.dependsOnIp) {
      const seenMac = new Set<string>();
      for (const item of axes.all) {
        if (seenMac.has(item.macKey)) continue;
        seenMac.add(item.macKey);
        parts.push(formatTaggedDefaultSlot(item, item.macKey || item.slot.address));
      }
    } else if (!axes.dependsOnMac && axes.dependsOnIp) {
      const seenIp = new Set<string>();
      for (const item of axes.all) {
        if (seenIp.has(item.ipKey)) continue;
        seenIp.add(item.ipKey);
        parts.push(formatTaggedDefaultSlot(item, item.ipKey || item.slot.address));
      }
    } else if (!axes.dependsOnMac && !axes.dependsOnIp) {
      const first = axes.all[0];
      if (first) {
        const lbl = axes.all.length === 1 ? first.slot.address : axes.distinctIpCount === 1 && first.ipKey ? first.ipKey : null;
        parts.push(formatTaggedDefaultSlot(first, lbl));
      }
    } else {
      for (const item of axes.all) {
        parts.push(formatTaggedDefaultSlot(item, item.slot.address));
      }
    }
    return `${deviceLabel(device)}: ${parts.join("; ")}`;
  });
  const suffix = items.length > 4 ? `; and ${items.length - 4} more` : "";
  const heading =
    anyMacDep && anyIpDep
      ? "Per-MAC and address effect"
      : anyMacDep
        ? "Per-MAC effect"
        : "Per-address effect";
  return `${heading}: ${rendered.join("; ")}${suffix}.`;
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
  // Who a change of the default reaches: compile clients once and compare current vs next default.
  const defaultImpact = React.useMemo(
    () =>
      changed && devices.data && clients.data
        ? evaluateDefaultChange(current, next, clients.data, devices.data.items, { profiles: profiles.data, networks: networks.data })
        : null,
    [changed, devices.data, clients.data, current, next, profiles.data, networks.data],
  );
  const partial = isDeviceListPartial(devices.data);
  const partialAddressChanges = defaultImpact ? defaultImpact.changed.filter(isPartialAddressDefaultChange) : [];
  const fullChanges = defaultImpact ? defaultImpact.changed.filter((c) => !isPartialAddressDefaultChange(c)) : [];
  const perAddressDetails = defaultImpact ? defaultImpact.changed.filter((c) => needsPerAddressDefaultDetail(c, next)) : [];
  const unknownCauseSummary = (() => {
    if (!defaultImpact || defaultImpact.unknown.length === 0) return "";
    const causes = new Set<string>();
    for (const item of defaultImpact.unknown) {
      for (const a of item.addresses) {
        const c = a.after.source === "unknown" ? a.after.unknownCause : a.before.unknownCause;
        if (c === "networks") causes.add("networks are not known yet");
        else if (c === "profiles") causes.add("profiles are not known yet");
        else if (c === "settings") causes.add("the current default profile is not known yet");
        else if (c === "address") causes.add("source addresses are not known yet");
        else if (c === "mac") causes.add("MAC addresses are not known yet");
      }
    }
    return causes.size > 0 ? [...causes].join("; ") : "admission is not known yet";
  })();
  const submit = () =>
    void action
      .run({ doing: "Saving the default profile…", done: "Default profile saved", failed: "The default profile was not saved" }, () => {
        followConfigChange(DEFAULT_PROFILE_FOLLOW, "Default profile saved", edges);
        return save.mutateAsync({ patch: { default_profile: next } });
      })
      .then((ok) => ok !== undefined && setChoice(undefined));
  const futureDefault = next === null
    ? "Future queries that reach the default will be refused."
    : "Future queries that reach the default will use the selected profile only if it admits their source.";
  const summaryLine = (() => {
    if (!defaultImpact) return false;
    const partialScopeLabel = (items: readonly DefaultDeviceChange[]): string => {
      let anyJoint = false;
      let anyMacOnly = false;
      let anyIpOnly = false;
      for (const c of items) {
        const axes = classifyDefaultDeviceAxes(c);
        if (axes.dependsOnMac && axes.dependsOnIp) anyJoint = true;
        else if (axes.dependsOnMac) anyMacOnly = true;
        else if (axes.dependsOnIp) anyIpOnly = true;
      }
      if (anyJoint) return "some MACs and observed addresses";
      if (anyMacOnly && anyIpOnly) return "some MACs or observed addresses";
      if (anyMacOnly) return "some MAC addresses";
      return "some observed addresses";
    };
    if (defaultImpact.changed.length === 0 && defaultImpact.unknown.length > 0) {
      const partialUnk = defaultImpact.unknown.filter((c) => c.retained.length > 0);
      return `Whether this changes the profile ${partialUnk.length > 0 ? `on ${partialScopeLabel(partialUnk)} of ` : "of "}${partial ? "at least " : ""}${defaultImpact.unknown.length} seen ${defaultImpact.unknown.length === 1 ? "device" : "devices"} is not known yet (${unknownCauseSummary}).`;
    }
    const atLeast = partial || defaultImpact.unknown.length > 0 ? "at least " : "";
    if (partialAddressChanges.length === 0) {
      return `This changes the profile of ${atLeast}${defaultImpact.changed.length} seen ${defaultImpact.changed.length === 1 ? "device" : "devices"} that no client entry gives one${next === null && defaultImpact.changed.length > 0 ? ": their queries will be refused" : ""}.`;
    }
    const scope = partialScopeLabel(partialAddressChanges);
    if (fullChanges.length === 0) {
      return `This changes the profile on ${scope} of ${atLeast}${partialAddressChanges.length} seen ${partialAddressChanges.length === 1 ? "device" : "devices"}.`;
    }
    return `This changes the profile of ${atLeast}${defaultImpact.changed.length} seen ${defaultImpact.changed.length === 1 ? "device" : "devices"} (${fullChanges.length} on all observed addresses${next === null ? ": those queries will be refused" : ""}; ${partialAddressChanges.length} on ${scope} only).`;
  })();
  return (
    <Panel title="Default profile" description="For devices that no listener endpoint and no client entry gives a profile, when its admitted sources allow them. With none, their queries are refused.">
      <div className="max-w-xl space-y-3">
        {settings.error && settings.data === undefined ? (
          <RefetchError error={settings.error} onRetry={() => void settings.refetch()} />
        ) : (
          <>
            <Field label="Default profile" id="default-profile">
              {(control) => (
                <IdSelect
                  {...control}
                  value={next}
                  nullable
                  noneLabel={settings.data === undefined ? "Loading…" : "None (refuse)"}
                  disabled={action.busy || settings.data === undefined}
                  options={(profiles.data ?? []).map((p) => ({ value: p.id ?? "", label: p.name ? `${p.name} (${p.id})` : p.id }))}
                  onChange={(v) => {
                    setChoice(v);
                    action.clear();
                  }}
                />
              )}
            </Field>
            {changed && (
              <>
                <ImpactNote
                  unknown={defaultImpact === null ? `The number of affected devices is not known yet. ${futureDefault}` : null}
                  lines={[
                    summaryLine,
                    futureDefault,
                    perAddressDetails.length > 0 && formatPerAddressDefaultEffect(perAddressDetails),
                    defaultImpact &&
                      defaultImpact.changed.length > 0 &&
                      defaultImpact.unknown.length > 0 &&
                      `Whether ${partial ? "at least " : ""}${defaultImpact.unknown.length} other seen ${defaultImpact.unknown.length === 1 ? "device" : "devices"} also change is not known yet (${unknownCauseSummary}).`,
                    partial && devices.data && `Only the first ${devices.data.items.length} seen devices were loaded from core; more devices in the retained log may also change.`,
                    partialAddressChanges.length > 0 ? "Devices and addresses a client entry gives a profile keep it." : "Devices a client entry gives a profile keep it.",
                    "Edges use it once they apply the change; an offline edge follows when it reconnects.",
                  ]}
                />
                <div className="flex flex-wrap gap-2">
                  <Button disabled={action.busy} onClick={submit}>
                    Save default profile
                  </Button>
                  <Button variant="ghost" onClick={() => setChoice(undefined)} disabled={action.busy}>
                    Cancel
                  </Button>
                </div>
              </>
            )}
            <OutcomeNote outcome={action.outcome} onDismiss={action.clear} />
            {!changed && <ConfigRollout followKey={DEFAULT_PROFILE_FOLLOW} title="The default profile's way to the edges" />}
          </>
        )}
      </div>
    </Panel>
  );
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
          {settings.data.settings.default_profile
            ? `${isDeviceListPartial(devices.data) ? "At least " : ""}${devicesUsingProfile(settings.data.settings.default_profile, devices.data.items).length} seen devices${isDeviceListPartial(devices.data) ? ` (of the first ${devices.data.items.length} loaded)` : ""} get the default profile.`
            : "No default profile is set."}
        </Explain>
      )}
    </div>
  );
}
