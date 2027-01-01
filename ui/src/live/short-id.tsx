import { useMemo, useState } from "react";
import { MonitorSmartphone, Network, Router } from "lucide-react";
import { useEdges } from "@/api/queries/edges";
import { useKnownDevices, useUnifiBindings, useUnifiDevices, useUnifiNetworkPolicies, useUnifiNetworks } from "@/api/queries/unifi";
import type { EdgeView } from "@/api/types";
import { escapeControl } from "@/lib/text";
import { LinkRow, Note, Section } from "../../console/primitives";
import { CREATE_ID, type Go, type Page } from "../../console/routes";
import { resolveCrossInventoryDevice } from "./client-model";
import { InspectorShell } from "./inspector-shell";
import { encodeNetworkKey } from "./network-model";
import { unifiDeviceRowId } from "./unifi-identity";

type ShortIdPage = "clients" | "unifi" | "networks";
type Match = { page: ShortIdPage; id: string; label: string; gateway: string };

/** An address names a client, device or network by its UniFi ID or MAC address alone. This finds the gateway it is on. */
function isShort(page: Page, id: string | undefined): page is ShortIdPage {
  if (!id || id === CREATE_ID) return false;
  if (page === "clients") return !id.includes("|");
  if (page === "unifi") return !id.startsWith("dev:");
  return page === "networks" && !id.includes(":");
}

/** A gateway has an ID of its own, so it needs no lookup. */
function mayBeGateway(page: Page, id: string | undefined, edges: readonly EdgeView[] | undefined): boolean {
  return page === "unifi" && (!edges || edges.some((e) => e.id === id));
}

type Read = { error: unknown; data: unknown; refetch: () => Promise<unknown> };

function failureOf(reads: readonly Read[]): { error: unknown; retry: () => void } | undefined {
  const failed = reads.filter((read) => read.error && !read.data);
  return failed[0] && { error: failed[0].error, retry: () => failed.forEach((read) => void read.refetch()) };
}

function gatewayNames(edges: readonly EdgeView[] | undefined): (edge: string) => string {
  const names = new Map((edges ?? []).map((e) => [e.id, e.name]));
  return (edge) => escapeControl(names.get(edge) || edge);
}

/** A client or device by its ID. Only UniFi's own list has a device without one. */
function deviceMatches(
  id: string,
  gateway: (edge: string) => string,
  known: NonNullable<ReturnType<typeof useKnownDevices>["data"]>,
  devices: ReturnType<typeof useUnifiDevices>["data"],
  edges: readonly EdgeView[] | undefined,
): Match[] {
  const found = resolveCrossInventoryDevice(id, undefined, known, edges);
  if (found.kind === "not_found") {
    return (devices ?? [])
      .filter((d) => unifiDeviceRowId(d).endsWith(`:${id}`))
      .map((d) => ({ page: "unifi", id: unifiDeviceRowId(d), label: escapeControl(d.name || id), gateway: gateway(d.edge) }));
  }
  const all = found.kind === "unique" ? [found.target] : found.candidates;
  return all.map((c) => ({ page: c.destination.page, id: c.destination.id, label: c.destination.label, gateway: c.edgeLabel }));
}

/** A network that left UniFi can still have an assignment or a policy to clean up. */
function networkMatches(
  id: string,
  gateway: (edge: string) => string,
  networks: ReturnType<typeof useUnifiNetworks>["data"],
  bindings: ReturnType<typeof useUnifiBindings>["data"],
  policies: ReturnType<typeof useUnifiNetworkPolicies>["data"],
): Match[] {
  const onEdges = new Map<string, string>();
  for (const b of bindings ?? []) if (b.object === id) onEdges.set(b.edge, id);
  for (const p of policies ?? []) if (p.network === id) onEdges.set(p.edge, id);
  for (const n of networks ?? []) if (n.id === id) onEdges.set(n.edge, n.name || id);
  return [...onEdges].map(([edge, name]) => ({
    page: "networks",
    id: encodeNetworkKey(edge, id),
    label: escapeControl(name),
    gateway: gateway(edge),
  }));
}

const GATEWAY_TABS = ["Overview", "Activity", "Performance", "Settings"] as const;
const DEVICE_TABS = ["Overview", "Activity", "Settings"] as const;
const NETWORK_TABS = ["Overview", "Settings"] as const;

export function useShortId(page: Page, id: string | undefined): {
  matches: readonly Match[];
  pending: boolean;
  /** The tabs to show until it is found. */
  tabs: typeof GATEWAY_TABS | typeof DEVICE_TABS | typeof NETWORK_TABS;
  /** The read that failed, when nothing was found without it. */
  failed: { error: unknown; retry: () => void } | undefined;
} {
  const short = isShort(page, id);
  const gateways = useEdges();
  const edges = gateways.data;
  const lookup = short && !mayBeGateway(page, id, edges);
  const device = lookup && page !== "networks";
  const network = lookup && page === "networks";
  const known = useKnownDevices({ enabled: device });
  // Only UniFi's own list has a device that has no ID there.
  const devices = useUnifiDevices(undefined, { enabled: device && page === "unifi" });
  const networks = useUnifiNetworks(undefined, { enabled: network });
  const bindings = useUnifiBindings(undefined, { enabled: network });
  const policies = useUnifiNetworkPolicies(undefined, { enabled: network });

  const matches = useMemo<Match[]>(() => {
    if (!id) return [];
    const gateway = gatewayNames(edges);
    if (device && known.data) {
      return deviceMatches(id, gateway, known.data, devices.data, edges);
    }
    if (!network) return [];
    return networkMatches(id, gateway, networks.data, bindings.data, policies.data);
  }, [id, device, network, edges, known.data, devices.data, networks.data, bindings.data, policies.data]);

  // A read that failed is over, too.
  const reads = [
    { read: gateways, needed: short && page === "unifi" },
    { read: known, needed: device },
    { read: devices, needed: device && page === "unifi" },
    ...[networks, bindings, policies].map((read) => ({ read, needed: network })),
  ].flatMap(({ read, needed }) => (needed ? [read] : []));
  const pending = reads.some((read) => !read.isFetched);
  // Once a page is open, a later read must not take it away.
  const [settled, setSettled] = useState<string>();
  if (!pending && id !== settled) setSettled(id);
  // Most addresses on UniFi Devices are gateways. Once those are read and it is none, it is other equipment.
  const equipmentTabs = gateways.isFetched ? DEVICE_TABS : GATEWAY_TABS;
  return {
    matches: pending ? [] : matches,
    // A client's page finds the client itself, and shows its own placeholder until then.
    pending: page !== "clients" && pending && id !== settled,
    tabs: page === "unifi" ? equipmentTabs : NETWORK_TABS,
    // A client's page says itself what it could not read.
    failed: short && page !== "clients" && !pending && matches.length === 0 ? failureOf(reads) : undefined,
  };
}

const ICONS = { clients: MonitorSmartphone, unifi: Router, networks: Network } as const;

/** The same UniFi ID on two gateways, such as after one console's backup was restored on another. */
export function ShortIdChoice({ matches, go, dismiss }: Readonly<{ matches: readonly Match[]; go: Go; dismiss: () => void }>) {
  return (
    <InspectorShell title="Choose a gateway" dismiss={dismiss}>
      <div className="tab-body">
        <Note title="More than one gateway has this ID">
          <p>Choose the one you want to open.</p>
        </Note>
        <Section title="Matches">
          {matches.map((match) => {
            const Icon = ICONS[match.page];
            return (
              <LinkRow
                key={match.id}
                go={go}
                page={match.page}
                id={match.id}
                label={match.label}
                meta={match.gateway}
                icon={<Icon size={16} />}
              />
            );
          })}
        </Section>
      </div>
    </InspectorShell>
  );
}
