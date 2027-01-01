import { useMemo } from "react";
import { Network } from "lucide-react";
import { useLogTotals } from "@/api/queries/telemetry";
import { useUnifiNetworks } from "@/api/queries/unifi";
import type { EdgeView, UnifiDeviceView } from "@/api/types";
import { metricsRangeParams } from "@/features/status/metrics";
import { escapeControl } from "@/lib/text";
import { DeviceArt } from "../../console/art";
import { LinkRow, Section, type FactRow } from "../../console/primitives";
import { fmt, type Go } from "../../console/routes";
import { useListPage } from "../../console/table";
import type { TimeSpan } from "../../console/time-span";
import { useDecisions } from "../../console/view-state";
import { formatUplinkLabel, unifiDeviceDestination } from "./client-model";
import { DecisionSection, RecentQueries, scopedQueriesFilters, useRecentQueries } from "./edge-telemetry";
import { Loading } from "./loading";
import { encodeNetworkKey } from "./network-model";
import { ReadErrorNote, useLastRead } from "./read-note";
import { unifiDeviceRowId } from "./unifi-identity";

const macOf = (mac: string | null | undefined) => mac?.trim().toLowerCase() || undefined;

/** What UniFi says this device is plugged into, or meshed with. */
const uplinkMac = ({ uplink }: UnifiDeviceView) => macOf(uplink?.switch_mac);

const portOf = ({ uplink }: UnifiDeviceView) => (uplink?.port == null ? "" : ` · Port ${uplink.port}`);

const nameOf = (device: UnifiDeviceView) => escapeControl(device.name || device.model || device.mac || "UniFi device");

export function connectedToFact(
  device: UnifiDeviceView,
  devices: readonly UnifiDeviceView[] | undefined,
  edges: readonly EdgeView[] | undefined,
  go: Go,
): FactRow[] {
  const mac = uplinkMac(device);
  if (!mac) return [];
  const parent = devices?.find((d) => d.edge === device.edge && macOf(d.mac) === mac);
  const label = formatUplinkLabel(parent, mac);
  const to = parent && unifiDeviceDestination(parent, edges);
  return [
    {
      label: "Connected to",
      value: (
        <>
          {to ? <a className="text-link" {...go.link(to.page, to.id)}>{label}</a> : label}
          {portOf(device)}
        </>
      ),
    },
  ];
}

/** The other UniFi devices that are plugged into this one, or meshed with it. */
export function ConnectedDevicesSection({
  device,
  devices,
  go,
}: Readonly<{ device: UnifiDeviceView; devices: readonly UnifiDeviceView[] | undefined; go: Go }>) {
  const behind = useMemo(() => {
    const mac = macOf(device.mac);
    return (devices ?? [])
      .filter((d) => mac && d.edge === device.edge && uplinkMac(d) === mac)
      .sort((a, b) => nameOf(a).localeCompare(nameOf(b)));
  }, [device, devices]);
  const page = useListPage(behind, "devices");
  if (behind.length === 0) return null;
  return (
    <Section title={`Connected UniFi devices (${fmt(behind.length)})`}>
      {page.items.map((d) => (
        <LinkRow
          key={unifiDeviceRowId(d)}
          go={go}
          page="unifi"
          id={unifiDeviceRowId(d)}
          label={nameOf(d)}
          meta={(d.connected ? "Online" : "Offline") + portOf(d)}
          icon={
            <DeviceArt
              device={{ name: nameOf(d), model: d.model, type: d.type, is_gateway: Boolean(d.is_gateway) }}
              thumbnail={d.icon}
              size={20}
            />
          }
        />
      ))}
      {page.pager}
    </Section>
  );
}

/** The networks that a gateway serves. */
export function GatewayNetworksSection({ edgeId, go }: Readonly<{ edgeId: string; go: Go }>) {
  const query = useUnifiNetworks(edgeId);
  const networks = useMemo(
    () =>
      (query.data ?? [])
        .filter((n) => n.edge === edgeId && n.purpose !== "wan")
        .map(({ id = "", name, vlan, enabled }) => ({
          id,
          name: escapeControl(name || id),
          meta: [enabled === false && "Disabled", vlan != null && `VLAN ${vlan}`].filter(Boolean).join(" · "),
        }))
        .sort((a, b) => a.name.localeCompare(b.name)),
    [query.data, edgeId],
  );
  const page = useListPage(networks, "networks");
  if (query.data && networks.length === 0) return null;
  return (
    <Section title={query.data ? `Networks (${fmt(networks.length)})` : "Networks"}>
      {Boolean(query.error) && !query.data && (
        <ReadErrorNote
          title="Could not load networks"
          error={query.error}
          inCard
          retrying={query.isFetching}
          onRetry={() => void query.refetch()}
        />
      )}
      {query.isPending && <Loading>Loading networks…</Loading>}
      {page.items.map((n) => (
        <LinkRow
          key={n.id}
          go={go}
          page="networks"
          id={encodeNetworkKey(edgeId, n.id)}
          label={n.name}
          meta={n.meta}
          icon={<Network size={16} />}
        />
      ))}
      {page.pager}
    </Section>
  );
}

/** The device's own queries, such as those for its updates. Its clients' have their own pages. */
export function UnifiDeviceActivity({
  device,
  range,
  onRangeChange,
  go,
}: Readonly<{ device: UnifiDeviceView; range: TimeSpan; onRangeChange: (next: TimeSpan) => void; go: Go }>) {
  const [selected, setSelected] = useDecisions();
  const id = device.id?.trim();
  const scope = useMemo(() => (id ? { edge: device.edge, device: id } : null), [device.edge, id]);
  const query = useLogTotals(scope && { ...metricsRangeParams(range), ...scope }, { keepPrevious: Boolean(range.hours) });
  const { data: totals, error } = useLastRead(query, range, scope);
  const recent = useRecentQueries(scope, range, selected, scopedQueriesFilters(range, selected, scope ?? undefined));
  if (!scope) {
    return (
      <Section title="DNS activity">
        <p>UniFi gave this device no ID, so its queries can&apos;t be looked up.</p>
      </Section>
    );
  }
  return (
    <DecisionSection
      title="DNS activity"
      subject="device DNS activity"
      summaryLabel="Device DNS activity"
      scope={scope}
      totals={totals}
      error={error}
      onRetry={() => void query.refetch()}
      range={range}
      onRangeChange={onRangeChange}
      selected={selected}
      onSelectedChange={setSelected}
      go={go}
    >
      <RecentQueries {...recent} onResetRange={onRangeChange} go={go} />
    </DecisionSection>
  );
}
