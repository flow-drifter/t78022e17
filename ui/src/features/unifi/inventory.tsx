import { EdgeLink } from "@/features/edges/edge-link";
import { EdgePage } from "@/features/edges/edge-page";
import { useControllerStatus, useEdges } from "@/api/queries";
import { useMemo, useState } from "react";
import { inventoryKey } from "./search";
import { Link, useNavigate, useParams } from "@tanstack/react-router";
import { useQuery, type UseQueryResult } from "@tanstack/react-query";
import { PlusIcon } from "lucide-react";
import { DeviceIcon } from "./device-icon";
import type { EffectiveView } from "@/api/schema";
import type { EdgeView } from "@/api/types";
import { AssignmentList, EditorPage, GroupHeading } from "./listing";
import { assignmentReason } from "./reasons";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";

import { Empty, Facts, Panel } from "@/components/patterns/page";
import { QueryView } from "@/components/patterns/states";

import { SafeText } from "@/components/patterns/text";
import { TimeAgo } from "@/components/patterns/time";
import { DnsAccess, EdgeName, InventoryHeader, NotListed, useInventoryScope, useScope } from "./shared";
import { AccessEditor } from "./memberships";
import { DeviceActivity } from "@/features/devices/device-activity";
import { MacBadges } from "@/features/devices/mac";
import { QueryPreview } from "@/features/preview/query-preview";
import { escapeControl } from "@/lib/text";
import { ObjectTabs, tabPanelProps, useTab } from "@/components/patterns/tabs";
import { DeviceAllows } from "@/features/temporary-allows/device-allows";

import { isUniFiDevice, locationOf, reportQuery, useNames, type Names, type Report } from "./reports";
type Device = Report & { edge: string; mac: string; parent?: boolean; policy?: EffectiveView };
const nameOf = (d: Device) => d.name || (!isUniFiDevice(d) && d.hostname) || d.mac;
const keyOf = (d: Device) => inventoryKey(d.edge, d.mac);
const lastSeen = (d: Device) => {
  const time = new Date((d.last_seen ?? 0) * 1000);
  return d.last_seen && Number.isFinite(time.getTime()) ? <TimeAgo value={time.toISOString()} /> : "Unknown";
};

/** A device of an edge without an assignment: it has no row in the list, but a page, and its activity there. */
const unassigned = (report?: Report): Device | undefined => (report?.mac ? { ...report, mac: report.mac } : undefined);

export function ClientsPage() {
  return <Inventory infrastructure={false} />;
}

export function InfrastructurePage() {
  return <Inventory infrastructure />;
}

function networkOf(d: Device, names: Names) {
  if (isUniFiDevice(d) || !d.network_id) return "";
  return names.networks.get(inventoryKey(d.generation, d.edge, d.network_id)) ?? d.network_id;
}

function Connection({ device: d, names }: Readonly<{ device: Device; names: Names }>) {
  const network = networkOf(d, names);
  const location = locationOf(d, names);
  return <>
    {isUniFiDevice(d) && <SafeText>{[d.is_gateway && d.model !== "Gateway" && "Gateway", d.model, d.adoption].filter(Boolean).join(" · ")}</SafeText>}
    {network && <><SafeText>{network}</SafeText> · </>}
    {!isUniFiDevice(d) && <SafeText>{location || "Location unknown"}</SafeText>}
  </>;
}

function deviceKind(d: Device) {
  if (isUniFiDevice(d)) return d.is_gateway ? "gateway" : "infrastructure";
  return d.wired ? "wired" : "wireless";
}

function connectedLabel(connected?: boolean | null) {
  if (connected == null) return "Unknown";
  return connected ? "Yes" : "No";
}

function deviceEntry(d: Device, names: Names, status: ReturnType<typeof useControllerStatus>) {
  const connected = isUniFiDevice(d) ? d.connected : d.active;
  const identity = {
    key: keyOf(d), edge: d.edge, name: nameOf(d), icon: <DeviceIcon id={d.icon} kind={deviceKind(d)} />,
    detail: <>{connected === false && "Offline · "}<Connection device={d} names={names} /></>,
  };
  if (!d.policy) return { ...identity, fallback: "Unavailable", source: "No assignment" };
  const { ordinary, named } = d.policy;
  const reason = ordinary.refusal ?? ordinary.selected;

  return {
    ...identity,
    profile: ordinary.profile, more: named.profiles.filter(id => id !== ordinary.profile),
    source: <span className={ordinary.refusal ? "text-attention-foreground" : undefined}>
      <SafeText>{reason ? assignmentReason(reason) : "Unknown"}</SafeText>
    </span>,
    warning: activationWarning(d, status),
  };
}

function activationWarning(d: Device, status: ReturnType<typeof useControllerStatus>) {
  const owner = status.data?.edges.find(e => e.edge === d.edge);
  if (owner?.state === "expired") return "Expired";
  if (status.isError || owner?.state !== "active" || owner.applied !== d.policy?.assignment) return "Activation unconfirmed";
}

function QueryLogLink({ device }: Readonly<{ device: Device }>) {
  if (!device.id) return null;
  return <Link className="text-small font-medium text-primary" to="/queries" search={{ device: device.id, edge: device.edge }}>See its queries</Link>;
}

function DeviceAccess({ d }: Readonly<{ d: Device }>) {
  const warning = activationWarning(d, useControllerStatus());
  if (!d.policy) return <Empty title="No DNS assignment available">Check the UniFi connection and activation status.</Empty>;
  const pending = isUniFiDevice(d) && d.adoption !== "adopted";
  return <div className="grid items-start gap-4 lg:grid-cols-[minmax(0,3fr)_minmax(0,2fr)]">
      {pending ? <Panel title="Pending adoption">Verify adoption in UniFi before giving it a profile.</Panel>
        : <Panel><AccessEditor key={JSON.stringify([d.generation, keyOf(d)])} device={d} /></Panel>}
      <Panel title={warning ? "Offered access" : "Current access"}
        description={warning ? "What this device is set to get. Its edge has not confirmed it yet."
          : "What this device gets now. A change shows here once UniFi and the edge have both applied it."}>
        {warning && <p className="mb-3 font-medium text-attention-foreground">{warning}</p>}
        <DnsAccess policy={d.policy} />
      </Panel>
    </div>;
}

const TABS = [{ id: "overview", label: "Overview" }, { id: "activity", label: "Activity" }] as const;

function DeviceDetails({ d, names, peers, selectPeer }: Readonly<{ d: Device; names: Names; peers: Device[]; selectPeer: (peer: Device) => void }>) {
  const connected = isUniFiDevice(d) ? d.connected : d.active;
  const location = locationOf(d, names);
  const others = d.uplink?.switch_mac && d.uplink.port != null ? peers.filter(other =>
    other.edge === d.edge && other.mac !== d.mac &&
    other.uplink?.switch_mac === d.uplink?.switch_mac && other.uplink?.port === d.uplink?.port) : [];
  return <Panel title="Device details" actions={<QueryLogLink device={d} />}>
      <Facts items={[
        ["MAC address (for $client rules)", <span key="mac" className="flex flex-wrap items-center gap-1"><SafeText mono>{d.mac}</SafeText><MacBadges mac={d.mac} /></span>],
        ["IP addresses", <SafeText key="ips" mono>{d.ips?.join(", ") || "Unknown"}</SafeText>],
        [isUniFiDevice(d) ? "Model" : "Hostname", <SafeText key="host">{isUniFiDevice(d) ? d.model : d.hostname}</SafeText>],
        ["Connected", connectedLabel(connected)],
        ["Last seen", lastSeen(d)],
        ["Location", <SafeText key="location">{location || "Unknown"}</SafeText>],
        ["Policy revision", <SafeText key="assignment" mono>{d.policy?.assignment ?? "Unavailable"}</SafeText>],
      ]} />
      {!!others.length && <div className="mt-3 border-t pt-3 text-small">
        <h3 className="font-medium">Also on this port</h3>
        {others.map(o => o.id ? <button type="button" key={keyOf(o)} className="mr-3 py-1 text-primary underline" onClick={() => selectPeer(o)}>
          <SafeText>{nameOf(o)}</SafeText>
        </button> : <SafeText key={keyOf(o)} className="mr-3">{nameOf(o)}</SafeText>)}
        <p className="text-muted-foreground">Sharing a port does not establish which computer hosts a virtual machine.</p>
      </div>}
    </Panel>;
}

/** The page of an edge's gateway. The edge alone opens it: after a change of its controller's settings no device is listed until the next read. */
function GatewayPage({ edge, id, d, names, devices, peers, selectPeer }: Readonly<{
  edge: EdgeView; id: string; d?: Device; names: Names; devices: UseQueryResult<Report[]>; peers: Device[]; selectPeer: (peer: Device) => void;
}>) {
  const { q, edgesOnly } = useScope();
  const unlisted = <QueryView query={devices} what="UniFi Devices">
    {() => <Empty title="Waiting for a read of the controller">The gateway’s details show once the edge has read its UniFi controller again. The UniFi tab says how the last read ended.</Empty>}
  </QueryView>;
  return <EdgePage key={edge.id} edge={edge} gateway={{
    name: d && nameOf(d),
    details: d ? <DeviceDetails d={d} names={names} peers={peers} selectPeer={selectPeer} /> : unlisted,
    access: d ? <div className="space-y-4"><DeviceAccess d={d} /><QueryPreview device={d.mac} edge={d.edge} /></div> : unlisted,
    activity: d ? <DeviceActivity id={id} edge={d.edge} /> : unlisted,
    search: { q, edgesOnly },
  }} />;
}

function DeviceEditor({ d, names, title, close, peers, selectPeer }: Readonly<{
  d: Device; names: Names; title: string; close: () => void; peers: Device[]; selectPeer: (peer: Device) => void;
}>) {
  const tab = useTab(TABS);
  return <EditorPage title={nameOf(d)} back={title} close={close} description={<>
    <EdgeName edge={d.edge} /> · <Connection device={d} names={names} />
  </>}>
    <ObjectTabs tabs={TABS} value={tab} label="Parts of this device" />
    {/* Out of sight, not closed: a change of access that is not saved yet stays. */}
    <div {...tabPanelProps("overview")} hidden={tab !== "overview"} className="space-y-4 outline-none">
      <DeviceAccess d={d} />
      {!isUniFiDevice(d) && d.id && <DeviceAllows device={{ edge: d.edge, id: d.id }} />}
      <DeviceDetails d={d} names={names} peers={peers} selectPeer={selectPeer} />
      <QueryPreview device={d.mac} edge={d.edge} />
    </div>
    {tab === "activity" && <div {...tabPanelProps("activity")} className="outline-none">{d.id && <DeviceActivity id={d.id} edge={d.edge} />}</div>}
  </EditorPage>;
}

/** The edges whose gateway the list does not have: still being set up, or not read since their controller's settings changed. */
function UnlistedEdges({ edges }: Readonly<{ edges: EdgeView[] }>) {
  return <Panel title="Edges without a controller read">
    <ul className="space-y-1 text-body">
      {edges.map(e => <li key={e.id} className="flex flex-wrap items-center gap-x-3">
        <SafeText className="font-medium">{e.name || e.id}</SafeText>
        <EdgeLink edge={e.id ?? ""} at={{ tab: "unifi" }} className="underline underline-offset-2" aria-label={`${e.gateway_id ? "Check the UniFi connection of" : "Finish setup of"} ${escapeControl(e.name || e.id || "")}`}>
          {e.gateway_id ? "Check the UniFi connection" : "Finish setup"}
        </EdgeLink>
      </li>)}
    </ul>
  </Panel>;
}

function Inventory({ infrastructure }: { infrastructure: boolean }) {
  const { q, edgesOnly, change } = useInventoryScope();
  const { id } = useParams({ strict: false });
  const navigate = useNavigate();
  const list = infrastructure ? "/unifi-devices" : "/client-devices";
  const close = () => void navigate({ to: list, search: { q, edgesOnly } });
  const show = (d?: Device) => {
    if (d?.id) void navigate({ to: `${list}/$id`, params: { id: d.id }, search: { q, edgesOnly } });
  };
  const [limit, setLimit] = useState(100);
  // The list has every edge's devices, and a device's address does not name its edge.
  const names = useNames();
  const status = useControllerStatus();
  const title = infrastructure ? "UniFi Devices" : "Client Devices";
  const devices = useQuery(reportQuery(infrastructure));
  const edges = useEdges(undefined, infrastructure);
  const rows = useMemo(() => {
    const gateways = new Set(edges.data?.map(e => e.gateway_id));
    return (devices.data ?? []).flatMap((report): Device[] => {
      const mac = report.mac;
      if (!mac) return [];
      if (report.id && gateways.has(report.id)) {
        return [{ ...report, mac, parent: true, policy: report.effective.find(p => p.edge === report.edge) }];
      }
      return report.effective.map((policy) => ({ ...report, mac, policy, edge: policy.edge }));
    });
  }, [devices.data, edges.data]);
  const matches = useMemo(() => {
    const query = q?.trim().toLowerCase();
    const edgeName = new Map(status.data?.edges.map((e) => [e.edge, e.name]));
    const filtered = rows.filter((d) => (!edgesOnly || d.parent) && (!query || [
      d.name, d.mac, networkOf(d, names), locationOf(d, names), ...d.ips ?? [], isUniFiDevice(d) ? d.model : d.hostname,
      d.uplink?.essid, d.uplink?.port_name, d.uplink?.switch_mac, d.uplink?.ap_mac,
      d.uplink?.port != null ? `Port ${d.uplink.port}` : null,
      d.edge, edgeName.get(d.edge), d.policy?.ordinary.profile, ...d.policy?.named.profiles ?? [],
    ].some((field) => field?.toLowerCase().includes(query))));
    const matchingEdges = new Set(filtered.map(d => d.edge));
    const visible = new Set(filtered);
    const devices = rows.filter(d => d.parent ? matchingEdges.has(d.edge) : visible.has(d));
    const counts = new Map<string, number>();
    const parents = new Set<string>();
    for (const d of devices) {
      counts.set(d.edge, (counts.get(d.edge) ?? 0) + 1);
      if (d.parent) parents.add(d.edge);
    }
    return { devices, counts, parents };
  }, [rows, q, names, edgesOnly, status.data]);
  const chosen = (d: Report) => !!id && d.id === id;
  const current = rows.find(chosen) ?? unassigned(devices.data?.find(chosen));
  if (id && infrastructure && !edges.data) return <EditorPage title={id} back={title} close={close}>
    <QueryView query={edges} what="The edges">{() => null}</QueryView>
  </EditorPage>;
  const owner = infrastructure && id ? edges.data?.find(e => e.gateway_id === id) : undefined;
  if (id && owner) return <GatewayPage edge={owner} id={id} d={current} names={names} devices={devices} peers={rows} selectPeer={show} />;
  if (current) return <DeviceEditor key={keyOf(current)} d={current} names={names} title={title} close={close}
    peers={rows} selectPeer={show} />;
  // A device's path stays on its page while the devices load or fail.
  if (id) return <EditorPage title={id} back={title} close={close}>
    <QueryView query={devices} what={title}>
      {() => <NotListed title="Device not listed">No edge’s UniFi controller lists a device with this ID now. A controller gives a device it forgot and found again a new ID.</NotListed>}
    </QueryView>
  </EditorPage>;
  const unlisted = infrastructure && devices.data && edges.data?.filter(e => !rows.some(d => d.parent && d.edge === e.id) &&
    (!q || [e.name, e.id].some(name => name?.toLowerCase().includes(q.trim().toLowerCase()))));
  return (
    <div className="space-y-4">
      <InventoryHeader title={title} action={infrastructure && <Button asChild><Link to="/new/edge"><PlusIcon /> Add edge</Link></Button>} description={infrastructure ? "Select a gateway to manage its edge or any device to review its DNS access. Devices need a profile to use DNS." : "A device gets its network’s profile, unless it is given one of its own. Select a device to review or change its access."} />
      <form className="flex flex-wrap items-center gap-2" role="search" onSubmit={(event) => {
        event.preventDefault();
        setLimit(100);
        const input = new FormData(event.currentTarget).get("q");
        if (typeof input === "string") change(input.trim());
      }}>
        <Input key={q ?? ""} name="q" type="search" className="max-w-sm" aria-label="Find a device" maxLength={128}
          defaultValue={q} placeholder="Name, MAC, IP, port, profile or edge" autoComplete="off" spellCheck={false} />
        <Button variant="outline" type="submit">Search</Button>
        {q && <Button variant="ghost" type="button" onClick={() => change("")}>Clear search</Button>}
      {infrastructure &&
        <Button type="button" variant={edgesOnly ? "default" : "outline"} aria-pressed={!!edgesOnly}
          onClick={() => void navigate({ to: "/unifi-devices", search: { q, edgesOnly: !edgesOnly || undefined } })}>Edges only</Button>}
      </form>
      {!!unlisted && unlisted.length > 0 && <UnlistedEdges edges={unlisted} />}
      <QueryView query={devices} what={title} rows={5}>
        {() => <AssignmentList label={title} noun="Device" column="Assigned by"
          more={{ limit, onMore: () => setLimit(limit + 100) }} entries={matches.devices.map(d => ({
            edge: d.edge, name: nameOf(d), key: keyOf(d), parent: d.parent, noPage: !d.id,
            render: () => {
              const entry = deviceEntry(d, names, status);
              return { ...entry, parent: d.parent, child: !d.parent && matches.parents.has(d.edge),
                detail: <>{entry.detail}{d.parent && <GroupHeading embedded edge={d.edge} count={matches.counts.get(d.edge) ?? 1} noun="Device" />}</> };
            },
          }))} open={key => show(matches.devices.find(d => keyOf(d) === key))}
          empty={rows.length ? <Empty title="No matching devices" /> : <Empty title="No devices reported">Check that the edges are connected to their UniFi controllers.</Empty>} />}
      </QueryView>
    </div>
  );
}
