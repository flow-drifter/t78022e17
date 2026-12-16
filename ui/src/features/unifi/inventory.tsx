import { EdgePage } from "@/features/edges/edge-page";
import { useControllerStatus } from "@/api/queries";
import { useMemo, useState } from "react";
import { inventoryKey } from "./search";
import { Link, useNavigate, useParams } from "@tanstack/react-router";
import { useQuery } from "@tanstack/react-query";
import { DeviceIcon } from "./device-icon";
import type { EffectiveView } from "@/api/schema";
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
import { ObjectTabs, tabPanelProps, useTab } from "@/components/patterns/tabs";
import { DeviceAllows } from "@/features/temporary-allows/device-allows";

import { gateways, isUniFiDevice, locationOf, reportQuery, useNames, type Names, type Report } from "./reports";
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
  return <Link className="text-small font-medium text-primary" to="/queries" search={{ device: device.id, edge: device.edge }}>Query log and past locations</Link>;
}

function DeviceAccess({ d }: Readonly<{ d: Device }>) {
  const warning = activationWarning(d, useControllerStatus());
  if (!d.policy) return <Empty title="No DNS assignment available">Check the UniFi connection and activation status.</Empty>;
  const pending = isUniFiDevice(d) && d.adoption !== "adopted";
  return <div className="grid items-start gap-4 lg:grid-cols-[minmax(0,3fr)_minmax(0,2fr)]">
      {pending ? <Panel title="Pending adoption">Verify adoption in UniFi before giving it a profile.</Panel>
        : <Panel><AccessEditor key={JSON.stringify([d.generation, keyOf(d)])} device={d} /></Panel>}
      <Panel title={warning ? "Offered access" : "Current access"}
        description={warning ? "What core offers this device. The edge has not confirmed that it applies it."
          : "What the edge applies now. A change shows here once UniFi has verified it and the edge has applied it."}>
        {warning && <p className="mb-3 font-medium text-attention-foreground">{warning}</p>}
        <DnsAccess policy={d.policy} />
      </Panel>
    </div>;
}

const TABS = [{ id: "overview", label: "Overview" }, { id: "activity", label: "Activity" }] as const;

function DeviceEditor({ d, names, title, close, peers, selectPeer }: Readonly<{
  d: Device; names: Names; title: string; close: () => void; peers: Device[]; selectPeer: (peer: Device) => void;
}>) {
  const connected = isUniFiDevice(d) ? d.connected : d.active;
  const location = locationOf(d, names);
  const others = d.uplink?.switch_mac && d.uplink.port != null ? peers.filter(other =>
    other.edge === d.edge && other.mac !== d.mac &&
    other.uplink?.switch_mac === d.uplink?.switch_mac && other.uplink?.port === d.uplink?.port) : [];
  const { edge, q, edgesOnly } = useScope();
  const tab = useTab(TABS);
  const details = <Panel title="Device details" actions={<QueryLogLink device={d} />}>
      <Facts items={[
        ["Device identity ($client)", <span key="mac" className="flex flex-wrap items-center gap-1"><SafeText mono>{d.mac}</SafeText><MacBadges mac={d.mac} /></span>],
        ["Reported addresses", <SafeText key="ips" mono>{d.ips?.join(", ") || "Unknown"}</SafeText>],
        [isUniFiDevice(d) ? "Model" : "Hostname", <SafeText key="host">{isUniFiDevice(d) ? d.model : d.hostname}</SafeText>],
        ["Connected", connectedLabel(connected)],
        ["Last seen", lastSeen(d)],
        ["Last reported location", <SafeText key="location">{location || "Unknown"}</SafeText>],
        ["Offered assignment", <SafeText key="assignment" mono>{d.policy?.assignment ?? "Unavailable"}</SafeText>],
      ]} />
      {!!others.length && <div className="mt-3 border-t pt-3 text-small">
        <h3 className="font-medium">Also reported on this port</h3>
        {others.map(o => o.id ? <button type="button" key={keyOf(o)} className="mr-3 py-1 text-primary underline" onClick={() => selectPeer(o)}>
          <SafeText>{nameOf(o)}</SafeText>
        </button> : <SafeText key={keyOf(o)} className="mr-3">{nameOf(o)}</SafeText>)}
        <p className="text-muted-foreground">Sharing a port does not establish which computer hosts a virtual machine.</p>
      </div>}
    </Panel>;
  const access = <DeviceAccess d={d} />;
  const preview = <QueryPreview device={d.mac} edge={d.edge} />;
  const activity = d.id && <DeviceActivity id={d.id} edge={d.edge} />;
  if (d.parent) return <EdgePage gateway={{ name: nameOf(d), details, access: <div className="space-y-4">{access}{preview}</div>, activity, search: { edge, q, edgesOnly } }} />;
  return <EditorPage title={nameOf(d)} back={title} close={close} description={<>
    <EdgeName edge={d.edge} /> · <Connection device={d} names={names} />
  </>}>
    <ObjectTabs tabs={TABS} value={tab} label="Parts of this device" />
    {/* Out of sight, not closed: a change of access that is not saved yet stays. */}
    <div {...tabPanelProps("overview")} hidden={tab !== "overview"} className="space-y-4 outline-none">
      {access}
      {!isUniFiDevice(d) && d.id && <DeviceAllows device={{ edge: d.edge, id: d.id }} />}
      {details}
      {preview}
    </div>
    {tab === "activity" && <div {...tabPanelProps("activity")} className="outline-none">{activity}</div>}
  </EditorPage>;
}

function Inventory({ infrastructure }: { infrastructure: boolean }) {
  const { edge, q, edgesOnly, change } = useInventoryScope();
  const { edgeId, id } = useParams({ strict: false });
  const navigate = useNavigate();
  const list = infrastructure ? "/unifi-devices" : "/client-devices";
  const close = () => void navigate({ to: list, search: { edge, q, edgesOnly } });
  // An edge remains manageable even without a controller device ID.
  const show = (d?: Device) => {
    if (d?.parent && !d.id) void navigate({ to: "/edges/$edgeId", params: { edgeId: d.edge } });
    else if (d?.id) void navigate({ to: `${list}/$edgeId/$id`, params: { edgeId: d.edge, id: d.id }, search: { edge, q, edgesOnly } });
  };
  const [limit, setLimit] = useState(100);
  // A device's page reads its own edge; the list's edge filter is kept only for going back.
  const reads = edgeId ?? edge;
  const names = useNames(reads);
  const status = useControllerStatus();
  const title = infrastructure ? "UniFi Devices" : "Client Devices";
  const devices = useQuery(reportQuery(infrastructure, reads));
  const rows = useMemo(() => {
    const reports = devices.data ?? [];
    const parents = gateways(reports);
    return reports.flatMap((report): Device[] => {
      const mac = report.mac;
      if (!mac) return [];
      if (parents.get(report.edge) === report) {
        return [{ ...report, mac, parent: true, policy: report.effective.find(p => p.edge === report.edge) }];
      }
      return report.effective.map((policy) => ({ ...report, mac, policy, edge: policy.edge }));
    });
  }, [devices.data]);
  const matches = useMemo(() => {
    const query = q?.trim().toLowerCase();
    const filtered = rows.filter((d) => (!edgesOnly || d.parent) && (!query || [
      d.name, d.mac, networkOf(d, names), locationOf(d, names), ...d.ips ?? [], isUniFiDevice(d) ? d.model : d.hostname,
      d.uplink?.essid, d.uplink?.port_name, d.uplink?.switch_mac, d.uplink?.ap_mac,
      d.uplink?.port != null ? `Port ${d.uplink.port}` : null,
      d.policy?.ordinary.profile, ...d.policy?.named.profiles ?? [],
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
  }, [rows, q, names, edgesOnly]);
  const chosen = (d: Report) => !!id && d.id === id && d.edge === edgeId;
  const current = rows.find(chosen) ?? unassigned(devices.data?.find(chosen));
  if (current) return <DeviceEditor key={keyOf(current)} d={current} names={names} title={title} close={close}
    peers={rows} selectPeer={show} />;
  // A device's path stays on its page while its edge's list loads or fails, so the page never mixes
  // the path's edge with the list's filter.
  if (id) return <EditorPage title={id} back={title} close={close} description={<EdgeName edge={edgeId ?? ""} />}>
    <QueryView query={devices} what={title}>
      {() => <NotListed edge={edgeId ?? ""} title="Device not listed">This edge lists no device with this ID.</NotListed>}
    </QueryView>
  </EditorPage>;
  return (
    <div className="space-y-4">
      <InventoryHeader title={title} description={infrastructure ? "Select a gateway to manage its edge or any device to review its DNS access. Devices need a profile to use DNS." : "A device gets its network’s profile, unless it is given one of its own. Select a device to review or change its access."} />
      <form className="flex flex-wrap items-center gap-2" role="search" onSubmit={(event) => {
        event.preventDefault();
        setLimit(100);
        const input = new FormData(event.currentTarget).get("q");
        if (typeof input === "string") change(edge, input.trim());
      }}>
        <Input key={q ?? ""} name="q" type="search" className="max-w-sm" aria-label="Find a device" maxLength={128}
          defaultValue={q} placeholder="Name, MAC, IP, port or profile" autoComplete="off" spellCheck={false} />
        <Button variant="outline" type="submit">Search</Button>
        {q && <Button variant="ghost" type="button" onClick={() => change(edge, "")}>Clear search</Button>}
      {infrastructure && <>
        <Button type="button" variant={edgesOnly ? "default" : "outline"} aria-pressed={!!edgesOnly}
          onClick={() => void navigate({ to: "/unifi-devices", search: { edge, q, edgesOnly: !edgesOnly || undefined } })}>Edges only</Button>
        <Button asChild variant="outline" className="sm:ml-auto"><Link to="/edges">Edge status and setup</Link></Button>
      </>}
      {!infrastructure && <Link className="text-small text-primary hover:underline sm:ml-auto" to="/devices">Logged activity</Link>}
      </form>
      <QueryView query={devices} what={title} rows={5}>
        {() => <AssignmentList label={title} noun="Device" column="Assigned by"
          more={{ limit, onMore: () => setLimit(limit + 100) }} entries={matches.devices.map(d => ({
            edge: d.edge, name: nameOf(d), key: keyOf(d), parent: d.parent, noPage: !d.id && !d.parent,
            render: () => {
              const entry = deviceEntry(d, names, status);
              return { ...entry, parent: d.parent, child: !d.parent && matches.parents.has(d.edge),
                detail: <>{entry.detail}{d.parent && <GroupHeading embedded edge={d.edge} count={matches.counts.get(d.edge) ?? 1} noun="Device" />}</> };
            },
          }))} open={key => show(matches.devices.find(d => keyOf(d) === key))}
          empty={rows.length ? <Empty title="No matching devices" /> : <Empty title="No devices reported">Check the selected edge and controller status.</Empty>} />}
      </QueryView>
    </div>
  );
}
