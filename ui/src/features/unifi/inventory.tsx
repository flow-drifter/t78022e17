import { GatewayPolicy } from "./gateway";
import { useControllerStatus } from "@/api/queries";
import { useMemo, useState } from "react";
import { inventoryKey } from "./search";
import { Link, useNavigate, useParams } from "@tanstack/react-router";
import { useQuery } from "@tanstack/react-query";
import { DeviceIcon } from "./device-icon";
import { useSeenDevices } from "@/features/devices/devices-page";
import type { EffectiveView } from "@/api/schema";
import { AssignmentList, EditorPage } from "./listing";
import { assignmentReason } from "./reasons";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";

import { Empty, Facts, Panel } from "@/components/patterns/page";
import { QueryView } from "@/components/patterns/states";

import { SafeText } from "@/components/patterns/text";
import { TimeAgo } from "@/components/patterns/time";
import { DnsAccess, EdgeName, InventoryHeader, useInventoryScope } from "./shared";
import { MembershipEditor } from "./memberships";

import { locationOf, reportQuery, useNames, type Names, type Report } from "./reports";
type Device = Report & { edge: string; mac: string; policy: EffectiveView };
const nameOf = (d: Device) => d.name || (!("tags" in d) && d.hostname) || d.mac;
const keyOf = (d: Device) => inventoryKey(d.edge, d.mac);
const lastSeen = (d: Device) => {
  const time = new Date((d.last_seen ?? 0) * 1000);
  return d.last_seen && Number.isFinite(time.getTime()) ? <TimeAgo value={time.toISOString()} /> : "Unknown";
};

export function ClientsPage() {
  return <Inventory infrastructure={false} />;
}

export function InfrastructurePage() {
  return <Inventory infrastructure />;
}

function networkOf(d: Device, names: Names) {
  if ("tags" in d || !d.network_id) return "";
  return names.networks.get(inventoryKey(d.generation, d.edge, d.network_id)) ?? d.network_id;
}

function Connection({ device: d, names }: Readonly<{ device: Device; names: Names }>) {
  const network = networkOf(d, names);
  const location = locationOf(d, names);
  return <>
    {"tags" in d && <SafeText>{[d.is_gateway && d.model !== "Gateway" && "Gateway", d.model, d.adoption].filter(Boolean).join(" · ")}</SafeText>}
    {network && <><SafeText>{network}</SafeText> · </>}
    {!("tags" in d) && <SafeText>{location || "Location unknown"}</SafeText>}
  </>;
}

function deviceKind(d: Device) {
  if ("tags" in d) return d.is_gateway ? "gateway" : "infrastructure";
  return d.wired ? "wired" : "wireless";
}

function connectedLabel(connected?: boolean | null) {
  if (connected == null) return "Unknown";
  return connected ? "Yes" : "No";
}

function deviceEntry(d: Device, names: Names, status: ReturnType<typeof useControllerStatus>) {
  const connected = "tags" in d ? d.connected : d.active;
  const { ordinary, named } = d.policy;
  const reason = ordinary.refusal ?? ordinary.selected;

  return {
    key: keyOf(d), edge: d.edge, name: nameOf(d), icon: <DeviceIcon id={d.icon} kind={deviceKind(d)} />,
    detail: <>{connected === false && "Offline · "}<Connection device={d} names={names} /></>,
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
  if (status.isError || owner?.state !== "active" || owner.applied !== d.policy.assignment) return "Activation unconfirmed";
}

function Activity({ device }: Readonly<{ device: Device }>) {
  const seen = useSeenDevices();
  const logged = seen.data?.items.find(item => item.edge === device.edge && (item.key === device.mac || item.mac === device.mac));
  const key = logged?.key ?? device.mac;
  return <div className="flex flex-wrap gap-x-4 gap-y-1 text-small font-medium text-primary">
    <Link to="/queries" search={{ device: key, edge: device.edge }}>Query log and past locations</Link>
    {logged && <Link to="/devices/$deviceKey" params={{ deviceKey: key }}>Activity and temporary allows</Link>}
  </div>;
}

function DeviceEditor({ d, names, title, close, peers, selectPeer }: Readonly<{
  d: Device; names: Names; title: string; close: () => void; peers: Device[]; selectPeer: (peer: Device) => void;
}>) {
  const connected = "tags" in d ? d.connected : d.active;
  const location = locationOf(d, names);
  const warning = activationWarning(d, useControllerStatus());
  const others = d.uplink?.switch_mac && d.uplink.port != null ? peers.filter(other =>
    other.edge === d.edge && other.mac !== d.mac &&
    other.uplink?.switch_mac === d.uplink?.switch_mac && other.uplink?.port === d.uplink?.port) : [];
  const pending = "tags" in d && d.adoption !== "adopted";
  return <EditorPage title={nameOf(d)} back={title} close={close} description={<>
    <EdgeName edge={d.edge} /> · <Connection device={d} names={names} />
  </>}>
    <div className="grid items-start gap-4 lg:grid-cols-[minmax(0,3fr)_minmax(0,2fr)]">
      {pending ? <Panel title="Pending adoption">Verify adoption in UniFi before assigning a profile tag.</Panel>
        : <Panel><MembershipEditor key={JSON.stringify([d.generation, keyOf(d)])} device={d} /></Panel>}
      <Panel title={warning ? "Offered access" : "Current access"}
        description={warning ? "What core offers this device. The edge has not confirmed that it applies it."
          : "What the edge applies now. A membership change shows here once UniFi has verified it and the edge has applied it."}>
        {warning && <p className="mb-3 font-medium text-attention-foreground">{warning}</p>}
        <DnsAccess policy={d.policy} />
        {d.policy.ordinary.refusal === "group_conflict" && <p className="mt-3 text-small text-attention-foreground">
          No group matches the network profile. Ordinary DNS is refused and the edge raises an operations alert.
        </p>}
      </Panel>
    </div>
    {"tags" in d && d.is_gateway && d.adoption === "adopted" && <GatewayPolicy edge={d.edge} />}
    <Panel title="Device details" actions={<Activity device={d} />}>
      <Facts items={[
        ["Device identity ($client)", <SafeText key="mac" mono>{d.mac}</SafeText>],
        ["Reported addresses", <SafeText key="ips" mono>{d.ips?.join(", ") || "Unknown"}</SafeText>],
        ["tags" in d ? "Model" : "Hostname", <SafeText key="host">{"tags" in d ? d.model : d.hostname}</SafeText>],
        ["Connected", connectedLabel(connected)],
        ["Last seen", lastSeen(d)],
        ["Last reported location", <SafeText key="location">{location || "Unknown"}</SafeText>],
        ["Offered assignment", <SafeText key="assignment" mono>{d.policy.assignment}</SafeText>],
        ["Policy tags ($ctag)", <SafeText key="ctags">{d.policy.ctags.join(", ") || "None"}</SafeText>],
      ]} />
      {!!others.length && <div className="mt-3 border-t pt-3 text-small">
        <h3 className="font-medium">Also reported on this port</h3>
        {others.map(o => <button type="button" key={keyOf(o)} className="mr-3 py-1 text-primary underline" onClick={() => selectPeer(o)}>
          <SafeText>{nameOf(o)}</SafeText>
        </button>)}
        <p className="text-muted-foreground">Sharing a port does not establish which computer hosts a virtual machine.</p>
      </div>}
    </Panel>
  </EditorPage>;
}

/** No row for a device path. The edge's last read says whether that list may be incomplete. */
function NotListed({ edge, status }: Readonly<{ edge: string; status: ReturnType<typeof useControllerStatus> }>) {
  const owner = status.data?.edges.find(e => e.edge === edge);
  return <>
    {owner?.last_read?.error && <p role="alert">The last controller read failed: <SafeText>{owner.last_read.error.detail ?? owner.last_read.error.code}</SafeText></p>}
    {owner && owner.site.freshness !== "fresh" && <p className="text-attention-foreground">Inventory {owner.site.freshness}</p>}
    <Empty title="Device not listed">This edge lists no device with this MAC.</Empty>
  </>;
}

function Inventory({ infrastructure }: { infrastructure: boolean }) {
  const { edge, q, change } = useInventoryScope();
  const { edgeId, mac } = useParams({ strict: false });
  const record = edgeId && mac ? inventoryKey(edgeId, mac) : undefined;
  const navigate = useNavigate();
  const list = infrastructure ? "/unifi-devices" : "/client-devices";
  const show = (d?: Device) => void navigate(d
    ? { to: `${list}/$edgeId/$mac`, params: { edgeId: d.edge, mac: d.mac }, search: { edge, q } }
    : { to: list, search: { edge, q } });
  const [limit, setLimit] = useState(100);
  // A device's page reads its own edge; the list's edge filter is kept only for going back.
  const reads = edgeId ?? edge;
  const names = useNames(reads);
  const status = useControllerStatus();
  const title = infrastructure ? "UniFi Devices" : "Client Devices";
  const devices = useQuery({
    ...reportQuery(infrastructure, reads),
    select: (reports): Device[] => reports.flatMap((report) => {
      const mac = report.mac;
      if (!mac) return [];
      return report.effective.map((policy) => ({ ...report, mac, policy, edge: policy.edge }));
    }),
  });
  const matches = useMemo(() => {
    const query = q?.trim().toLowerCase();
    if (!query) return devices.data ?? [];
    return devices.data?.filter((d) => [
      d.name, d.mac, networkOf(d, names), locationOf(d, names), ...d.ips ?? [], "tags" in d ? d.model : d.hostname,
      d.uplink?.essid, d.uplink?.port_name, d.uplink?.switch_mac, d.uplink?.ap_mac,
      d.uplink?.port != null ? `Port ${d.uplink.port}` : null,
      d.policy.ordinary.profile, ...d.policy.named.profiles,
    ].some((field) => field?.toLowerCase().includes(query))) ?? [];
  }, [devices.data, q, names]);
  const current = devices.data?.find((d) => keyOf(d) === record);
  if (current) return <DeviceEditor key={keyOf(current)} d={current} names={names} title={title} close={() => show()}
    peers={devices.data ?? []} selectPeer={show} />;
  // A failed refresh falls through to the list, which shows the error and a retry.
  if (record && devices.isSuccess) return <EditorPage title={mac ?? ""} back={title} close={() => show()} description={<EdgeName edge={edgeId ?? ""} />}>
    <NotListed edge={edgeId ?? ""} status={status} />
  </EditorPage>;
  return (
    <div className="space-y-4">
      <InventoryHeader title={title} description={infrastructure ? "Gateways, switches and access points get the profile their UniFi device tags map to, and need tags that map to exactly one. Select a device to review its access." : "A device gets its network’s profile, unless it is in UniFi client groups mapped to a profile. Select a device to review its access."} />
      <form className="flex flex-wrap items-center gap-2" role="search" onSubmit={(event) => {
        event.preventDefault();
        setLimit(100);
        const input = new FormData(event.currentTarget).get("q");
        if (typeof input === "string") change(edge, undefined, input.trim());
      }}>
        <Input key={q ?? ""} name="q" type="search" className="max-w-sm" aria-label="Find a device" maxLength={128}
          defaultValue={q} placeholder="Name, MAC, IP, port or profile" autoComplete="off" spellCheck={false} />
        <Button variant="outline" type="submit">Search</Button>
        {q && <Button variant="ghost" type="button" onClick={() => change(edge, undefined, "")}>Clear search</Button>}
      {!infrastructure && <Link className="text-small text-primary hover:underline sm:ml-auto" to="/devices">Logged activity and standalone clients</Link>}
      </form>
      <QueryView query={devices} what={title} rows={5}>
        {(rows) => <AssignmentList label={title} noun="Device" column="Assigned by"
          limit={limit} entries={matches.map(d => ({
            edge: d.edge, name: nameOf(d), key: keyOf(d), render: () => deviceEntry(d, names, status),
          }))} open={key => show(matches.find(d => keyOf(d) === key))}
          empty={rows.length ? <Empty title="No matching devices" /> : <Empty title="No devices reported">Check the selected edge and controller status.</Empty>} />}
      </QueryView>
      {matches.length > limit && <Button variant="outline" onClick={() => setLimit(limit + 100)}>Load more</Button>}
    </div>
  );
}
