import { inventoryKey } from "./search";
import { Link } from "@tanstack/react-router";
import { useQuery } from "@tanstack/react-query";
import { MonitorSmartphoneIcon, RouterIcon, WifiIcon, NetworkIcon } from "lucide-react";
import { client, unwrap } from "@/api/http";
import type { ClientRow, UnifiDeviceRow } from "@/api/schema";
import { CollectionTable, type Column } from "@/components/patterns/collection";
import { DetailSheet } from "@/components/patterns/detail-sheet";
import { Empty, Facts } from "@/components/patterns/page";
import { QueryView } from "@/components/patterns/states";
import { StatusText } from "@/components/patterns/status";
import { SafeText } from "@/components/patterns/text";
import { TimeAgo } from "@/components/patterns/time";
import { DnsAccess, EdgeName, InventoryHeader, useScope } from "./shared";
import { MembershipEditor } from "./memberships";

type Device = ClientRow | UnifiDeviceRow;
const nameOf = (d: Device) => "display_name" in d ? d.display_name : d.name;
const keyOf = (d: Device) => inventoryKey(d.edge, d.site, d.mac);

export function ClientsPage() {
  return <Inventory infrastructure={false} />;
}

export function InfrastructurePage() {
  return <Inventory infrastructure />;
}

function Connection({ device: d }: { device: Device }) {
  if ("adoption" in d) return <SafeText>{[d.is_gateway ? "Gateway" : d.model, d.adoption].join(" · ")}</SafeText>;
  const loc = d.location;
  const attachment = d.wired
    ? [loc.switch_name ?? loc.switch_mac, loc.port != null && `Port ${loc.port}`, loc.port_label].filter(Boolean)
    : [loc.ap_name ?? loc.ap_mac, loc.essid].filter(Boolean);
  return (
    <>
      <SafeText>{attachment.join(" · ") || "Location unknown"}</SafeText>
      <div className="text-caption text-muted-foreground"><SafeText>{[d.network_name, loc.state].filter(Boolean).join(" · ")}</SafeText></div>
      {loc.parent_mac && <div>Parent <SafeText mono>{loc.parent_mac}</SafeText></div>}
    </>
  );
}

function Inventory({ infrastructure }: { infrastructure: boolean }) {
  const { edge, record, change } = useScope();
  const title = infrastructure ? "UniFi Devices" : "Client Devices";
  const devices = useQuery({
    queryKey: ["unifi", infrastructure ? "devices" : "clients", edge],
    queryFn: ({ signal }): Promise<Device[]> => {
      const options = { signal, params: { query: { edge } } };
      return infrastructure ? unwrap(client.GET("/api/ui/v1/unifi/devices", options)) : unwrap(client.GET("/api/ui/v1/unifi/clients", options));
    },
  });
  const current = devices.data?.find((d) => keyOf(d) === record);
  const columns: Column<Device>[] = [
    { id: "device", header: "Device", priority: "primary", sort: (a, b) => nameOf(a).localeCompare(nameOf(b)), cell: (d) => {
      const Icon = "is_gateway" in d ? d.is_gateway ? RouterIcon : NetworkIcon : d.wired ? MonitorSmartphoneIcon : WifiIcon;
      return (
        <div className="flex items-start gap-2">
          <Icon aria-hidden className="mt-1 size-4 shrink-0 text-muted-foreground" />
          <div>
            <button type="button" className="text-left font-medium underline underline-offset-2" onClick={() => change(edge, keyOf(d))}><SafeText>{nameOf(d)}</SafeText></button>
            <div className="text-caption"><EdgeName edge={d.edge} /></div>
            <StatusText tone={d.connected ? "ok" : "neutral"}>{d.connected ? "Connected" : "Offline"}</StatusText>
          </div>
        </div>
      );
    } },
    { id: "access", header: "Ordinary DNS", priority: "status", cell: (d) => <DnsAccess policy={d.effective} /> },
    { id: "connection", header: infrastructure ? "Adoption" : "Connection", priority: "detail", cell: (d) => <Connection device={d} /> },
    { id: "seen", header: "Last seen", priority: "detail", from: "lg", cell: (d) => <TimeAgo value={d.last_seen} /> },
  ];
  return (
    <div className="space-y-4">
      <InventoryHeader title={title} description={infrastructure ? "Gateways, switches and access points require a single mapped tag profile." : "Review client group assignments and the network profile each device can use."} />
      {!infrastructure && <Link className="text-small underline" to="/devices">Logged activity and standalone clients</Link>}
      <QueryView query={devices} what={title} rows={5}>
        {(rows) => <CollectionTable label={title} columns={columns} rows={rows} rowKey={keyOf} rowLabel={nameOf}
          empty={<Empty title="No devices reported">Check the selected edge and controller status.</Empty>} />}
      </QueryView>
      <DetailSheet open={!!current} onClose={() => change(edge)} title={current ? nameOf(current) : title}>
        {current && (
          <div className="space-y-5">
            <Facts items={[
              ["Edge", <EdgeName edge={current.edge} />],
              ["Site", <SafeText>{current.site}</SafeText>],
              ["MAC address", <SafeText mono>{current.mac}</SafeText>],
              ["Addresses", <SafeText mono>{current.ips.join(", ") || "Unknown"}</SafeText>],
              ["hostname" in current ? "Hostname" : "Model", <SafeText>{"hostname" in current ? current.hostname ?? "Unknown" : current.model}</SafeText>],
              ["Connection", <Connection device={current} />],
              ["Last seen", <TimeAgo value={current.last_seen} />],
              ["DNS access", <DnsAccess policy={current.effective} />],
            ]} />
            <MembershipEditor key={keyOf(current)} device={current} />
          </div>
        )}
      </DetailSheet>
    </div>
  );
}
