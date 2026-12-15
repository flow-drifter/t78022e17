import { useQuery } from "@tanstack/react-query";
import { CollectionTable, type Column } from "@/components/patterns/collection";
import { Empty, PageHeader, Panel } from "@/components/patterns/page";
import { QueryView } from "@/components/patterns/states";
import { SafeText } from "@/components/patterns/text";
import { TimeAgo } from "@/components/patterns/time";
import { client, unwrap } from "@/api/http";
import type { SeenDevice } from "@/api/types";
import { formatCompact } from "@/lib/format";
import { DeviceLink } from "./link";
import { DeviceMacs, deviceLabel, sourceAddressOf } from "./mac";

/** The devices the edges saw in the retained query log. */
export function useSeenDevices(enabled = true) {
  return useQuery({ enabled, queryKey: ["devices"], queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/devices", { signal })) });
}

const columns: Column<SeenDevice>[] = [
  {
    id: "device",
    header: "Device",
    priority: "primary",
    sort: (a, b) => deviceLabel(a).localeCompare(deviceLabel(b)),
    cell: (dev) => (
      <DeviceLink id={dev.id} address={sourceAddressOf(dev.key)} className="font-medium hover:underline">
        <SafeText>{deviceLabel(dev)}</SafeText>
      </DeviceLink>
    ),
  },
  { id: "last", header: "Last seen", priority: "status", className: "whitespace-nowrap", sort: (a, b) => Date.parse(a.last_seen ?? "") - Date.parse(b.last_seen ?? ""), cell: (dev) => <TimeAgo value={dev.last_seen} /> },
  { id: "queries", header: "Queries", priority: "detail", from: "md", align: "right", className: "tabular-nums", sort: (a, b) => a.queries - b.queries, cell: (dev) => formatCompact(dev.queries) },
  { id: "macs", header: "MAC addresses", priority: "detail", from: "xl", cell: (dev) => <DeviceMacs device={dev} /> },
  { id: "addresses", header: "Source addresses", priority: "detail", from: "lg", cell: (dev) => <SafeText mono>{dev.addresses.join(", ")}</SafeText> },
  { id: "edge", header: "Edge", priority: "detail", from: "xl", className: "whitespace-nowrap", cell: (dev) => <SafeText>{dev.edge}</SafeText> },
];

export function DevicesPage() {
  const devices = useSeenDevices();
  return (
    <div className="space-y-4">
      <PageHeader title="Devices" description="The devices in the retained query log. Which profile each gets is set in Networks and Client Devices." />
      <Panel
        title="Devices the edges have seen"
        description="A device appears here while its queries are retained. Check the query record for the profile applied at the time."
      >
        <QueryView
          query={devices}
          what="Seen devices"
          rows={4}
          isEmpty={(d) => d.items.length === 0}
          empty={<Empty title="No devices seen yet.">Devices appear here once their queries are logged. A profile whose Query log is No queries logs none.</Empty>}
        >
          {(d) => <CollectionTable label="Seen devices" columns={columns} rows={d.items} rowKey={(dev) => dev.key} rowLabel={deviceLabel} />}
        </QueryView>
      </Panel>
    </div>
  );
}
