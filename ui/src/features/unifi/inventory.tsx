import { GatewayPolicy } from "./gateway";
import { useControllerStatus } from "@/api/queries";
import { useMemo, useState } from "react";
import { inventoryKey } from "./search";
import { Link } from "@tanstack/react-router";
import { useQuery } from "@tanstack/react-query";
import { DeviceIcon } from "./device-icon";
import { client, unwrap } from "@/api/http";
import type { ClientView, DeviceView, EffectiveView } from "@/api/schema";
import { CollectionTable, type Column } from "@/components/patterns/collection";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { DetailSheet } from "@/components/patterns/detail-sheet";
import { Empty, Facts } from "@/components/patterns/page";
import { QueryView } from "@/components/patterns/states";
import { StatusText } from "@/components/patterns/status";
import { SafeText } from "@/components/patterns/text";
import { TimeAgo } from "@/components/patterns/time";
import { DnsAccess, EdgeName, InventoryHeader, useScope } from "./shared";
import { MembershipEditor } from "./memberships";

type Report = ClientView | DeviceView;
type Device = Report & { edge: string; mac: string; policy: EffectiveView };
const nameOf = (d: Device) => d.name || (!("tags" in d) && d.hostname) || d.mac;
const keyOf = (d: Device) => inventoryKey(d.edge, d.site, d.mac);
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

type Names = { hosts: Map<string, string>; networks: Map<string, string> };

function useNames(edge?: string): Names {
  const hosts = useQuery({
    queryKey: ["unifi", "devices", edge],
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/unifi/devices", { signal, params: { query: { edge } } })),
  });
  const networks = useQuery({
    queryKey: ["unifi", "networks", edge],
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/unifi/networks", { signal, params: { query: { edge } } })),
  });
  return useMemo(() => {
    const names: Names = { hosts: new Map(), networks: new Map() };
    for (const h of hosts.data ?? []) if (h.mac && h.name) names.hosts.set(inventoryKey(h.site, h.mac), h.name);
    for (const n of networks.data ?? []) if (n.id && n.name) names.networks.set(inventoryKey(n.site, n.id), n.name);
    return names;
  }, [hosts.data, networks.data]);
}

function Connection({ device: d, names }: { device: Device; names: Names }) {
  const loc = d.uplink;
  const host = (mac?: string | null) => mac && (names.hosts.get(inventoryKey(d.site, mac)) || mac);
  const attachment = [host(loc?.switch_mac), loc?.port != null && `Port ${loc.port}`, loc?.port_name, host(loc?.ap_mac), loc?.essid].filter(Boolean);
  const net = "tags" in d ? null : d.network_id;
  return (
    <>
      {"tags" in d
        ? <div><SafeText>{[d.is_gateway && "Gateway", d.model, d.adoption ?? "Adoption unknown"].filter(Boolean).join(" · ")}</SafeText></div>
        : <div className="text-caption text-muted-foreground"><SafeText>{net ? names.networks.get(inventoryKey(d.site, net)) ?? net : "Unknown network"}</SafeText></div>}
      <SafeText>{attachment.join(" · ") || "Location unknown"}</SafeText>
    </>
  );
}

function deviceKind(d: Device) {
  if ("tags" in d) return d.is_gateway ? "gateway" : "infrastructure";
  return d.wired ? "wired" : "wireless";
}

function inventoryColumns(infrastructure: boolean, names: Names, status: ReturnType<typeof useControllerStatus>,
  edge: string | undefined, change: ReturnType<typeof useScope>["change"]): Column<Device>[] {
  return [
    { id: "device", header: "Device", priority: "primary", sort: (a, b) => nameOf(a).localeCompare(nameOf(b)), cell: (d) => {
      const connected = "tags" in d ? d.connected : d.active;
      const kind = deviceKind(d);
      const state = connected ? "Connected" : "Offline";
      return (
        <div className="flex items-start gap-2">
          <DeviceIcon id={d.icon} kind={kind} />
          <div>
            <button type="button" className="text-left font-medium underline underline-offset-2" onClick={() => change(edge, keyOf(d))}><SafeText>{nameOf(d)}</SafeText></button>
            <div className="text-caption"><EdgeName edge={d.edge} /></div>
            <StatusText tone={connected ? "ok" : "neutral"}>{connected == null ? "Unknown" : state}</StatusText>
          </div>
        </div>
      );
    } },
    { id: "access", header: "Offered DNS access", priority: "status", cell: (d) => {
      const owner = status.data?.edges.find((e) => e.edge === d.edge && e.site === d.site);
      return <>
        <DnsAccess policy={d.policy} />
        {status.isError || owner?.state !== "active" || owner.applied !== d.policy.assignment
          ? <StatusText tone="attention">{owner?.state === "expired" ? "Expired" : "Activation unconfirmed"}</StatusText>
          : <StatusText tone="ok">Applied</StatusText>}
      </>;
    } },
    { id: "connection", header: infrastructure ? "Adoption" : "Connection", priority: "detail", cell: (d) => <Connection device={d} names={names} /> },
    { id: "seen", header: "Last seen", priority: "detail", from: "lg", cell: (d) => lastSeen(d) },
  ];
}

function Inventory({ infrastructure }: { infrastructure: boolean }) {
  const { edge, record, q, change } = useScope();
  const [limit, setLimit] = useState(100);
  const names = useNames(edge);
  const status = useControllerStatus();
  const title = infrastructure ? "UniFi Devices" : "Client Devices";
  const devices = useQuery({
    queryKey: ["unifi", infrastructure ? "devices" : "clients", edge],
    queryFn: ({ signal }): Promise<Report[]> => {
      const options = { signal, params: { query: { edge } } };
      return infrastructure ? unwrap(client.GET("/api/ui/v1/unifi/devices", options)) : unwrap(client.GET("/api/ui/v1/unifi/clients", options));
    },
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
      d.name, d.mac, ...d.ips ?? [], "tags" in d ? d.model : d.hostname,
      d.uplink?.essid, d.uplink?.port_name, d.uplink?.switch_mac, d.uplink?.ap_mac,
      d.uplink?.port != null ? `Port ${d.uplink.port}` : null,
      d.policy.ordinary.profile, ...d.policy.named.profiles,
    ].some((field) => field?.toLowerCase().includes(query))) ?? [];
  }, [devices.data, q]);
  const current = devices.data?.find((d) => keyOf(d) === record);
  const columns = inventoryColumns(infrastructure, names, status, edge, change);
  return (
    <div className="space-y-4">
      <InventoryHeader title={title} description={infrastructure ? "Gateways, switches and access points require a single mapped tag profile." : "Review client group assignments and the network profile each device can use."} />
      <p className="text-small">Access reflects the reported site and network. The edge verifies source and ingress for each request.</p>
      {!infrastructure && <Link className="text-small underline" to="/devices">Logged activity and standalone clients</Link>}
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
      </form>
      <QueryView query={devices} what={title} rows={5}>
        {(rows) => <CollectionTable label={title} columns={columns} rows={matches} rowKey={keyOf} rowLabel={nameOf}
          more={{ limit, hasMore: matches.length > limit, loading: false, onMore: () => setLimit(limit + 100), label: "Load more" }}
          empty={rows.length ? <Empty title="No matching devices" /> : <Empty title="No devices reported">Check the selected edge and controller status.</Empty>} />}
      </QueryView>
      <DetailSheet open={!!current} onClose={() => change(edge)} title={current ? nameOf(current) : title}>
        {current && (
          <div className="space-y-5">
            <Facts items={[
              ["Edge", <EdgeName key="edge" edge={current.edge} />],
              ["Site", <SafeText key="site">{current.site}</SafeText>],
              ["Device identity ($client)", <SafeText key="device-identity-client" mono>{current.mac}</SafeText>],
              ["Reported addresses", <SafeText key="reported-addresses" mono>{current.ips?.join(", ") || "Unknown"}</SafeText>],
              ["tags" in current ? "Model" : "Hostname", <SafeText key="hostname">{"tags" in current ? current.model : current.hostname ?? "Unknown"}</SafeText>],
              ["Connection", <Connection key="connection" device={current} names={names} />],
              ["Last seen", lastSeen(current)],
              ["Offered assignment", <SafeText key="offered-assignment" mono>{current.policy.assignment}</SafeText>],
              ["Policy tags ($ctag)", <SafeText key="policy-tags-ctag">{current.policy.ctags.join(", ") || "None"}</SafeText>],
              ["DNS access", <DnsAccess key="dns-access" policy={current.policy} />],
            ]} />
            <MembershipEditor key={JSON.stringify([current.generation, keyOf(current)])} device={current} />
            {"tags" in current && current.is_gateway && current.adoption === "adopted" && <GatewayPolicy edge={current.edge} site={current.site} />}
          </div>
        )}
      </DetailSheet>
    </div>
  );
}
