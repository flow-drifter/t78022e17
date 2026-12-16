import { useMemo } from "react";
import { useQuery } from "@tanstack/react-query";
import { client, unwrap } from "@/api/http";
import type { ClientView, DeviceView } from "@/api/schema";
import { inventoryKey } from "./search";

export type Report = ClientView | DeviceView;

/** A gateway, switch or access point rather than a client: only these have an adoption state. */
export const isUniFiDevice = (d: Report): d is DeviceView => "adoption" in d;

export function reportQuery(infrastructure: boolean, edge?: string) {
  return {
    queryKey: ["unifi", infrastructure ? "devices" : "clients", edge],
    queryFn: ({ signal }: { signal: AbortSignal }): Promise<Report[]> => {
      const options = { signal, params: { query: { edge } } };
      return infrastructure ? unwrap(client.GET("/api/ui/v1/unifi/devices", options)) : unwrap(client.GET("/api/ui/v1/unifi/clients", options));
    },
  };
}

export type Names = { hosts: Map<string, string>; networks: Map<string, string> };

export function useNames(edge?: string): Names {
  const hosts = useQuery(reportQuery(true, edge));
  const networks = useQuery({
    queryKey: ["unifi", "networks", edge],
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/unifi/networks", { signal, params: { query: { edge } } })),
  });
  return useMemo(() => {
    const names: Names = { hosts: new Map(), networks: new Map() };
    for (const h of hosts.data ?? []) if (h.mac && h.name) names.hosts.set(inventoryKey(h.generation, h.edge, h.mac), h.name);
    for (const n of networks.data ?? []) if (n.id && n.name) names.networks.set(inventoryKey(n.generation, n.edge, n.id), n.name);
    return names;
  }, [hosts.data, networks.data]);
}

export function locationOf(d: Report, names: Names) {
  const loc = d.uplink;
  const host = (mac?: string | null) => mac && (names.hosts.get(inventoryKey(d.generation, d.edge, mac)) || mac);
  return [host(loc?.switch_mac), loc?.port != null && `Port ${loc.port}`, loc?.port_name, host(loc?.ap_mac), loc?.essid].filter(Boolean).join(" · ");
}

// A controller can report several gateways. Only a unique gateway identifies the edge.
export function gateways(reports: Report[]) {
  const result = new Map<string, DeviceView | null>();
  for (const report of reports) {
    if (isUniFiDevice(report) && report.is_gateway) result.set(report.edge, result.has(report.edge) ? null : report);
  }
  return result;
}
