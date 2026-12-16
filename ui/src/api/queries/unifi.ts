import { useQuery } from "@tanstack/react-query";
import { client, unwrap } from "@/api/http";
import type { EdgeStatus } from "@/api/schema";

export function useControllerStatus(refetchInterval = 30_000) {
  return useQuery({
    queryKey: ["unifi", "status"],
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/unifi/status", { signal })),
    refetchInterval,
  });
}

/** One edge's entry of the UniFi status: its controller, reads, snapshot and lease. */
export function useEdgeUnifi(edge?: string): EdgeStatus | undefined {
  return useControllerStatus().data?.edges.find((e) => e.edge === edge);
}

/** Every edge's controller. Secret and trust store references change only when one is edited. */
export function useControllers() {
  return useQuery({
    queryKey: ["unifi", "controllers"],
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/unifi/controllers", { signal })),
  });
}
