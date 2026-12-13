import { useQuery } from "@tanstack/react-query";
import { client, unwrap } from "@/api/http";

export function useControllerStatus() {
  return useQuery({
    queryKey: ["unifi", "status"],
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/unifi/status", { signal })),
    refetchInterval: 30_000,
  });
}
