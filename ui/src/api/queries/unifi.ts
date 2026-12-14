import { useQuery } from "@tanstack/react-query";
import { ApiError } from "@/api/errors";
import { client, unwrap } from "@/api/http";

export function useControllerStatus() {
  return useQuery({
    queryKey: ["unifi", "status"],
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/unifi/status", { signal })),
    refetchInterval: 30_000,
  });
}

/** Secret and trust store references change only when the controller is edited. */
export function useControllerReference() {
  return useQuery({
    queryKey: ["unifi", "controller"],
    queryFn: async ({ signal }) => {
      try {
        return { controller: await unwrap(client.GET("/api/ui/v1/unifi/controller", { signal })) };
      } catch (error) {
        if (error instanceof ApiError && error.status === 404) return { controller: null };
        throw error;
      }
    },
  });
}
