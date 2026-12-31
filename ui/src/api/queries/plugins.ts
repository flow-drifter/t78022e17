import { useMutation, useQuery, useQueryClient, type QueryClient } from "@tanstack/react-query";
import { ApiError } from "../errors";
import { client, sendFile, unwrap } from "../http";
import type { PluginSummary } from "../types";
import { invalidateProviders } from "./entities";
import { invalidateAlerts } from "./alerts";
import { qk } from "./keys";

/** No event says that a call of a plugin failed, or what it wrote. */
const REFRESH_MS = 30_000;

export function usePlugins(opts: { enabled?: boolean } = {}) {
  return useQuery({
    queryKey: qk.plugins,
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/plugins", { signal })),
    refetchInterval: REFRESH_MS,
    enabled: opts.enabled ?? true,
  });
}

export function invalidatePlugins(qc: QueryClient) {
  void qc.invalidateQueries({ queryKey: qk.plugins });
  void qc.invalidateQueries({ queryKey: qk.downloadModules });
  void qc.invalidateQueries({ queryKey: qk.lookupModules });
  void qc.invalidateQueries({ queryKey: qk.config("feed-providers") });
  void qc.invalidateQueries({ queryKey: qk.config("lookup-providers") });
  void qc.invalidateQueries({ queryKey: ["lookup-providers"] });
  invalidateProviders(qc);
  invalidateAlerts(qc);
}

export const beginPluginUpload = (size: number) =>
  unwrap(client.POST("/api/ui/v1/plugin-uploads", { body: { size } }));

export async function sendPluginFile(id: string, file: File, signal: AbortSignal, onProgress: (sent: number, total: number) => void) {
  try {
    const path = `/plugin-uploads/${encodeURIComponent(id)}`;
    return await sendFile<PluginSummary>("PUT", path, file, { query: { file_name: file.name }, signal, onProgress });
  } catch (e) {
    if (e instanceof ApiError && e.code === "network") {
      throw new ApiError(0, "interrupted", "The upload was interrupted. Nothing was installed. Try again.");
    }
    throw e;
  }
}

export const installPlugin = (id: string) =>
  unwrap(client.POST("/api/ui/v1/plugin-uploads/{id}/install", { params: { path: { id } } }));

export const dropPluginUpload = (id: string) =>
  unwrap(client.DELETE("/api/ui/v1/plugin-uploads/{id}", { params: { path: { id } } }));

export const lookPluginGoBack = (module: string) =>
  unwrap(client.GET("/api/ui/v1/plugins/{module}/built-in", { params: { path: { module } } }));

export const lookPluginSwitchOn = (module: string) =>
  unwrap(client.POST("/api/ui/v1/plugins/{module}/on/look", { params: { path: { module } } }));

export const switchPluginOff = (module: string, providers: string[], secretsTo: Record<string, string>) =>
  unwrap(client.POST("/api/ui/v1/plugins/{module}/off", { params: { path: { module } }, body: { providers, secrets_to: secretsTo } }));

export const switchPluginOn = (module: string, build: string, secretsTo: Record<string, string>) =>
  unwrap(client.POST("/api/ui/v1/plugins/{module}/on", { params: { path: { module } }, body: { build, secrets_to: secretsTo } }));

export function useRemovePlugin(module: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: { providers: string[]; secrets_to: Record<string, string> }) =>
      unwrap(client.DELETE("/api/ui/v1/plugins/{module}", { params: { path: { module } }, body })),
    // Also after a refusal: another provider may use it by now, or it is gone.
    onSettled: () => invalidatePlugins(qc),
  });
}
