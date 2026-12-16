import { useControllers, useEdges, useEntities } from "@/api/queries";
import type { Consumer } from "@/components/patterns/impact";
import { consumersFrom } from "@/features/network/references";
import { trustStoreUsers } from "./certificates";

/** What names each trust store, from the lists the UI reads (null while any is unread). */
export function useTrustStoreUsers(): (id: string) => Consumer[] | null {
  const status = useControllers();
  const edges = useEdges();
  const upstreams = useEntities("upstreams");
  const feedProviders = useEntities("feed-providers");
  const lookupProviders = useEntities("lookup-providers");
  const proxies = useEntities("proxies");
  const [u, f, l, p] = [upstreams.data, feedProviders.data, lookupProviders.data, proxies.data];
  return (id) => (u && f && l && p && status.data ? trustStoreUsers(id, u, f, l, p, status.data, edges.data) : null);
}

/** The same as `Consumers` for one store: loading, unknown, or what names it. */
export function useTrustStoreConsumers(id: string) {
  const status = useControllers();
  const edges = useEdges();
  const upstreams = useEntities("upstreams");
  const feedProviders = useEntities("feed-providers");
  const lookupProviders = useEntities("lookup-providers");
  const proxies = useEntities("proxies");
  return consumersFrom([upstreams, feedProviders, lookupProviders, proxies, status], () =>
    trustStoreUsers(id, upstreams.data ?? [], feedProviders.data ?? [], lookupProviders.data ?? [], proxies.data ?? [], status.data ?? [], edges.data),
  );
}
