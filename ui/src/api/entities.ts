// Generic CRUD for the configuration entities of core.md §2 (api.md §7: REST CRUD per entity).
import { client, request, unwrap } from "./http";
import { noteOutcome } from "./save-warnings";
import { withSubdomainsReview } from "./subdomains-review";
import type {
  BundleDef,
  FeedDef,
  FeedProviderDef,
  ForwardZoneDef,
  LookupProviderDef,
  Outcome,
  Page,
  ProfileDef,
  ProxyDef,
  SqsQueueDef,
  TrustStoreDef,
  UpstreamDef,
  UpstreamGroupDef,
} from "./types";

export interface EntityTypes {
  profiles: ProfileDef;
  proxies: ProxyDef;
  "sqs-queues": SqsQueueDef;
  "trust-stores": TrustStoreDef;
  upstreams: UpstreamDef;
  "upstream-groups": UpstreamGroupDef;
  "forward-zones": ForwardZoneDef;
  "feed-providers": FeedProviderDef;
  feeds: FeedDef;
  bundles: BundleDef;
  "lookup-providers": LookupProviderDef;
}

export type EntityKind = keyof EntityTypes;

/** The key an entity is addressed by in `/{kind}/{id}`. */
export const entityId = (e: EntityTypes[EntityKind]): string => e.id ?? "";

/** Most pages fetched for one list (500 items each): bounded. */
const MAX_PAGES = 40;

export interface AllPagesResult<T> {
  items: T[];
  /** True when the list still had a next_cursor after reaching MAX_PAGES. */
  truncated: boolean;
}

/** Every item of a cursor-paginated list up to MAX_PAGES, plus whether pagination stopped early. */
export async function fetchAllPagesWithMeta<T>(
  fetchPage: (cursor?: string) => Promise<Page<T>>,
): Promise<AllPagesResult<T>> {
  const items: T[] = [];
  let cursor: string | undefined;
  let truncated = false;
  for (let i = 0; i < MAX_PAGES; i++) {
    const page = await fetchPage(cursor);
    items.push(...page.items);
    if (!page.next_cursor) break;
    if (i === MAX_PAGES - 1) {
      truncated = true;
      break;
    }
    cursor = page.next_cursor;
  }
  return { items, truncated };
}

/** Every item of a cursor-paginated list. */
export async function fetchAllPages<T>(fetchPage: (cursor?: string) => Promise<Page<T>>): Promise<T[]> {
  return (await fetchAllPagesWithMeta(fetchPage)).items;
}

export async function listEntities<K extends EntityKind>(kind: K, signal?: AbortSignal): Promise<EntityTypes[K][]> {
  return fetchAllPages((cursor) =>
    unwrap(
      client.GET(`/api/ui/v1/${kind}` as "/api/ui/v1/profiles", {
        params: { query: { cursor, limit: 500 } },
        signal,
      }),
    ) as unknown as Promise<Page<EntityTypes[K]>>,
  );
}

export async function getEntity<K extends EntityKind>(kind: K, id: string, signal?: AbortSignal): Promise<EntityTypes[K]> {
  const data: unknown = await unwrap(
    client.GET(`/api/ui/v1/${kind}/{id}` as "/api/ui/v1/profiles/{id}", { params: { path: { id } }, signal }),
  );
  return data as EntityTypes[K];
}

export async function createEntity<K extends EntityKind>(kind: K, body: EntityTypes[K]): Promise<Outcome> {
  return noteOutcome(kind, () => withSubdomainsReview(async (query) => {
    const data: unknown = await unwrap(
      client.POST(`/api/ui/v1/${kind}` as "/api/ui/v1/profiles", { params: { query }, body }),
    );
    return data as Outcome;
  }));
}

export interface SaveFlags {
  clear_cached_verdicts?: boolean;
  /** Profiles, edges, feeds, feed providers, lookup providers and bundles: the revision (`View.revision` or `BundleDef.revision`) the body was composed from. Core refuses the save (`409 intent_changed`) once the entity changed since. */
  base_revision?: string;
  /** Bundles: refuse the save (`409 broad_blocks_review`) when it would make broad blocks effective. */
  review_broad?: boolean;
}

export async function updateEntity<K extends EntityKind>(
  kind: K,
  id: string,
  body: EntityTypes[K],
  flags: SaveFlags = {},
  /** Throws when the entity is no longer what the body was edited from. Asked before every send: an operator can take long over a review. */
  check?: () => Promise<void>,
): Promise<Outcome> {
  return noteOutcome(kind, () => withSubdomainsReview(async (accept) => {
    await check?.();
    return request<Outcome>("PUT", `/${kind}/${encodeURIComponent(id)}`, {
      body,
      query: { ...flags, ...accept },
    });
  }));
}

export async function deleteEntity(kind: EntityKind, id: string): Promise<Outcome> {
  return noteOutcome(kind, async () => {
    const data: unknown = await unwrap(
      client.DELETE(`/api/ui/v1/${kind}/{id}` as "/api/ui/v1/profiles/{id}", { params: { path: { id } } }),
    );
    return data as Outcome;
  });
}
