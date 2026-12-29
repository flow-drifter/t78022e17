import type { EntityKind } from "@/api/entities";
import { useEntities } from "@/api/queries/entities";
import type { NameOf } from "@/features/edges/facts";
import { escapeControl } from "@/lib/text";
import type { LinkProps } from "../../console/routes";
import { Loading } from "./loading";

export function useNamed(kind: EntityKind, id: string) {
  const query = useEntities(kind);
  const items = query.data as ReadonlyArray<{ id?: string; name?: string }> | undefined;
  return { query, found: items?.find((item) => item.id === id) };
}

const NOUNS = { bundles: "bundle", "lookup-providers": "lookup provider", proxies: "proxy", "upstream-groups": "upstream group" } as const;

/** The names for texts about a gateway, as {@link useNamed} finds them: the ID when there is none. */
export function useEdgeTextNames(): NameOf {
  const found = {
    bundles: useEntities("bundles"),
    "lookup-providers": useEntities("lookup-providers"),
    proxies: useEntities("proxies"),
    "upstream-groups": useEntities("upstream-groups"),
  };
  return (kind, id) => {
    const query = found[kind];
    if (query.isPending) return `Loading ${NOUNS[kind]} name…`;
    const items = query.data as ReadonlyArray<{ id?: string; name?: string }> | undefined;
    return items?.find((item) => item.id === id)?.name || id;
  };
}

/** A resource's name where a card lists it, as `link` unless it is deleted. The alert records only its ID. */
export function EntityName({ kind, id, noun, link }: Readonly<{ kind: EntityKind; id: string; noun: string; link?: LinkProps }>) {
  const { query, found } = useNamed(kind, id);
  if (query.isSuccess && !found) return `${escapeControl(id)} (deleted ${noun})`;
  const name = !found && query.isPending ? <Loading layout="text">Loading {noun} name…</Loading> : escapeControl(found?.name || id);
  return link ? <a className="text-link" {...link}>{name}</a> : name;
}
