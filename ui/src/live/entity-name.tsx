import type { EntityKind } from "@/api/entities";
import { useEntities } from "@/api/queries/entities";
import { escapeControl } from "@/lib/text";
import type { LinkProps } from "../../console/routes";
import { Loading } from "./loading";

export function useNamed(kind: EntityKind, id: string) {
  const query = useEntities(kind);
  const items = query.data as ReadonlyArray<{ id?: string; name?: string }> | undefined;
  return { query, found: items?.find((item) => item.id === id) };
}

/** A resource's name where a card lists it, as `link` unless it is deleted. The alert records only its ID. */
export function EntityName({ kind, id, noun, link }: Readonly<{ kind: EntityKind; id: string; noun: string; link?: LinkProps }>) {
  const { query, found } = useNamed(kind, id);
  if (query.isSuccess && !found) return `${escapeControl(id)} (deleted ${noun})`;
  const name = !found && query.isPending ? <Loading layout="text">Loading {noun} name…</Loading> : escapeControl(found?.name || id);
  return link ? <a className="text-link" {...link}>{name}</a> : name;
}
