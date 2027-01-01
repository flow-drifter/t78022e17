import { CloudDownload, Layers, Radar, ShieldCheck } from "lucide-react";
import { useEntities } from "@/api/queries/entities";
import { useFeedUses } from "@/api/queries/lists";
import type { FeedDef, FeedProviderDef, FeedUses } from "@/api/types";
import { escapeControl } from "@/lib/text";
import { firstNames } from "../../console/more";
import { LinkRow, Section } from "../../console/primitives";
import type { Go } from "../../console/routes";
import { useListPage } from "../../console/table";
import { Loading } from "./loading";
import { ProfileLabel } from "./profile-label";
import { ReadErrorNote } from "./read-note";

const related = {
  profiles: { icon: ShieldCheck, meta: "Profile" },
  lookups: { icon: Radar, meta: "Lookup provider" },
  bundles: { icon: Layers, meta: "Bundle" },
} as const;

type Relation = {
  page: keyof typeof related;
  id: string;
  effects: string[];
};

/** Why nothing updates the feed, although it works as before. */
function notUpdated(feed: FeedDef, source: FeedProviderDef | undefined) {
  if (feed.enabled === false) return "This feed is disabled, but the entries it has stay in effect.";
  return source?.enabled === false && "Its feed provider is disabled, but the entries this feed has stay in effect.";
}

function scopeNames(ids: readonly string[], name: (id: string) => string) {
  return firstNames(ids.slice(0, 3).map(name), { all: ids.length });
}

// Core reports the effects and their scope. Group them by destination so each link appears once.
function feedRelations(uses: FeedUses, profileName: (id: string) => string, bundleName: (id: string) => string) {
  const rows = new Map<string, Relation>();
  const bundles = new Set<string>();
  function relation(page: Relation["page"], id: string) {
    const key = `${page}/${id}`;
    const row: Relation = rows.get(key) ?? { page, id, effects: [] };
    rows.set(key, row);
    return row;
  }
  function via(ids: string[]) {
    for (const id of ids) bundles.add(id);
    return ids.length ? " via " + scopeNames(ids, bundleName) : "";
  }
  function profiles(effect: string, list: FeedUses["blocks"]) {
    for (const item of list) {
      relation("profiles", item.profile).effects.push(effect + via(item.bundles));
    }
  }
  function providers(effect: string, list: FeedUses["sent_to"]) {
    for (const item of list) {
      const row = relation("lookups", item.provider);
      for (const id of item.profiles) relation("profiles", id);
      row.effects.push(effect + scopeNames(item.profiles, profileName) + via(item.bundles));
    }
  }
  profiles("Blocks", uses.blocks);
  profiles("On trial", uses.trials);
  profiles("Allows", uses.allows);
  providers("May receive matches for ", uses.sent_to);
  providers("Excluded for ", uses.kept_from);
  for (const id of uses.ignored_in) relation("bundles", id).effects.push("Ignores provider rules for what this feed lists");
  const effective = rows.size > 0;
  for (const id of bundles) relation("bundles", id);
  for (const id of uses.other_bundles) relation("bundles", id);
  return { rows: [...rows.values()], effective };
}

export function FeedUsesSummary({ feed, go }: Readonly<{ feed: FeedDef & { id: string }; go: Go }>) {
  const query = useFeedUses(feed.id);
  const profiles = new Map(useEntities("profiles").data?.map((p) => [p.id, p]));
  const bundles = new Map(useEntities("bundles").data?.map((b) => [b.id, b.name]));
  const providers = new Map(useEntities("lookup-providers").data?.map((p) => [p.id, p.name]));
  const source = useEntities("feed-providers").data?.find((p) => p.id === feed.provider);
  const notes = notUpdated(feed, source);
  const uses = query.data;
  const { rows, effective } = uses
    ? feedRelations(uses, (id) => profiles.get(id)?.name || id, (id) => bundles.get(id) || id)
    : { rows: [], effective: false };
  const { items, pager } = useListPage(rows, "related items");

  return (
    <Section title="Related">
      {feed.provider && (
        <LinkRow
          go={go}
          page="providers"
          id={feed.provider}
          icon={<CloudDownload size={16} />}
          label={escapeControl(source?.name || feed.provider)}
          meta="Feed provider"
          disabled={source?.enabled === false}
        />
      )}
      {query.isPending && <Loading rows={6}>Loading what uses this feed…</Loading>}
      {query.error && (
        <ReadErrorNote
          title={uses ? "Could not refresh what uses this feed" : "Could not load what uses this feed"}
          error={query.error}
          inCard={!uses}
          onRetry={() => void query.refetch()}
        />
      )}
      {uses && !effective && (
        <p className="muted">
          {uses.other_bundles.length > 0 ? "No profile or lookup provider uses this feed." : "Nothing uses this feed."}
        </p>
      )}
      {items.map(({ page, id, effects }) => {
        const { icon: Icon, meta } = related[page];
        const names = page === "bundles" ? bundles : providers;
        return (
          <LinkRow
            key={`${page}/${id}`}
            go={go}
            page={page}
            id={id}
            icon={<Icon size={16} />}
            meta={meta}
            label={
              <span className="related-name">
                {page === "profiles" ? <ProfileLabel profile={profiles.get(id) ?? { id }} /> : escapeControl(names.get(id) || id)}
                {effects.map((effect) => <small key={effect}>{escapeControl(effect)}</small>)}
              </span>
            }
          />
        );
      })}
      {pager}
      {effective && notes && <p className="muted">{notes}</p>}
    </Section>
  );
}
