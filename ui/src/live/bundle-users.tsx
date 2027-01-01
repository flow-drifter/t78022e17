import { Layers, Radar, Settings2, ShieldCheck } from "lucide-react";
import { useReferences } from "@/api/queries/core";
import { useEntities } from "@/api/queries/entities";
import type { RefItem } from "@/api/types";
import { escapeControl } from "@/lib/text";
import { LinkRow, Section } from "../../console/primitives";
import type { Go } from "../../console/routes";
import { useListPage } from "../../console/table";
import { Loading } from "./loading";
import { ProfileLabel } from "./profile-label";
import { ReadErrorNote } from "./read-note";

/** What something has the bundle for, by the field that names it. */
const PURPOSE: Record<string, string> = {
  allow: "Allows",
  block: "Blocks",
  trial_bundles: "On trial",
  "lookup_providers.include_bundles": "Lookups check these only",
  "lookup_providers.exclude_bundles": "Lookups skip these",
  "scope.include_bundles": "Checks these only",
  "scope.exclude_bundles": "Skips these",
  ignore: "Leaves these rules out",
  "safety_checks.security": "Checks security feeds against it",
  "safety_checks.privacy": "Checks privacy feeds against it",
  "safety_checks.mixed": "Checks mixed feeds against it",
};

const PLACE = {
  profile: { page: "profiles", icon: ShieldCheck },
  lookup_provider: { page: "lookups", icon: Radar },
  bundle: { page: "bundles", icon: Layers },
  settings: { page: "settings", icon: Settings2 },
} as const;

interface User {
  kind: keyof typeof PLACE;
  id: string;
  name: string;
  purposes: string[];
}

/** One row for each user, also when several of its fields name the bundle. */
function usersOf(usedBy: readonly RefItem[]): User[] {
  const users = new Map<string, User>();
  for (const { kind, id, name, field } of usedBy) {
    if (!Object.hasOwn(PLACE, kind)) continue;
    const key = `${kind}/${id}`;
    const user = users.get(key) ?? { kind: kind as User["kind"], id, name: kind === "settings" ? "Safety checks" : name || id, purposes: [] };
    user.purposes.push(PURPOSE[field] ?? field);
    users.set(key, user);
  }
  const order = Object.keys(PLACE);
  return [...users.values()].sort((a, b) => order.indexOf(a.kind) - order.indexOf(b.kind) || a.name.localeCompare(b.name));
}

/** What uses the bundle, and what for. */
export function BundleUsers({ bundleId, go }: Readonly<{ bundleId: string; go: Go }>) {
  const query = useReferences("bundle", bundleId);
  const profiles = useEntities("profiles").data;
  const users = usersOf(query.data?.used_by ?? []);
  const { items, pager } = useListPage(users, "related items");
  return (
    <Section title="Related">
      {query.isPending && <Loading rows={2}>Loading what uses this bundle…</Loading>}
      {query.error && (
        <ReadErrorNote
          title={query.data ? "Could not refresh what uses this bundle" : "Could not load what uses this bundle"}
          error={query.error}
          inCard={!query.data}
          onRetry={() => void query.refetch()}
        />
      )}
      {query.data && users.length === 0 && <p className="muted">Nothing uses this bundle.</p>}
      {items.map(({ kind, id, name, purposes }) => {
        const { page, icon: Icon } = PLACE[kind];
        return (
          <LinkRow
            key={`${kind}/${id}`}
            go={go}
            page={page}
            id={kind === "settings" ? "safety" : id}
            icon={<Icon size={16} />}
            meta={purposes.map((purpose) => <span className="purpose" key={purpose}>{purpose}</span>)}
            label={kind === "profile" ? <ProfileLabel profile={profiles?.find((p) => p.id === id) ?? { id, name }} /> : escapeControl(name)}
          />
        );
      })}
      {pager}
    </Section>
  );
}
